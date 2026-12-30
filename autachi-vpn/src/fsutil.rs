//! Small file-system helpers.

use anyhow::{Context, Result};
use std::io::Write;
use std::path::Path;

/// Atomically replaces `path` with `contents`, readable only by the owner.
///
/// The parent directory is created if needed. The data goes to a temporary
/// file that is created with owner-only permissions (so it is never readable
/// by others) and is then renamed into place (so readers see either the old
/// or the new contents). On mobile the file is encrypted, see
/// [`crate::storage`].
pub fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    write_file(path, &crate::storage::seal(path, contents.as_ref())?)
}

/// [`write_private`] without encryption.
pub(crate) fn write_file(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let mut temp_name = path
        .file_name()
        .context("path has no file name")?
        .to_owned();
    temp_name.push(".tmp");
    let temp = path.with_file_name(temp_name);
    // A leftover temporary file may have other permissions; the mode below
    // only applies to newly created files.
    let _ = std::fs::remove_file(&temp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp)
        .with_context(|| format!("failed to create {}", temp.display()))?;
    file.write_all(contents)
        // Otherwise a crash could leave an empty file instead of the old one.
        .and_then(|()| file.sync_all())
        .with_context(|| format!("failed to write {}", temp.display()))?;
    drop(file);
    std::fs::rename(&temp, path).with_context(|| format!("failed to replace {}", path.display()))
}

/// Reads a file that [`write_private`] wrote, or `None` if it does not exist.
pub fn read_private(path: &Path) -> Result<Option<Vec<u8>>> {
    let contents = crate::storage::read(path)?;
    contents
        .map(|contents| crate::storage::unseal(path, contents))
        .transpose()
}

/// [`read_private`] for text.
pub fn read_optional(path: &Path) -> Result<Option<String>> {
    let text = read_private(path)?.map(String::from_utf8).transpose();
    text.with_context(|| format!("failed to read {}", path.display()))
}

/// Owner SIDs allowed for the config folder and everything in it: SYSTEM,
/// which runs the service, and Administrators, which owns what elevated
/// administrators create.
#[cfg(windows)]
const TRUSTED_OWNERS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// Gives only SYSTEM and Administrators access to `dir` and everything in it.
///
/// Windows has no equivalent of the `0600` mode that [`write_private`] uses:
/// files inherit the folder's permissions, and every user can read folders
/// under `%ProgramData%` by default.  Users can also create folders there,
/// so before tightening the permissions this checks that the folder and all
/// files in it belong to SYSTEM or Administrators.  Otherwise another user
/// could have created `autachi-vpn` before the installation, keeping the owner's
/// right to change permissions, or could have planted a key.
#[cfg(windows)]
pub fn secure_dir(dir: &Path) -> Result<()> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    std::fs::create_dir_all(dir).with_context(|| format!("failed to create {}", dir.display()))?;
    check_owners(dir, dir)?;
    // P: don't inherit from %ProgramData%. OICI: files and folders inside
    // inherit these entries. FA: full access.
    let descriptor =
        crate::control::OwnedSecurityDescriptor::from_sddl("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl = std::ptr::null_mut();
    anyhow::ensure!(
        unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) }
            != 0
            && present != 0,
        "invalid folder permissions"
    );
    let name = wide(dir);
    // Also replaces the inherited permissions of everything inside.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    anyhow::ensure!(
        status == ERROR_SUCCESS,
        "failed to restrict the permissions of {} (error {status})",
        dir.display()
    );
    Ok(())
}

/// Fails if `path` or anything in it doesn't belong to [`TRUSTED_OWNERS`].
/// Links are checked but not followed.
#[cfg(windows)]
fn check_owners(root: &Path, path: &Path) -> Result<()> {
    let owner = owner_sid(path)?;
    anyhow::ensure!(
        TRUSTED_OWNERS.contains(&owner.as_str()),
        "{} belongs to {owner} instead of SYSTEM or Administrators, so that account \
         can read Autachi VPN's keys. If you didn't create it yourself with another \
         account, delete {} and start Autachi VPN again. Otherwise make Administrators \
         the owner: takeown /a /r /d y /f \"{}\"",
        path.display(),
        root.display(),
        root.display()
    );
    let metadata = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if metadata.is_dir() {
        for entry in
            std::fs::read_dir(path).with_context(|| format!("failed to list {}", path.display()))?
        {
            check_owners(root, &entry?.path())?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn owner_sid(path: &Path) -> Result<String> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

    let name = wide(path);
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    anyhow::ensure!(
        status == ERROR_SUCCESS && !owner.is_null(),
        "failed to read the owner of {} (error {status})",
        path.display()
    );
    let sid = crate::control::sid_to_string(owner);
    unsafe { LocalFree(descriptor.cast()) };
    sid.with_context(|| format!("{} has an invalid owner", path.display()))
}

#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_contents_with_owner_only_permissions() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("nested").join("secret");
        write_private(&path, "old").unwrap();
        write_private(&path, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
