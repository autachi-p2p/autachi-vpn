//! Asking for the password of a root key on the terminal.

use anyhow::{Context, Result, ensure};
use autachi_vpn::networks::{RootKeyFile, StoredRootKey};

/// Asks for a new password; it's empty if the user leaves it empty.
pub fn ask_new(prompt: &str) -> Result<String> {
    println!("The password protects the root key if someone copies its file. If you forget it,");
    println!("the root key is lost, unless you have a backup without a password.");
    let password = ask(prompt)?;
    if password.is_empty() {
        return Ok(password);
    }
    let repeated = ask("Repeat the password: ")?;
    ensure!(password == repeated, "the passwords differ");
    Ok(password)
}

/// Asks for the password if the key has one.
pub fn unlock(root: &StoredRootKey) -> Result<RootKeyFile> {
    let password = root
        .is_encrypted()
        .then(|| ask("Current password of the root key: "))
        .transpose()?;
    root.unlock(password.as_deref())
}

fn ask(prompt: &str) -> Result<String> {
    rpassword::prompt_password(prompt).context("can't ask for the password without a terminal")
}
