//! The storage key in the iOS Keychain, shared by the app and the tunnel
//! extension.

use anyhow::{Context, Result};
use autachi_vpn::storage::StorageKey;
use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::{CFString, CFStringRef};
use security_framework::base::Error;
use security_framework::passwords::{PasswordOptions, generic_password};
use security_framework_sys::access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
use security_framework_sys::base::{errSecDuplicateItem, errSecItemNotFound, errSecSuccess};
use security_framework_sys::item::{
    kSecAttrAccessGroup, kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword,
    kSecValueData,
};
use security_framework_sys::keychain_item::SecItemAdd;

/// The App Group, which is also a Keychain access group. Must match the
/// entitlements in `app-ios`.
const ACCESS_GROUP: &str = "group.com.autachi.vpn";
const SERVICE: &str = "com.autachi.vpn";
const ACCOUNT: &str = "storage-key";

// Missing in security-framework-sys.
unsafe extern "C" {
    static kSecAttrAccessible: CFStringRef;
}

/// The stored key, or a new one if there is none. Any other failure is an
/// error, because a new key would make the existing files unreadable. E.g. the
/// Keychain is locked after a reboot until the user unlocks the device.
pub fn load_or_create_key() -> Result<StorageKey> {
    if let Some(key) = load()? {
        return Ok(key);
    }
    let key = StorageKey::generate();
    let status = add(&key);
    if status == errSecSuccess {
        return Ok(key);
    }
    if status == errSecDuplicateItem {
        // The app and the extension started at the same time.
        return load()?.context("the storage key vanished from the Keychain");
    }
    Err(Error::from_code(status)).context("can't save the storage key in the Keychain")
}

fn load() -> Result<Option<StorageKey>> {
    let mut options = PasswordOptions::new_generic_password(SERVICE, ACCOUNT);
    options.set_access_group(ACCESS_GROUP);
    match generic_password(options) {
        Ok(bytes) => StorageKey::from_bytes(&bytes).map(Some),
        Err(e) if e.code() == errSecItemNotFound => Ok(None),
        Err(e) => Err(e).context("can't read the storage key from the Keychain"),
    }
}

/// Unlike `set_generic_password`, this never replaces an existing key.
fn add(key: &StorageKey) -> i32 {
    // SAFETY: the statics are constant strings of the Security framework.
    let string = |constant: CFStringRef| unsafe { CFString::wrap_under_get_rule(constant) };
    let pairs: Vec<(CFString, CFType)> = unsafe {
        vec![
            (
                string(kSecClass),
                string(kSecClassGenericPassword).as_CFType(),
            ),
            (string(kSecAttrService), CFString::new(SERVICE).as_CFType()),
            (string(kSecAttrAccount), CFString::new(ACCOUNT).as_CFType()),
            (
                string(kSecAttrAccessGroup),
                CFString::new(ACCESS_GROUP).as_CFType(),
            ),
            // The VPN also starts while the device is locked. "ThisDeviceOnly"
            // keeps the key out of backups.
            (
                string(kSecAttrAccessible),
                string(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly).as_CFType(),
            ),
            (
                string(kSecValueData),
                CFData::from_buffer(key.as_bytes()).as_CFType(),
            ),
        ]
    };
    let item = CFDictionary::from_CFType_pairs(&pairs);
    // SAFETY: `item` is a valid dictionary and no result is requested.
    unsafe { SecItemAdd(item.as_concrete_TypeRef(), std::ptr::null_mut()) }
}
