//! iOS app-process bridge: exposes the node identity, the config's DNS
//! entries and network management over a tiny C API so the KMP `shared` module
//! can display and manage networks even when the VPN is stopped (the UI shows
//! the node id, copyable DNS names and joined networks).
//!
//! The tunnel itself runs in the `PacketTunnelProvider` extension, which uses
//! the UniFFI Swift bindings; while it is running, network changes go through
//! provider messages so the live node sees them.  This module is compiled into
//! the same `libautachi_vpn_mobile.a`, but only the *app* links the bridge symbols
//! below.  Both processes point at the same App Group config dir, so they see
//! the same persisted identity and trusted network snapshots.
//!
//! Return values are heap-allocated strings that the Kotlin caller must free
//! with [`vpn_bridge_free_string`] after copying them.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::{Arc, Mutex};

use crate::{IntoVpnError, Node, VpnError, open_storage};
use autachi_vpn::keys::FileKeyStore;
use serde_json::json;

/// Cached node id (stable per config dir; there is only one app group).
static NODE_ID: Mutex<Option<String>> = Mutex::new(None);

fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the caller passes a valid NUL-terminated C string.
    Some(
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn node_id(config_dir: &Path) -> Option<String> {
    let mut cached = NODE_ID.lock().unwrap();
    if cached.is_none() {
        // Derive (and persist on first run) the identity, the same way
        // `Node::new` does, so the UI can show the node id without a tunnel.
        open_storage(config_dir, None).ok()?;
        *cached = FileKeyStore::in_dir(&autachi_vpn::config::state_dir(config_dir))
            .load_or_create()
            .ok()
            .map(|key| key.public().to_z32());
    }
    cached.clone()
}

/// Allocates a NUL-terminated copy of `s` and returns it.  The caller owns the
/// string and must free it with [`vpn_bridge_free_string`].
fn into_buffer(s: &str) -> *mut c_char {
    CString::new(s).unwrap().into_raw()
}

/// Frees a string returned by one of the bridge functions.
#[unsafe(no_mangle)]
pub extern "C" fn vpn_bridge_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: `ptr` was returned by `into_buffer` and is freed exactly once.
        unsafe { drop(CString::from_raw(ptr)) };
    }
}

/// Encodes a successful payload or an error as one JSON object.
fn json_response(result: Result<serde_json::Value, String>) -> *mut c_char {
    let response = match result {
        Ok(value) => value,
        Err(error) => json!({"ok": false, "error": error}),
    };
    into_buffer(&response.to_string())
}

/// The node's z32 EndpointID, or null when the identity cannot be read.
/// The caller owns the returned string.
#[unsafe(no_mangle)]
pub extern "C" fn vpn_bridge_node_id(config_dir: *const c_char) -> *mut c_char {
    let Some(dir) = cstr_to_string(config_dir) else {
        return null_mut();
    };
    match node_id(&PathBuf::from(dir)) {
        Some(id) => into_buffer(&id),
        None => null_mut(),
    }
}

fn node_for(config_dir: &str) -> Result<Arc<Node>, VpnError> {
    // A fresh node loads the current on-disk snapshots, so changes made by the
    // tunnel extension are visible here.
    Node::new(config_dir.to_string(), None)
}

/// All joined networks as `{"ok":true,"zones":[...]}`, or an error envelope.
/// The caller owns the returned string.
#[unsafe(no_mangle)]
pub extern "C" fn vpn_bridge_dns_list(config_dir: *const c_char) -> *mut c_char {
    let Some(dir) = cstr_to_string(config_dir) else {
        return json_response(Err("missing config dir".into()));
    };
    json_response(
        node_for(&dir)
            .and_then(|node| node.dns_list())
            .map(|zones| json!({"ok": true, "zones": zones}))
            .map_err(|error| error.to_string()),
    )
}

/// Imports a one- or two-line network profile while the tunnel is stopped.  Returns
/// `{"ok":true,"zone":{...}}` or an error envelope.  The caller owns the
/// returned string.
#[unsafe(no_mangle)]
pub extern "C" fn vpn_bridge_dns_import(
    config_dir: *const c_char,
    bundle: *const c_char,
) -> *mut c_char {
    let (Some(dir), Some(bundle)) = (cstr_to_string(config_dir), cstr_to_string(bundle)) else {
        return json_response(Err("missing config dir or network profile".into()));
    };
    json_response(
        node_for(&dir)
            .and_then(|node| node.dns_import_bundle(bundle, None))
            .map(|zone| json!({"ok": true, "zone": zone}))
            .map_err(|error| error.to_string()),
    )
}

/// Verifies a network profile without importing it.  Returns
/// `{"ok":true,"profile":{...}}` or an error envelope.  Works while the tunnel
/// runs too, because it only reads the trusted networks.  The caller owns the
/// returned string.
#[unsafe(no_mangle)]
pub extern "C" fn vpn_bridge_dns_inspect_profile(
    config_dir: *const c_char,
    bundle: *const c_char,
) -> *mut c_char {
    let (Some(dir), Some(bundle)) = (cstr_to_string(config_dir), cstr_to_string(bundle)) else {
        return json_response(Err("missing config dir or network profile".into()));
    };
    json_response(
        node_for(&dir)
            .and_then(|node| node.dns_inspect_profile(bundle))
            .map(|profile| json!({"ok": true, "profile": profile}))
            .map_err(|error| error.to_string()),
    )
}

/// The client profile as `{"ok":true,"exported":"..."}` or an error envelope.
/// Works while the tunnel runs too, because it only reads the trusted
/// networks.  The caller owns the returned string.
#[unsafe(no_mangle)]
pub extern "C" fn vpn_bridge_dns_export_profile(
    config_dir: *const c_char,
    root: *const c_char,
) -> *mut c_char {
    let (Some(dir), Some(root)) = (cstr_to_string(config_dir), cstr_to_string(root)) else {
        return json_response(Err("missing config dir or root".into()));
    };
    json_response(
        node_for(&dir)
            .and_then(|node| node.dns_export_profile(root, None))
            .map(|profile| json!({"ok": true, "exported": profile}))
            .map_err(|error| error.to_string()),
    )
}

/// Removes a joined network while the tunnel is stopped.  Returns
/// `{"ok":true}` or an error envelope.  The caller owns the returned string.
#[unsafe(no_mangle)]
pub extern "C" fn vpn_bridge_dns_remove(
    config_dir: *const c_char,
    root: *const c_char,
) -> *mut c_char {
    let (Some(dir), Some(root)) = (cstr_to_string(config_dir), cstr_to_string(root)) else {
        return json_response(Err("missing config dir or root".into()));
    };
    json_response(
        node_for(&dir)
            .and_then(|node| node.dns_remove(root))
            .map(|_| json!({"ok": true}))
            .map_err(|error| error.to_string()),
    )
}

/// Reads, checks and saves the settings documents for the app's forms, see the
/// settings module.  Works while the tunnel runs, too.  The caller owns the
/// returned string.
#[unsafe(no_mangle)]
pub extern "C" fn vpn_bridge_settings_request(
    config_dir: *const c_char,
    request: *const c_char,
) -> *mut c_char {
    let (Some(dir), Some(request)) = (cstr_to_string(config_dir), cstr_to_string(request)) else {
        return json_response(Err("missing config dir or request".into()));
    };
    let dir = PathBuf::from(dir);
    let response = match open_storage(&dir, None).storage() {
        Ok(()) => crate::settings::respond(&dir, &request),
        Err(e) => json!({ "error": e.to_string() }).to_string(),
    };
    into_buffer(&response)
}
