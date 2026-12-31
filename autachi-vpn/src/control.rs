//! Local control channel between the clients (the `autachi-vpn` CLI and the desktop
//! app) and a running daemon.
//!
//! The daemon runs as root; the clients do not. Read-only requests are open to
//! every local user, mutations require root or the configured operator. The
//! kernel vouches for the caller's identity through the Unix socket peer
//! credentials (or the Windows named-pipe client token); the socket mode only
//! has to allow the connection.

use crate::config::VpnEndpointConfig;
use crate::fsutil::write_private;
use crate::network_keys::{self, RootKey, SigningKey};
use crate::networks::{Fingerprint, NetworkConfig, NetworkSelector, Networks, ZoneInfo};
use crate::policy::PolicyRuntime;
use crate::protocol::ConnectionStats;
use anyhow::{Context, Result, bail};
use iroh::EndpointId;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{RwLock, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_CLIENTS: usize = 64;
const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a status request waits for a change. Has to stay below
/// [`IO_TIMEOUT`], after which the client gives up.
const STATUS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(25);
const OPERATOR_FILE: &str = "operator";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ControlRequest {
    Info,
    /// The current [`DaemonStatus`]. If it equals `known`, the response waits
    /// for a change, so a client can follow the status without polling.
    Status {
        known: Option<DaemonStatus>,
    },
    /// Stop or restart the VPN while the daemon keeps running. A restarted
    /// daemon is never paused.
    SetPaused {
        paused: bool,
    },
    ImportBundle {
        servers: String,
        devices: Option<String>,
        replace: Option<String>,
    },
    ExportNetwork {
        /// Root key ID (hex) or network name.
        network: String,
    },
    ExportNetworkProfile {
        /// Root key ID (hex) or network name.
        network: String,
        /// EndpointID (z32) for a full network profile; `None` exports the client profile.
        target: Option<String>,
    },
    List,
    Show {
        /// Root key ID (hex) or network name.
        network: String,
    },
    Refresh {
        /// Root key ID (hex) or network name.
        network: String,
    },
    Remove {
        /// Root key ID (hex) or network name.
        network: String,
    },
    /// Persist root and/or signing key files under the daemon state directory.
    NetworkKeyStore {
        root: Option<String>,
        signing: Option<String>,
    },
    /// Public key metadata for a network whose keys are in daemon state.
    NetworkKeyInfo {
        network: String,
    },
    /// Delete stored root and/or signing key files.
    NetworkKeyDelete {
        selector: String,
        root: bool,
        signing: bool,
    },
    /// The contents of the stored root and signing key files, for a backup or
    /// to sign with the root key. The daemon never does that itself, so it never
    /// sees the password of the root key.
    NetworkKeyExport {
        selector: String,
    },
    /// Sign a network YAML with the signing key already in daemon state and
    /// import the resulting snapshots.
    ImportNetworkYaml {
        yaml: String,
    },
    FirewallLoad {
        yaml: String,
    },
    FirewallDump,
    RouteLoad {
        yaml: String,
    },
    RouteDump,
    /// Replace `config.yaml`. The response arrives once the node runs with
    /// the new settings, or runs with the old ones again because it couldn't.
    ConfigLoad {
        yaml: String,
    },
    /// The contents of `config.yaml`; empty if there is none.
    ConfigDump,
    /// The public key of this node's hidden relay, created on first use.
    RelayKey,
    SetOperator {
        id: String,
    },
}

impl ControlRequest {
    /// Requests that any local user may issue.
    pub fn is_open_read(&self) -> bool {
        matches!(
            self,
            Self::Info
                | Self::Status { .. }
                | Self::List
                | Self::Show { .. }
                | Self::NetworkKeyInfo { .. }
                | Self::FirewallDump
                | Self::RouteDump
        )
    }

    fn is_root_only(&self) -> bool {
        matches!(self, Self::SetOperator { .. })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub data: Option<serde_json::Value>,
}

impl ControlResponse {
    pub fn ok(message: impl Into<String>, data: Option<serde_json::Value>) -> Self {
        Self {
            ok: true,
            message: message.into(),
            warnings: Vec::new(),
            data,
        }
    }

    pub fn with_warnings(mut self, warnings: Vec<String>) -> Self {
        self.warnings = warnings;
        self
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            warnings: Vec::new(),
            data: None,
        }
    }
}

/// The running node, as far as requests need it.
#[derive(Clone)]
pub struct NodeHandle {
    pub networks: Arc<Networks>,
    pub policy: Arc<PolicyRuntime>,
    pub endpoint_id: EndpointId,
    pub stats: watch::Receiver<ConnectionStats>,
}

/// The control channel outlives the node, which restarts when `config.yaml`
/// changes and stops while the VPN is paused.
#[derive(Clone)]
pub struct ControlContext {
    pub config_dir: PathBuf,
    /// Requests hold the read lock while they use the node. The daemon holds
    /// the write lock during a restart, so requests wait for the new node.
    /// `None` while the VPN is paused.
    pub node: Arc<RwLock<Option<NodeHandle>>>,
    /// Notified after `node` was replaced.
    pub node_changed: watch::Sender<()>,
    /// Changes for the daemon to apply.
    pub changes: mpsc::Sender<DaemonChange>,
}

pub enum DaemonChange {
    Config(ConfigChange),
    Paused {
        paused: bool,
        reply: oneshot::Sender<Result<()>>,
    },
}

/// A valid new `config.yaml` that the daemon should apply and save.
pub struct ConfigChange {
    pub yaml: String,
    pub config: VpnEndpointConfig,
    pub reply: oneshot::Sender<Result<ConfigApplied>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigApplied {
    /// Only comments or formatting changed.
    Unchanged,
    /// The node restarted with the new settings.
    Restarted,
    /// The VPN is paused and uses the new settings once it resumes.
    Saved,
}

/// What a client shows at a glance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// `None` while the VPN is paused.
    pub node: Option<NodeStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub endpoint_id: EndpointId,
    pub ipv6: std::net::Ipv6Addr,
    /// Established peer connections.
    pub connected: u32,
    /// Peer connections being established.
    pub connecting: u32,
    /// DNS domains of the trusted networks.
    pub domains: Vec<String>,
    /// Names of the networks where this node is a server but opens no ports.
    #[serde(default)]
    pub servers_without_ports: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InfoResponse {
    pub endpoint_id: EndpointId,
    pub ipv6: std::net::Ipv6Addr,
    pub networks: Vec<ZoneInfo>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NetworkKeyInfoResponse {
    pub network: String,
    /// The stored root key, if any.
    pub root: Option<RootKeyInfo>,
    /// The signing grant JWS (public), when a signing key is stored.
    pub signing_grant: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RootKeyInfo {
    /// The root key ID. It differs from the joined network's if the key belongs
    /// to another network with the same name.
    pub id: String,
    /// Whether using the key needs a password.
    pub is_encrypted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NetworkKeyDeleteResponse {
    pub network: String,
    /// `root` and/or `signing`, only for files that actually existed.
    pub deleted: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NetworkKeyExportResponse {
    pub network: String,
    /// Key file contents, if the key is stored.
    pub root: Option<String>,
    pub signing: Option<String>,
}

/// The control socket path for a daemon using `config_dir`.
pub fn socket_path(config_dir: &Path) -> PathBuf {
    if let Ok(path) = std::env::var("AUTACHI_VPN_SOCKET") {
        return PathBuf::from(path);
    }
    if config_dir == crate::config::system_config_dir() {
        #[cfg(target_os = "linux")]
        {
            PathBuf::from("/run/autachi-vpn/autachi-vpn.sock")
        }
        #[cfg(target_os = "macos")]
        {
            PathBuf::from("/var/run/autachi-vpn.sock")
        }
        #[cfg(target_os = "windows")]
        {
            PathBuf::from(r"\\.\pipe\autachi-vpn")
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            PathBuf::from("/var/run/autachi-vpn.sock")
        }
    } else {
        crate::config::state_dir(config_dir).join("control.sock")
    }
}

/// Starts the daemon-side control listener. The returned task ends when the
/// shutdown token is cancelled.
pub fn spawn(context: ControlContext, shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(e) = run(context, shutdown).await {
            warn!("control channel stopped: {e:#}");
        }
    })
}

#[cfg(unix)]
async fn run(context: ControlContext, shutdown: CancellationToken) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let path = socket_path(&context.config_dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        // The runtime directory must be traversable by non-root clients. The
        // state directory (foreground/custom config) must stay private.
        if context.config_dir == crate::config::system_config_dir() {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
        }
    }
    if let Ok(metadata) = std::fs::symlink_metadata(&path) {
        if !metadata.file_type().is_socket() {
            bail!("control path is not a socket: {}", path.display());
        }
        if tokio::net::UnixStream::connect(&path).await.is_ok() {
            bail!("another Autachi VPN daemon is already listening");
        }
        std::fs::remove_file(&path)?;
    }
    let listener = tokio::net::UnixListener::bind(&path)
        .with_context(|| format!("failed to bind control socket {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
    let inode = std::fs::symlink_metadata(&path)?.ino();
    debug!("control socket listening at {}", path.display());

    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));
    loop {
        let permit = tokio::select! {
            _ = shutdown.cancelled() => break,
            permit = slots.clone().acquire_owned() => permit?,
        };
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => accepted,
        };
        let Ok((stream, _)) = accepted else { continue };
        let context = context.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_unix(stream, context).await {
                debug!("control request failed: {e:#}");
            }
        });
    }

    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.ino() == inode) {
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}

#[cfg(windows)]
async fn run(context: ControlContext, shutdown: CancellationToken) -> Result<()> {
    const PIPE: &str = r"\\.\pipe\autachi-vpn";
    let mut server = create_pipe(PIPE, true, operator_id(&context.config_dir)?.as_deref())?;
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));
    loop {
        let permit = tokio::select! {
            _ = shutdown.cancelled() => break,
            permit = slots.clone().acquire_owned() => permit?,
        };
        tokio::select! {
            _ = shutdown.cancelled() => break,
            connected = server.connect() => {
                if let Err(e) = connected {
                    debug!("named pipe connect failed: {e}");
                    continue;
                }
            }
        }
        let connected = server;
        server = create_pipe(PIPE, false, operator_id(&context.config_dir)?.as_deref())?;
        let context = context.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle_windows(connected, context).await {
                debug!("control request failed: {e:#}");
            }
        });
    }
    Ok(())
}

#[cfg(windows)]
fn create_pipe(
    name: &str,
    first: bool,
    operator: Option<&str>,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut descriptor = OwnedSecurityDescriptor::from_sddl(&pipe_sddl(operator))?;
    let mut attributes = descriptor.attributes();
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first);
    let server = unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&mut attributes as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast(),
        )
    }
    .context("create control named pipe")?;
    Ok(server)
}

#[cfg(windows)]
async fn handle_windows(
    pipe: tokio::net::windows::named_pipe::NamedPipeServer,
    context: ControlContext,
) -> Result<()> {
    use std::os::windows::io::AsRawHandle;

    let handle = pipe.as_raw_handle() as usize;
    let (read, mut write) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read);
    let Some(line) = tokio::time::timeout(IO_TIMEOUT, read_line_bounded(&mut reader))
        .await
        .context("control request timed out")??
    else {
        return Ok(());
    };
    // Impersonation uses the last message read from the pipe.
    let peer = named_pipe_client_identity(handle)?;
    process_line(line, context, peer, &mut write).await
}

#[cfg(windows)]
fn named_pipe_client_identity(pipe: usize) -> Result<PeerIdentity> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{RevertToSelf, TOKEN_QUERY};
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    let pipe = pipe as HANDLE;
    unsafe {
        anyhow::ensure!(
            ImpersonateNamedPipeClient(pipe) != 0,
            "failed to impersonate named-pipe client"
        );
    }
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            unsafe { RevertToSelf() };
        }
    }
    let _revert = Revert;
    let mut token = std::ptr::null_mut();
    unsafe {
        anyhow::ensure!(
            OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0
                && !token.is_null(),
            "failed to open named-pipe client token"
        );
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let raw = token.as_raw_handle();
    let sid = token_sid(raw).context("named-pipe client token has no SID")?;
    let elevated_admin = token_is_admin(raw);
    Ok(PeerIdentity::Windows {
        sid,
        elevated_admin,
    })
}

#[cfg(windows)]
fn token_sid(token: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};

    let mut bytes = 0u32;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut bytes);
    }
    if bytes < std::mem::size_of::<TOKEN_USER>() as u32 {
        return None;
    }
    let words = (bytes as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buffer = vec![0u64; words];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    };
    if ok == 0 {
        return None;
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    sid_to_string(user.User.Sid)
}

#[cfg(windows)]
pub(crate) fn sid_to_string(sid: windows_sys::Win32::Security::PSID) -> Option<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;

    if sid.is_null() {
        return None;
    }
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 || text.is_null() {
        return None;
    }
    let mut len = 0usize;
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
    }
    let value = OsString::from_wide(unsafe { std::slice::from_raw_parts(text, len) })
        .to_string_lossy()
        .into_owned();
    unsafe { LocalFree(text.cast()) };
    Some(value)
}

#[cfg(windows)]
fn token_is_admin(token: windows_sys::Win32::Foundation::HANDLE) -> bool {
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, WinBuiltinAdministratorsSid,
    };

    let mut sid_size = 0u32;
    unsafe {
        let _ = CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sid_size,
        );
    };
    if sid_size == 0 {
        return false;
    }
    let words = (sid_size as usize).div_ceil(std::mem::size_of::<u64>());
    let mut sid = vec![0u64; words];
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut sid_size,
        )
    } == 0
    {
        return false;
    }
    let mut is_member = 0;
    let ok = unsafe { CheckTokenMembership(token, sid.as_mut_ptr().cast(), &mut is_member) };
    ok != 0 && is_member != 0
}

#[cfg(windows)]
pub(crate) struct OwnedSecurityDescriptor(
    pub(crate) windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
);

#[cfg(windows)]
impl OwnedSecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> Result<Self> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        let mut size = 0u32;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut descriptor,
                &mut size,
            )
        };
        anyhow::ensure!(
            ok != 0 && !descriptor.is_null(),
            "invalid pipe security descriptor"
        );
        Ok(Self(descriptor))
    }

    fn attributes(&mut self) -> windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: self.0.cast(),
            bInheritHandle: 0,
        }
    }
}

#[cfg(windows)]
impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0.cast()) };
    }
}

#[cfg(windows)]
fn pipe_sddl(operator: Option<&str>) -> String {
    let mut sddl = String::from("O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
    if let Some(sid) = operator {
        sddl.push_str(&format!("(A;;GA;;;{sid})"));
    }
    sddl
}

/// Refuses a pipe owned by anything other than LocalSystem, so an
/// unprivileged process cannot squat on the name while the service is down.
#[cfg(windows)]
fn verify_pipe_owner(stream: &tokio::net::windows::named_pipe::NamedPipeClient) -> Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

    let pipe = stream.as_raw_handle() as HANDLE;
    let mut owner = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            pipe,
            SE_KERNEL_OBJECT,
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
        "cannot read the control pipe owner"
    );
    let sid = sid_to_string(owner);
    unsafe { LocalFree(descriptor.cast()) };
    anyhow::ensure!(
        sid.as_deref() == Some("S-1-5-18"),
        "refusing control pipe not owned by LocalSystem"
    );
    Ok(())
}

/// Resolves a Windows account name to its SID for `autachi-vpn operator set`.
#[cfg(windows)]
pub fn windows_account_sid(account: &str) -> Result<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::{LookupAccountNameW, SidTypeUser};

    let wide: Vec<u16> = std::ffi::OsStr::new(account)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sid_size = 0u32;
    let mut domain_size = 0u32;
    let mut sid_use = 0;
    unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            wide.as_ptr(),
            std::ptr::null_mut(),
            &mut sid_size,
            std::ptr::null_mut(),
            &mut domain_size,
            &mut sid_use,
        );
    }
    anyhow::ensure!(sid_size > 0, "account was not found");
    let words = (sid_size as usize).div_ceil(std::mem::size_of::<u64>());
    let mut sid = vec![0u64; words];
    let mut domain = vec![0u16; domain_size as usize];
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            wide.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut sid_use,
        )
    };
    anyhow::ensure!(ok != 0, "account lookup failed");
    anyhow::ensure!(
        sid_use == SidTypeUser,
        "the operator must be a user account"
    );
    sid_to_string(sid.as_mut_ptr().cast()).context("account lookup returned an invalid SID")
}

/// The current process user's SID, for install-time operator grants.
#[cfg(windows)]
pub fn windows_current_user_sid() -> Result<String> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = std::ptr::null_mut();
    unsafe {
        anyhow::ensure!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0 && !token.is_null(),
            "cannot open the current process token"
        );
    }
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    let token = unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(token) };
    token_sid(token.as_raw_handle()).context("current process token has no SID")
}

#[cfg(unix)]
async fn handle_unix(stream: tokio::net::UnixStream, context: ControlContext) -> Result<()> {
    let peer = stream.peer_cred()?;
    let identity = PeerIdentity::Unix { uid: peer.uid() };
    handle_stream(stream, context, identity).await
}

/// Reads one newline-delimited request without letting a client grow the
/// buffer beyond the frame cap.
async fn read_line_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<String>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            break;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buffer.iter().position(|&b| b == b'\n') {
            buffer.truncate(pos);
            break;
        }
        if buffer.len() > MAX_REQUEST_BYTES {
            bail!("request too large");
        }
    }
    String::from_utf8(buffer)
        .map(Some)
        .context("control request is not UTF-8")
}

#[cfg(unix)]
async fn handle_stream<S>(stream: S, context: ControlContext, peer: PeerIdentity) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let Some(line) = tokio::time::timeout(IO_TIMEOUT, read_line_bounded(&mut reader))
        .await
        .context("control request timed out")??
    else {
        return Ok(());
    };
    process_line(line, context, peer, &mut write).await
}

async fn process_line<W>(
    line: String,
    context: ControlContext,
    peer: PeerIdentity,
    write: &mut W,
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let request: ControlRequest = match serde_json::from_str(&line) {
        Ok(request) => request,
        Err(e) => {
            write_response(
                write,
                ControlResponse::error(format!("invalid request: {e}")),
            )
            .await?;
            return Ok(());
        }
    };

    if let Some(denied) = authorize(&context, &request, &peer) {
        write_response(write, denied).await?;
        return Ok(());
    }

    let response = match dispatch(context, request).await {
        Ok(response) => response,
        Err(e) => ControlResponse::error(format!("{e:#}")),
    };
    tokio::time::timeout(IO_TIMEOUT, write_response(write, response))
        .await
        .context("control response timed out")??;
    Ok(())
}

async fn write_response<W: tokio::io::AsyncWrite + Unpin>(
    write: &mut W,
    response: ControlResponse,
) -> Result<()> {
    let mut line = serde_json::to_string(&response)?;
    line.push('\n');
    write.write_all(line.as_bytes()).await?;
    write.flush().await?;
    Ok(())
}

#[derive(Clone, Debug)]
enum PeerIdentity {
    #[cfg(unix)]
    Unix { uid: u32 },
    #[cfg(windows)]
    Windows { sid: String, elevated_admin: bool },
}

fn authorize(
    context: &ControlContext,
    request: &ControlRequest,
    peer: &PeerIdentity,
) -> Option<ControlResponse> {
    if request.is_open_read() {
        return None;
    }
    if peer.is_root() {
        return None;
    }
    if request.is_root_only() {
        #[cfg(unix)]
        return Some(ControlResponse::error(
            "permission denied: granting operator access requires root",
        ));
        #[cfg(windows)]
        return Some(ControlResponse::error(
            "permission denied: set the operator from an Administrator terminal",
        ));
    }
    let operator = operator_id(&context.config_dir).ok().flatten();
    if operator.as_deref() == Some(peer.id_string().as_str()) {
        return None;
    }
    #[cfg(unix)]
    return Some(ControlResponse::error(
        "permission denied: this user is not authorized to control Autachi VPN.\n\
         Grant access with: sudo autachi-vpn operator set <user>",
    ));
    #[cfg(windows)]
    Some(ControlResponse::error(
        "permission denied: this user is not authorized to control Autachi VPN.\n\
         Grant access from an Administrator terminal with: autachi-vpn operator set <user>",
    ))
}

impl PeerIdentity {
    fn is_root(&self) -> bool {
        match self {
            #[cfg(unix)]
            Self::Unix { uid } => *uid == 0,
            #[cfg(windows)]
            Self::Windows { elevated_admin, .. } => *elevated_admin,
        }
    }

    fn id_string(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix { uid } => uid.to_string(),
            #[cfg(windows)]
            Self::Windows { sid, .. } => sid.clone(),
        }
    }
}

/// Answers requests that also work while the VPN is paused and passes the
/// others on to [`dispatch_to_node`].
async fn dispatch(context: ControlContext, request: ControlRequest) -> Result<ControlResponse> {
    match request {
        ControlRequest::Status { known } => {
            let status = wait_for_status(&context, known).await;
            Ok(ControlResponse::ok(
                "status",
                Some(serde_json::to_value(status)?),
            ))
        }
        ControlRequest::SetPaused { paused } => {
            let (reply, result) = oneshot::channel();
            apply(&context, DaemonChange::Paused { paused, reply }, result).await?;
            let message = if paused {
                "Autachi VPN is paused"
            } else {
                "Autachi VPN is running"
            };
            Ok(ControlResponse::ok(message, None))
        }
        ControlRequest::NetworkKeyExport { selector } => {
            let selector = NetworkSelector::parse(&selector)?;
            let keys = network_keys::export(&context.config_dir, &selector)?;
            Ok(ControlResponse::ok(
                format!("keys of {}", keys.network),
                Some(serde_json::to_value(keys)?),
            ))
        }
        ControlRequest::NetworkKeyStore { root, signing } => {
            let network =
                network_keys::store(&context.config_dir, root.as_deref(), signing.as_deref())?;
            Ok(ControlResponse::ok(
                format!("stored network keys for {network}"),
                None,
            ))
        }
        ControlRequest::NetworkKeyInfo { network } => {
            let root = RootKey::load(&context.config_dir, &network)?;
            let signing_grant =
                SigningKey::load(&context.config_dir, &network)?.map(|key| key.grant.jws);
            Ok(ControlResponse::ok(
                "network key info",
                Some(serde_json::to_value(NetworkKeyInfoResponse {
                    network,
                    root: root.map(|key| RootKeyInfo {
                        id: key.grant.kid.to_hex(),
                        is_encrypted: key.file.is_encrypted(),
                    }),
                    signing_grant,
                })?),
            ))
        }
        ControlRequest::NetworkKeyDelete {
            selector,
            root,
            signing,
        } => {
            let selector = NetworkSelector::parse(&selector)?;
            let (network, deleted) =
                network_keys::delete(&context.config_dir, &selector, root, signing)?;
            let result = NetworkKeyDeleteResponse { network, deleted };
            Ok(ControlResponse::ok(
                format!("deleted keys for {}", result.network),
                Some(serde_json::to_value(result)?),
            ))
        }
        ControlRequest::ConfigLoad { yaml } => {
            let parsed = crate::config::parse_endpoint_config(&yaml)?;
            let (reply, result) = oneshot::channel();
            let change = ConfigChange {
                yaml,
                config: parsed.value,
                reply,
            };
            let applied = apply(&context, DaemonChange::Config(change), result).await?;
            let message = match applied {
                ConfigApplied::Unchanged => "loaded config, no setting changed",
                ConfigApplied::Restarted => "loaded config and restarted the VPN",
                ConfigApplied::Saved => "saved config, it applies when the VPN resumes",
            };
            Ok(ControlResponse::ok(message, None).with_warnings(parsed.warnings))
        }
        ControlRequest::ConfigDump => {
            let path = crate::config::config_file(&context.config_dir);
            let yaml = crate::fsutil::read_optional(&path)?.unwrap_or_default();
            Ok(ControlResponse::ok(
                "config",
                Some(serde_json::Value::String(yaml)),
            ))
        }
        ControlRequest::RelayKey => {
            let state_dir = crate::config::state_dir(&context.config_dir);
            let key = crate::hidden_relay::load_or_create_key(&state_dir)?;
            Ok(ControlResponse::ok(
                "relay public key",
                Some(serde_json::Value::String(key.public().to_base64())),
            ))
        }
        ControlRequest::SetOperator { id } => {
            set_operator(&context.config_dir, &id)?;
            Ok(ControlResponse::ok(format!("operator set to {id}"), None))
        }
        request => {
            // Waits while the node restarts.
            let guard = context.node.read().await;
            let node = guard
                .as_ref()
                .context("Autachi VPN is paused; resume it first (`autachi-vpn resume`)")?;
            dispatch_to_node(node, &context.config_dir, request).await
        }
    }
}

async fn dispatch_to_node(
    node: &NodeHandle,
    config_dir: &Path,
    request: ControlRequest,
) -> Result<ControlResponse> {
    match request {
        ControlRequest::Info => {
            let networks = node.networks.zone_infos();
            Ok(ControlResponse::ok(
                "node info",
                Some(serde_json::to_value(InfoResponse {
                    endpoint_id: node.endpoint_id,
                    ipv6: crate::Registry::derive_ip(node.endpoint_id),
                    networks,
                })?),
            ))
        }
        ControlRequest::ImportBundle {
            servers,
            devices,
            replace,
        } => {
            let replace = replace.as_deref().map(Fingerprint::from_hex).transpose()?;
            let outcome = node
                .networks
                .import_bundle(
                    &servers,
                    devices.as_deref(),
                    replace,
                    node.networks.self_id(),
                )
                .await?;
            Ok(ControlResponse::ok(
                format!("imported root {}", outcome.root),
                Some(serde_json::to_value(outcome)?),
            ))
        }
        ControlRequest::ExportNetwork { network } => {
            let (root, _) = resolve_network(&node.networks, &network)?;
            let yaml = node.networks.export_network_yaml(root)?;
            Ok(ControlResponse::ok(
                "exported network",
                Some(serde_json::Value::String(yaml)),
            ))
        }
        ControlRequest::ExportNetworkProfile { network, target } => {
            let (root, _) = resolve_network(&node.networks, &network)?;
            let target = target
                .map(|target| EndpointId::from_z32(&target))
                .transpose()
                .map_err(|e| anyhow::anyhow!("invalid target endpoint id: {e}"))?;
            let profile = node.networks.export_profile(root, target)?;
            Ok(ControlResponse::ok(
                "exported network profile",
                Some(serde_json::Value::String(profile)),
            ))
        }
        ControlRequest::List => Ok(ControlResponse::ok(
            "trusted zones",
            Some(serde_json::to_value(node.networks.zone_infos())?),
        )),
        ControlRequest::Show { network } => {
            let (root, name) = resolve_network(&node.networks, &network)?;
            let info = node
                .networks
                .zone_info(root)
                .with_context(|| format!("network {name} was removed"))?;
            Ok(ControlResponse::ok(
                format!("network {name}"),
                Some(serde_json::to_value(info)?),
            ))
        }
        ControlRequest::Refresh { network } => {
            let (root, _) = resolve_network(&node.networks, &network)?;
            let outcome = node.networks.refresh(root).await?;
            Ok(ControlResponse::ok(
                "refreshed zone",
                Some(serde_json::to_value(outcome)?),
            ))
        }
        ControlRequest::Remove { network } => {
            let (root, name) = resolve_network(&node.networks, &network)?;
            node.networks.remove(root)?;
            Ok(ControlResponse::ok(format!("Removed network {name}"), None))
        }
        ControlRequest::ImportNetworkYaml { yaml } => {
            let outcome = import_network_yaml(node, config_dir, &yaml).await?;
            Ok(ControlResponse::ok(
                format!("imported root {}", outcome.root),
                Some(serde_json::to_value(outcome)?),
            ))
        }
        ControlRequest::FirewallLoad { yaml } => {
            let warnings = node.policy.load_firewall(&yaml).await?;
            Ok(ControlResponse::ok("loaded firewall policy", None).with_warnings(warnings))
        }
        ControlRequest::FirewallDump => Ok(ControlResponse::ok(
            "firewall policy",
            Some(serde_json::Value::String(node.policy.firewall_document())),
        )),
        ControlRequest::RouteLoad { yaml } => {
            let warnings = node.policy.load_routes(&yaml).await?;
            Ok(ControlResponse::ok("loaded routing policy", None).with_warnings(warnings))
        }
        ControlRequest::RouteDump => Ok(ControlResponse::ok(
            "routing policy",
            Some(serde_json::Value::String(node.policy.routes_document())),
        )),
        _ => bail!("request doesn't need the node"),
    }
}

/// Hands `change` to the daemon and waits for its reply.
async fn apply<T>(
    context: &ControlContext,
    change: DaemonChange,
    reply: oneshot::Receiver<Result<T>>,
) -> Result<T> {
    let stopping = "the daemon is stopping";
    context.changes.send(change).await.ok().context(stopping)?;
    reply.await.context(stopping)?
}

/// The status as soon as it differs from `known`, or the unchanged one after
/// [`STATUS_TIMEOUT`].
async fn wait_for_status(context: &ControlContext, known: Option<DaemonStatus>) -> DaemonStatus {
    let timeout = tokio::time::sleep(STATUS_TIMEOUT);
    tokio::pin!(timeout);
    let mut node_changed = context.node_changed.subscribe();
    loop {
        node_changed.mark_unchanged();
        // Only the receivers are kept while waiting: the node can't stop
        // while someone uses it.
        let (status, receivers) = match context.node.read().await.as_ref() {
            Some(node) => {
                let mut stats = node.stats.clone();
                let mut domains = node.networks.domains_receiver();
                // Also announces new firewall rules.
                let networks = node.networks.network_changes();
                let ConnectionStats { active, dialing } = *stats.borrow_and_update();
                domains.mark_unchanged();
                let status = NodeStatus {
                    endpoint_id: node.endpoint_id,
                    ipv6: crate::Registry::derive_ip(node.endpoint_id),
                    connected: active,
                    connecting: dialing,
                    domains: node.networks.domains(),
                    servers_without_ports: node.policy.servers_without_ports(),
                };
                (Some(status), Some((stats, domains, networks)))
            }
            None => (None, None),
        };
        let status = DaemonStatus { node: status };
        if known.as_ref() != Some(&status) {
            return status;
        }
        let node_updated = async {
            match receivers {
                Some((mut stats, mut domains, mut networks)) => {
                    // An error means that the node stopped, which
                    // `node_changed` reports.
                    let changed = tokio::select! {
                        result = stats.changed() => result,
                        result = domains.changed() => result,
                        result = networks.changed() => result,
                    };
                    if changed.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = &mut timeout => return status,
            _ = node_changed.changed() => {}
            _ = node_updated => {}
        }
    }
}

/// The root and name of the trusted network matching a root key ID or
/// network name.
fn resolve_network(networks: &Networks, selector: &str) -> Result<(Fingerprint, String)> {
    let selector = NetworkSelector::parse(selector)?;
    let zone = networks
        .zone_for_selector(&selector)
        .with_context(|| format!("no trusted network matching {selector}"))?;
    let name = zone.snapshot().root.scope.name.clone();
    Ok((zone.fingerprint, name))
}

async fn import_network_yaml(
    node: &NodeHandle,
    config_dir: &Path,
    yaml: &str,
) -> Result<crate::networks::ZoneInfo> {
    let config = NetworkConfig::from_yaml(yaml)?;
    let signing = SigningKey::require(config_dir, &config.domain)?;
    config.verify(&signing.grant)?;
    let now = time::OffsetDateTime::now_utc();
    let (servers, devices) = config.sign(&signing.grant, &signing.file.secret_key()?, now)?;
    node.networks
        .import_bundle(
            &servers.jws,
            Some(&devices.jws),
            None,
            node.networks.self_id(),
        )
        .await
}

/// Reads the configured operator identifier.
pub fn operator_id(config_dir: &Path) -> Result<Option<String>> {
    let path = crate::config::state_dir(config_dir).join(OPERATOR_FILE);
    Ok(crate::fsutil::read_optional(&path)?
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty()))
}

/// Persists the operator identifier.
pub fn set_operator(config_dir: &Path, id: &str) -> Result<()> {
    let path = crate::config::state_dir(config_dir).join(OPERATOR_FILE);
    write_private(&path, format!("{id}\n"))
}

/// Sends a request to the daemon. The response may be a refusal; see
/// [`request_ok`].
pub async fn request(config_dir: &Path, request: ControlRequest) -> Result<ControlResponse> {
    #[cfg(windows)]
    let _ = config_dir;
    #[cfg(unix)]
    {
        let path = socket_path(config_dir);
        let stream = tokio::net::UnixStream::connect(&path)
            .await
            .with_context(|| {
                format!(
                    "Autachi VPN daemon is not running (cannot connect to {})",
                    path.display()
                )
            })?;
        request_on(stream, request).await
    }
    #[cfg(windows)]
    {
        let stream = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(r"\\.\pipe\autachi-vpn")
            .context("Autachi VPN daemon is not running")?;
        verify_pipe_owner(&stream)?;
        request_on(stream, request).await
    }
}

async fn request_on<S>(stream: S, request: ControlRequest) -> Result<ControlResponse>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut line = serde_json::to_string(&request)?;
    line.push('\n');
    write.write_all(line.as_bytes()).await?;
    write.flush().await?;
    let mut reader = BufReader::new(read);
    let response = tokio::time::timeout(IO_TIMEOUT, read_line_bounded(&mut reader))
        .await
        .context("control response timed out")??
        .context("control connection closed")?;
    serde_json::from_str(&response).context("invalid control response")
}

/// Sends a request to the daemon and fails with the daemon's message when it
/// refuses the request.
pub async fn request_ok(config_dir: &Path, request: ControlRequest) -> Result<ControlResponse> {
    let response = self::request(config_dir, request).await?;
    if !response.ok {
        bail!("{}", response.message);
    }
    Ok(response)
}

/// Like [`request_ok`], returning the response data.
pub async fn request_data<T: DeserializeOwned>(
    config_dir: &Path,
    request: ControlRequest,
) -> Result<T> {
    let response = request_ok(config_dir, request).await?;
    Ok(serde_json::from_value(
        response.data.context("control response had no data")?,
    )?)
}

/// Whether a live daemon control channel is reachable.
pub fn is_available(config_dir: &Path) -> bool {
    #[cfg(windows)]
    let _ = config_dir;
    #[cfg(unix)]
    {
        let path = socket_path(config_dir);
        std::os::unix::net::UnixStream::connect(path).is_ok()
    }
    #[cfg(windows)]
    {
        tokio::net::windows::named_pipe::ClientOptions::new()
            .open(r"\\.\pipe\autachi-vpn")
            .is_ok_and(|stream| verify_pipe_owner(&stream).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_open_and_mutations_are_not() {
        assert!(ControlRequest::Info.is_open_read());
        assert!(ControlRequest::FirewallDump.is_open_read());
        assert!(
            !ControlRequest::FirewallLoad {
                yaml: String::new()
            }
            .is_open_read()
        );
        assert!(!ControlRequest::SetOperator { id: "1".into() }.is_open_read());
    }

    #[cfg(unix)]
    struct TestDaemon {
        dir: tempfile::TempDir,
        shutdown: CancellationToken,
        control: tokio::task::JoinHandle<()>,
        node: Arc<RwLock<Option<NodeHandle>>>,
        node_changed: watch::Sender<()>,
        stats: watch::Sender<ConnectionStats>,
        changes: mpsc::Receiver<DaemonChange>,
    }

    #[cfg(unix)]
    impl TestDaemon {
        async fn start() -> Self {
            use crate::policy::{AlpnState, PolicyFiles, PolicyTargets};
            use crate::{AccessControl, PolicyDocuments, Registry};

            let temp = tempfile::TempDir::new().unwrap();
            let dir = temp.path();
            let networks = Networks::load(dir).unwrap();
            let access = Arc::new(AccessControl::new(Vec::new(), Default::default()));
            let proxy = crate::localhost_proxy::LocalhostProxy::bind(
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                &crate::LocalhostPorts::none(),
            )
            .await;
            let policy = PolicyRuntime::new(
                access,
                PolicyTargets {
                    registry: Arc::new(Registry::new()),
                    networks: networks.clone(),
                    proxy: Arc::new(proxy),
                    relay_pool: iroh_utils::RelayPool::new(iroh_utils::RelayPoolOptions {
                        identity: iroh_utils::NodeIdentity::new(iroh::SecretKey::generate()),
                        reachable: false,
                        targets: None,
                        hold: None,
                    }),
                    mdns: None,
                    alpns: AlpnState::new(false),
                    os_routes_tun: None,
                },
                Some(PolicyFiles::in_state_dir(&crate::config::state_dir(dir))),
                PolicyDocuments::empty(),
            );
            let (changes_tx, changes) = mpsc::channel(1);
            let shutdown = CancellationToken::new();
            let stats = watch::Sender::new(ConnectionStats::default());
            let context = ControlContext {
                config_dir: dir.to_path_buf(),
                node: Arc::new(RwLock::new(Some(NodeHandle {
                    networks,
                    policy,
                    endpoint_id: iroh::SecretKey::generate().public(),
                    stats: stats.subscribe(),
                }))),
                node_changed: watch::Sender::new(()),
                changes: changes_tx,
            };
            let node = context.node.clone();
            let node_changed = context.node_changed.clone();
            let control = spawn(context, shutdown.clone());
            for _ in 0..100 {
                if is_available(dir) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            Self {
                dir: temp,
                shutdown,
                control,
                changes,
                node,
                node_changed,
                stats,
            }
        }

        fn dir(&self) -> &Path {
            self.dir.path()
        }

        fn grant_operator(&self) {
            let operator = nix::unistd::Uid::current().as_raw().to_string();
            set_operator(self.dir(), &operator).unwrap();
        }

        async fn request(&self, request: ControlRequest) -> ControlResponse {
            super::request(self.dir(), request).await.unwrap()
        }

        async fn stop(self) {
            self.shutdown.cancel();
            let _ = self.control.await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn policy_load_is_authorized_persisted_and_dumpable() {
        let daemon = TestDaemon::start().await;
        daemon.grant_operator();
        let yaml = "firewall:\n  - ports: 22\n    networks: all\n";
        let response = daemon
            .request(ControlRequest::FirewallLoad { yaml: yaml.into() })
            .await;
        assert!(response.ok, "{}", response.message);

        let dumped = daemon.request(ControlRequest::FirewallDump).await;
        assert_eq!(dumped.data, Some(yaml.into()));
        assert!(
            crate::config::state_dir(daemon.dir())
                .join("firewall.yaml")
                .is_file()
        );
        daemon.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mutations_require_the_operator() {
        let daemon = TestDaemon::start().await;
        assert!(daemon.request(ControlRequest::Info).await.ok);
        let yaml = String::new();
        for request in [
            ControlRequest::FirewallLoad { yaml: yaml.clone() },
            ControlRequest::ConfigLoad { yaml },
            ControlRequest::ConfigDump,
        ] {
            let denied = daemon.request(request).await;
            assert!(!denied.ok);
            assert!(denied.message.contains("permission denied"));
        }
        daemon.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn status_waits_for_changes_and_reports_a_pause() {
        let daemon = TestDaemon::start().await;
        let status = async |known: Option<DaemonStatus>| -> DaemonStatus {
            request_data(daemon.dir(), ControlRequest::Status { known })
                .await
                .unwrap()
        };
        let idle = status(None).await;
        assert_eq!(idle.node.as_ref().unwrap().connected, 0);

        let soon = std::time::Duration::from_millis(50);
        let (connected, ()) = tokio::join!(status(Some(idle)), async {
            tokio::time::sleep(soon).await;
            daemon.stats.send_replace(ConnectionStats {
                active: 1,
                dialing: 0,
            });
        });
        assert_eq!(connected.node.as_ref().unwrap().connected, 1);

        let (paused, ()) = tokio::join!(status(Some(connected)), async {
            tokio::time::sleep(soon).await;
            *daemon.node.write().await = None;
            daemon.node_changed.send_replace(());
        });
        assert_eq!(paused, DaemonStatus { node: None });
        let refused = daemon.request(ControlRequest::List).await;
        assert!(refused.message.contains("paused"), "{}", refused.message);
        daemon.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn config_load_answers_with_the_result_of_the_change() {
        let mut daemon = TestDaemon::start().await;
        daemon.grant_operator();

        // Never reaches the daemon.
        let invalid = daemon
            .request(ControlRequest::ConfigLoad {
                yaml: "mtu: many\n".into(),
            })
            .await;
        assert!(!invalid.ok);
        assert!(daemon.changes.try_recv().is_err());

        for (applied, expected) in [
            (Ok(ConfigApplied::Restarted), Ok("restarted")),
            (Ok(ConfigApplied::Unchanged), Ok("no setting changed")),
            (Err(anyhow::anyhow!("port in use")), Err("port in use")),
        ] {
            let request = ControlRequest::ConfigLoad {
                yaml: "mtu: 1400\nunknown: 1\n".into(),
            };
            let dir = daemon.dir().to_path_buf();
            let (response, ()) = tokio::join!(super::request(&dir, request), async {
                let Some(DaemonChange::Config(change)) = daemon.changes.recv().await else {
                    panic!("expected a config change");
                };
                assert_eq!(change.config.mtu, 1400);
                change.reply.send(applied).unwrap();
            });
            let response = response.unwrap();
            let (ok, message) = match expected {
                Ok(message) => (true, message),
                Err(message) => (false, message),
            };
            assert_eq!(response.ok, ok);
            assert!(response.message.contains(message), "{}", response.message);
            assert_eq!(response.warnings.len(), usize::from(ok));
        }
        daemon.stop().await;
    }
}
