//! Following the state of the daemon.

use peerlan::control::{ControlRequest, DaemonStatus, request_data};
use std::path::Path;
use std::time::Duration;

/// Limits how often a status that changes all the time is shown.
const MIN_INTERVAL: Duration = Duration::from_millis(500);
const RETRY_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq)]
pub enum ServiceState {
    /// Not asked yet.
    Unknown,
    /// The daemon doesn't answer, with the reason.
    Unavailable(String),
    Available(DaemonStatus),
}

impl ServiceState {
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Available(DaemonStatus { node: Some(_) }))
    }

    pub fn is_paused(&self) -> bool {
        matches!(self, Self::Available(DaemonStatus { node: None }))
    }

    /// One line for the tray menu and the window.
    pub fn summary(&self) -> String {
        match self {
            Self::Unknown => "Connecting to the PeerLAN service…".into(),
            Self::Unavailable(_) => "The PeerLAN service isn't running".into(),
            Self::Available(DaemonStatus { node: None }) => "Paused".into(),
            Self::Available(DaemonStatus { node: Some(node) }) => match node.connected {
                0 => "Running, no open connections".into(),
                1 => "Connected to 1 peer".into(),
                peers => format!("Connected to {peers} peers"),
            },
        }
    }
}

/// Reports the state now and whenever it changes, forever.
pub async fn watch(config_dir: &Path, mut report: impl FnMut(ServiceState)) {
    let mut last = ServiceState::Unknown;
    loop {
        let known = match &last {
            ServiceState::Available(status) => Some(status.clone()),
            _ => None,
        };
        let (state, pause) = match request_data(config_dir, ControlRequest::Status { known }).await
        {
            Ok(status) => (ServiceState::Available(status), MIN_INTERVAL),
            Err(e) => (ServiceState::Unavailable(format!("{e:#}")), RETRY_INTERVAL),
        };
        if state != last {
            report(state.clone());
            last = state;
        }
        tokio::time::sleep(pause).await;
    }
}
