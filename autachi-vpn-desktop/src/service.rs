//! Following the state of the daemon.

use crate::texts;
use autachi_vpn::control::{ControlRequest, DaemonStatus, request_data};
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

    /// This device's EndpointID, if the VPN runs.
    pub fn endpoint_id(&self) -> Option<String> {
        match self {
            Self::Available(DaemonStatus { node: Some(node) }) => Some(node.endpoint_id.to_z32()),
            _ => None,
        }
    }

    /// The networks where this device is a server without open ports.
    pub fn servers_without_ports(&self) -> &[String] {
        match self {
            Self::Available(DaemonStatus { node: Some(node) }) => &node.servers_without_ports,
            _ => &[],
        }
    }

    /// One line for the tray menu and the window.
    pub fn summary(&self) -> String {
        match self {
            Self::Unknown => texts::service_connecting().into(),
            Self::Unavailable(_) => texts::service_unavailable().into(),
            Self::Available(DaemonStatus { node: None }) => texts::paused().into(),
            Self::Available(DaemonStatus { node: Some(node) }) => match node.connected {
                0 => texts::connected_peers(texts::none()),
                peers => texts::connected_peers(peers),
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
