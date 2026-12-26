pub mod document;
pub mod info;
pub mod network;
pub mod operator;
pub mod serve;
pub mod service;
#[cfg(windows)]
pub mod windows_service;

use anyhow::{Context, Result, bail};
use peerlan::control::{ControlRequest, ControlResponse};
use serde::de::DeserializeOwned;
use std::path::Path;

/// Sends a request to the daemon and fails with the daemon's message when it
/// refuses the request.
pub async fn request(config_dir: &Path, request: ControlRequest) -> Result<ControlResponse> {
    let response = peerlan::control::request(config_dir, request).await?;
    if !response.ok {
        bail!("{}", response.message);
    }
    Ok(response)
}

/// Like [`request`], returning the response data.
pub async fn request_data<T: DeserializeOwned>(
    config_dir: &Path,
    request: ControlRequest,
) -> Result<T> {
    let response = self::request(config_dir, request).await?;
    Ok(serde_json::from_value(
        response.data.context("control response had no data")?,
    )?)
}
