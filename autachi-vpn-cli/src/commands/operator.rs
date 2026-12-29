#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
use autachi_vpn::control::ControlRequest;
use std::path::Path;

/// Resolves a local user name to the identifier the daemon compares against
/// the peer credentials.
pub async fn set(config_dir: &Path, user: &str) -> Result<()> {
    let id = operator_id(user)?;
    let response = super::request(config_dir, ControlRequest::SetOperator { id }).await?;
    println!("{}", response.message);
    Ok(())
}

#[cfg(unix)]
fn operator_id(user: &str) -> Result<String> {
    if user.chars().all(|c| c.is_ascii_digit()) {
        return Ok(user.to_string());
    }
    let entry = nix::unistd::User::from_name(user)
        .with_context(|| format!("failed to look up user {user}"))?
        .with_context(|| format!("unknown user {user}"))?;
    Ok(entry.uid.as_raw().to_string())
}

#[cfg(windows)]
fn operator_id(user: &str) -> Result<String> {
    if user.starts_with("S-") {
        Ok(user.to_string())
    } else {
        autachi_vpn::control::windows_account_sid(user)
    }
}
