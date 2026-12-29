use anyhow::Result;
use autachi_vpn::config;
use autachi_vpn::control::{ControlRequest, is_available, request};
use autachi_vpn::service;
use std::time::Duration;

pub async fn install(connection_stats: bool) -> Result<()> {
    if service::is_installed() {
        println!("Service is already installed.");
        println!("To reinstall: sudo autachi-vpn uninstall && sudo autachi-vpn install");
        return Ok(());
    }

    println!("Installing Autachi VPN as a system service...");
    println!();

    let result = service::install(connection_stats)?;

    println!("  Binary:     {}", result.binary.display());
    println!("  Unit file:  {}", result.unit_path.display());
    println!("  Config dir: {}", result.config_dir.display());
    if connection_stats {
        println!("  Stats:      connection statistics enabled (journalctl -u autachi-vpn -f)");
    }
    grant_operator(result.config_dir).await?;

    println!();
    println!("Service installed and running.");
    println!();
    println!("Manage the service:");
    println!("  sudo autachi-vpn uninstall        Stop and remove the service");
    println!("  sudo autachi-vpn uninstall --purge Also delete system config");

    Ok(())
}

/// Grants `$SUDO_USER` operator access after a fresh install, so the rest of
/// the CLI works without sudo.
async fn grant_operator(config_dir: std::path::PathBuf) -> Result<()> {
    #[cfg(unix)]
    let (user, id) = {
        let Ok(user) = std::env::var("SUDO_USER") else {
            return Ok(());
        };
        if user == "root" {
            return Ok(());
        }
        let id = match nix::unistd::User::from_name(&user)? {
            Some(entry) => entry.uid.as_raw().to_string(),
            None => return Ok(()),
        };
        (user, id)
    };
    #[cfg(windows)]
    let (user, id) = (
        std::env::var("USERNAME").unwrap_or_else(|_| "operator".into()),
        autachi_vpn::control::windows_current_user_sid()?,
    );

    // The service may still be starting; operator granting is best-effort.
    for _ in 0..100 {
        if is_available(&config_dir) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !is_available(&config_dir) {
        println!(
            "  Operator:   not granted (daemon not reachable yet; run: sudo autachi-vpn operator set {user})"
        );
        return Ok(());
    }
    let response = request(&config_dir, ControlRequest::SetOperator { id }).await?;
    if response.ok {
        println!("  Operator:   {user} (no sudo needed for daily commands)");
    } else {
        println!("  Operator:   not granted ({})", response.message);
    }
    Ok(())
}

pub fn uninstall(purge: bool) -> Result<()> {
    if !service::is_installed() {
        println!("Service is not installed.");
        return Ok(());
    }

    println!("Removing Autachi VPN system service...");
    service::uninstall(purge)?;
    println!("Service removed.");

    if purge {
        println!("System config directory purged.");
    } else {
        println!(
            "Config preserved at {}. Use --purge to remove it.",
            config::system_config_dir().display()
        );
    }

    Ok(())
}
