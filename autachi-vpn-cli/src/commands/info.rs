use super::request_data;
use anyhow::Result;
use autachi_vpn::control::{ControlRequest, InfoResponse};

/// Shows the node identity and the trusted networks.
pub async fn run(config_dir: &std::path::Path) -> Result<()> {
    let info: InfoResponse = request_data(config_dir, ControlRequest::Info).await?;
    println!("EndpointID: {}", info.endpoint_id.to_z32());
    println!("IPv6:       {}", info.ipv6);
    println!();
    println!("Networks:");
    println!();
    super::network::print_network_list(&info.networks);
    Ok(())
}
