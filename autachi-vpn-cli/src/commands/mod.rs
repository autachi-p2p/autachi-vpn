pub mod document;
pub mod info;
pub mod network;
pub mod operator;
mod password;
pub mod serve;
pub mod service;
#[cfg(windows)]
pub mod windows_service;

pub use autachi_vpn::control::{request_data, request_ok as request};
