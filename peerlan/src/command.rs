//! Running external system tools (route, DNS and service configuration).

use anyhow::{Context, Result, bail};
use std::process::Output;

/// Runs `program` with `args` and fails, with its stderr, unless it exits
/// successfully.
#[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
pub(crate) fn run(program: &str, args: &[&str]) -> Result<()> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to run {program}"))?;
    check(program, args, output)
}

/// Async variant of [`run`] for code running on the tokio runtime.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) async fn run_async(program: &str, args: &[&str]) -> Result<()> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .with_context(|| format!("failed to run {program}"))?;
    check(program, args, output)
}

fn check(program: &str, args: &[&str], output: Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    bail!("{program} {} failed: {}", args.join(" "), stderr.trim())
}
