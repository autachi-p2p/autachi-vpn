use crate::PolicyCommand;
use anyhow::{Context, Result, bail};
use peerlan::control::ControlRequest;
use std::io::Read;
use std::path::{Path, PathBuf};

/// One of the two daemon-owned policy documents.
#[derive(Clone, Copy)]
pub enum Document {
    Firewall,
    Routes,
}

pub async fn run(config_dir: &Path, document: Document, command: PolicyCommand) -> Result<()> {
    match command {
        PolicyCommand::Load { file, empty } => {
            let empty_doc = match document {
                Document::Firewall => peerlan::config::EMPTY_FIREWALL,
                Document::Routes => peerlan::config::EMPTY_ROUTES,
            };
            let yaml = load_document(file, empty, empty_doc)?;
            let request = match document {
                Document::Firewall => ControlRequest::FirewallLoad { yaml },
                Document::Routes => ControlRequest::RouteLoad { yaml },
            };
            let response = super::request(config_dir, request).await?;
            for warning in &response.warnings {
                eprintln!("warning: {warning}");
            }
            println!("{}", response.message);
            Ok(())
        }
        PolicyCommand::Dump { out } => {
            let request = match document {
                Document::Firewall => ControlRequest::FirewallDump,
                Document::Routes => ControlRequest::RouteDump,
            };
            let text: String = super::request_data(config_dir, request).await?;
            match out {
                Some(path) => {
                    if let Some(parent) = path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&path, text)
                        .with_context(|| format!("failed to write {}", path.display()))?;
                    println!("Wrote {}", path.display());
                }
                None => print!("{text}"),
            }
            Ok(())
        }
    }
}

fn load_document(file: Option<PathBuf>, empty: bool, empty_doc: &str) -> Result<String> {
    match (file, empty) {
        (Some(_), true) => bail!("pass either a file or --empty, not both"),
        (None, false) => bail!("pass a YAML file or --empty"),
        (None, true) => Ok(empty_doc.to_string()),
        (Some(path), false) if path == Path::new("-") => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            Ok(text)
        }
        (Some(path), false) => std::fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display())),
    }
}
