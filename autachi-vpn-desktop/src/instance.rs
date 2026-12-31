//! Makes sure that only one tray icon runs per user: starting the app again
//! or opening a network profile asks the running one to open its window.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};

/// Longer messages can't be one of ours.
const MAX_MESSAGE_BYTES: u64 = 64 * 1024;

/// The message to the running instance, also sent from the tray to its window.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OpenWindow {
    /// The network profile to join with.
    pub file: Option<PathBuf>,
}

impl OpenWindow {
    pub fn to_line(&self) -> String {
        let mut line = serde_json::to_string(self).expect("the message is valid JSON");
        line.push('\n');
        line
    }
}

/// Listens for messages of later instances.
pub struct Listener(platform::Listener);

/// Passes `message` on to the running instance. If there is none, returns the
/// listener that makes this process the running one.
pub async fn send_or_listen(message: Option<&OpenWindow>) -> Result<Option<Listener>> {
    if let Some(mut stream) = platform::connect().await {
        if let Some(message) = message {
            stream.write_all(message.to_line().as_bytes()).await?;
            stream.shutdown().await?;
        }
        return Ok(None);
    }
    Ok(Some(Listener(platform::listen()?)))
}

impl Listener {
    pub async fn run(mut self, on_message: impl Fn(OpenWindow)) -> Result<()> {
        loop {
            // Another program may connect and send nothing or garbage.
            if let Ok(message) = read_message(self.0.accept().await?).await {
                on_message(message);
            }
        }
    }
}

async fn read_message(stream: impl AsyncRead + Unpin) -> Result<OpenWindow> {
    let mut line = String::new();
    let mut reader = BufReader::new(stream.take(MAX_MESSAGE_BYTES));
    let timeout = std::time::Duration::from_secs(2);
    tokio::time::timeout(timeout, reader.read_line(&mut line))
        .await
        .context("no message")??;
    Ok(serde_json::from_str(&line)?)
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::{UnixListener, UnixStream};

    pub struct Listener(UnixListener);

    impl Listener {
        pub async fn accept(&mut self) -> Result<UnixStream> {
            Ok(self.0.accept().await?.0)
        }
    }

    pub async fn connect() -> Option<UnixStream> {
        UnixStream::connect(socket().ok()?).await.ok()
    }

    pub fn listen() -> Result<Listener> {
        let path = socket()?;
        let dir = path.parent().context("the socket has no directory")?;
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        // Left over from an instance that crashed: nobody answered on it.
        let _ = std::fs::remove_file(&path);
        Ok(Listener(UnixListener::bind(&path)?))
    }

    fn socket() -> Result<PathBuf> {
        let dir = dirs::runtime_dir().or_else(dirs::cache_dir);
        let dir = dir.context("the user has no cache directory")?;
        Ok(dir.join("autachi-vpn-desktop").join("app.sock"))
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    pub struct Listener(NamedPipeServer);

    impl Listener {
        pub async fn accept(&mut self) -> Result<NamedPipeServer> {
            self.0.connect().await?;
            let next = ServerOptions::new().create(pipe())?;
            Ok(std::mem::replace(&mut self.0, next))
        }
    }

    pub async fn connect() -> Option<NamedPipeClient> {
        ClientOptions::new().read(false).open(pipe()).ok()
    }

    pub fn listen() -> Result<Listener> {
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(pipe())?;
        Ok(Listener(server))
    }

    /// By default, only the user who created a pipe can write to it.
    fn pipe() -> String {
        let user = std::env::var("USERNAME").unwrap_or_default();
        format!(r"\\.\pipe\autachi-vpn-desktop-{user}")
    }
}
