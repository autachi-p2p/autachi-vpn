//! Wire format of network sync.
//!
//! Every stream starts with one length-prefixed JSON message (u32 big-endian
//! length). The connection initiator opens one control stream that starts
//! with a [`Summary`]; both sides then send further summaries on it whenever
//! their wants or offers change. Snapshots are pulled on separate short
//! streams that start with a [`Fetch`] and carry exactly one
//! [`FetchResponse`].

use super::super::snapshot::SnapshotVersions;
use super::super::{Fingerprint, NETWORK_SYNC_ALPN};
use super::SYNC_TIMEOUT;
use anyhow::{Context, Result};
use futures::StreamExt;
use iroh::EndpointId;
use iroh::endpoint::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};

/// Control messages only carry fingerprints and summaries.
pub(super) const MAX_CONTROL_MESSAGE: usize = 1024 * 1024;
pub(super) const MAX_FETCH_REQUEST: usize = 64 * 1024;
/// A fetch response can carry both signed snapshots of one network.
pub(super) const MAX_FETCH_RESPONSE: usize = 16 * 1024 * 1024;

/// Neither side needs the connection any more.
pub(super) const CLOSE_NOT_NEEDED: u32 = 1;
/// Both sides opened a connection; the tie-break closed this one.
pub(super) const CLOSE_DUPLICATE: u32 = 2;
/// The remote violated the sync protocol.
pub(super) const CLOSE_PROTOCOL: u32 = 3;

/// The first message of a stream; later control-stream messages are
/// summaries as well.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum Message {
    Summary(Summary),
    Fetch(Fetch),
}

/// The sender's sync state towards the receiver.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(super) struct Summary {
    /// Networks the sender wants updates for from the receiver. They only
    /// name networks in which the receiver is a seed or server.
    #[serde(default)]
    pub(super) want: BTreeSet<Fingerprint>,
    /// What the sender offers for each network in the receiver's latest
    /// `want`.
    #[serde(default)]
    pub(super) offer: BTreeMap<Fingerprint, Offer>,
    /// Whether the sender still selects the receiver. The connection closes
    /// once neither side does.
    pub(super) keep_open: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Offer {
    /// The sender serves this network to the receiver. The clients
    /// list is only offered when the receiver may fetch them.
    Available(SnapshotVersions),
    Rejected {
        reason: SyncReject,
    },
}

/// Pulls one network. `have` lists the requester's current snapshots, so
/// the response only carries newer ones.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Fetch {
    /// Root key ID or network name.
    pub(super) network: String,
    #[serde(default)]
    pub(super) have: SnapshotVersions,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub(super) enum FetchResponse {
    /// The snapshots that are newer than the requester's. Both are absent
    /// when the requester is up to date.
    Network(FetchedNetwork),
    Rejected(SyncReject),
}

/// Signed clients and servers snapshots of one network, called `members` and
/// `dns` in the protocol.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchedNetwork {
    #[serde(rename = "members")]
    pub clients: Option<String>,
    #[serde(rename = "dns")]
    pub servers: Option<String>,
}

/// Why a peer does not serve a network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SyncReject {
    InvalidRequest,
    /// The peer does not trust the network.
    UnknownNetwork,
    /// The network does not authorize the requester (yet).
    NotAuthorized,
    /// The peer is not a seed or server for the network, its grants are not
    /// valid, or it does not stream right now.
    NotServing,
}

impl fmt::Display for SyncReject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRequest => "invalid sync request",
            Self::UnknownNetwork => "peer does not trust the requested network",
            Self::NotAuthorized => "peer does not authorize this endpoint for the network",
            Self::NotServing => "peer is not serving the network",
        })
    }
}

pub(super) async fn connect_sync(
    endpoint: &iroh::Endpoint,
    peer: EndpointId,
) -> Result<Connection> {
    timeout(SYNC_TIMEOUT, endpoint.connect(peer, NETWORK_SYNC_ALPN))
        .await
        .context("network sync connect timed out")?
        .with_context(|| format!("failed to connect to network peer {}", peer.to_z32()))
}

pub(super) async fn open_stream(conn: &Connection) -> Result<(SendStream, RecvStream)> {
    timeout(SYNC_TIMEOUT, conn.open_bi())
        .await
        .context("network sync stream open timed out")?
        .context("failed to open network sync stream")
}

/// Reads length-prefixed messages of at most `max` bytes.
pub(super) type MessageReader<R> = FramedRead<R, LengthDelimitedCodec>;

pub(super) fn message_reader<R: AsyncRead>(recv: R, max: usize) -> MessageReader<R> {
    LengthDelimitedCodec::builder()
        .max_frame_length(max)
        .new_read(recv)
}

pub(super) async fn write_message<W: AsyncWrite + Unpin, T: Serialize>(
    send: &mut W,
    value: &T,
) -> Result<()> {
    let message = serde_json::to_vec(value).context("failed to serialize sync message")?;
    anyhow::ensure!(
        message.len() <= MAX_FETCH_RESPONSE,
        "sync message too large"
    );
    let len = u32::try_from(message.len()).context("sync message too large")?;
    timeout(SYNC_TIMEOUT, async {
        send.write_u32(len).await?;
        send.write_all(&message).await?;
        send.flush().await
    })
    .await
    .context("writing sync message timed out")??;
    Ok(())
}

/// Reads the next message. Cancel-safe: a partially received message stays
/// buffered when another `select!` branch wins.
pub(super) async fn read_message<R: AsyncRead + Unpin, T: DeserializeOwned>(
    recv: &mut MessageReader<R>,
) -> Result<T> {
    let message = recv
        .next()
        .await
        .context("network sync stream closed")?
        .context("invalid sync message")?;
    serde_json::from_slice(&message).context("invalid network sync message")
}

pub(super) fn close(conn: &Connection, code: u32, reason: &[u8]) {
    conn.close(VarInt::from(code), reason);
}

/// Whether a closed connection ended on purpose rather than by failure.
pub(super) fn is_intentional_close(error: &ConnectionError) -> bool {
    match error {
        ConnectionError::LocallyClosed => true,
        ConnectionError::ApplicationClosed(close) => {
            close.error_code == VarInt::from(CLOSE_NOT_NEEDED)
                || close.error_code == VarInt::from(CLOSE_DUPLICATE)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip() {
        let fingerprint = Fingerprint::from_bytes([7; 32]);
        let messages = [
            Message::Summary(Summary {
                want: BTreeSet::from([fingerprint]),
                offer: BTreeMap::from([
                    (fingerprint, Offer::Available(SnapshotVersions::default())),
                    (
                        Fingerprint::from_bytes([8; 32]),
                        Offer::Rejected {
                            reason: SyncReject::NotAuthorized,
                        },
                    ),
                ]),
                keep_open: true,
            }),
            Message::Fetch(Fetch {
                network: "example.peerlan".into(),
                have: SnapshotVersions::default(),
            }),
        ];
        for message in messages {
            let json = serde_json::to_string(&message).unwrap();
            assert_eq!(serde_json::from_str::<Message>(&json).unwrap(), message);
        }
        for response in [
            FetchResponse::Network(FetchedNetwork::default()),
            FetchResponse::Rejected(SyncReject::UnknownNetwork),
        ] {
            let json = serde_json::to_string(&response).unwrap();
            assert_eq!(
                serde_json::from_str::<FetchResponse>(&json).unwrap(),
                response
            );
        }
    }
}
