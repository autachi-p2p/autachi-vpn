use super::protocol::{Fetch, FetchResponse, SyncReject};
use super::session::fetch_response;
use super::*;
use crate::networks::{
    ClientsJws, Device, GrantPolicy, GrantSecretKey, NetworkRelays, RootGrant, ServersJws,
    SigningGrant,
};
use iroh::address_lookup::EndpointData;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::RelayMode;
use iroh::endpoint::presets::Minimal;
use iroh::endpoint_info::EndpointInfo;
use iroh::{Endpoint, SecretKey, TransportAddr};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicUsize, Ordering};
use time::OffsetDateTime;

/// One signed network with its keys.
struct TestNetwork {
    name: String,
    root_key: GrantSecretKey,
    signing_key: GrantSecretKey,
    root: RootGrant,
    signing: SigningGrant,
}

impl TestNetwork {
    fn new(name: &str, seeds: &[EndpointId], created_at: OffsetDateTime) -> Self {
        let root_key = GrantSecretKey::generate();
        let root = RootGrant::generate(name, None, None, &root_key).unwrap();
        let signing_key = GrantSecretKey::generate();
        let signing = sign_grant(&root, &root_key, &signing_key, seeds, created_at);
        Self {
            name: name.into(),
            root_key,
            signing_key,
            root,
            signing,
        }
    }

    /// Re-signs the network with a new signing grant (e.g. new seeds).
    fn regrant(&mut self, seeds: &[EndpointId], created_at: OffsetDateTime) {
        self.signing = sign_grant(
            &self.root,
            &self.root_key,
            &self.signing_key,
            seeds,
            created_at,
        );
    }

    /// Servers snapshot that lists `servers` with a DNS name.
    fn servers(&self, version: OffsetDateTime, servers: &[EndpointId]) -> ServersJws {
        let domain = self.root.scope.domain.clone();
        let mut yaml = format!(
            "dns_records:\n  - name: {domain}\n    type: A\n    value: 192.0.2.10\nservers:\n"
        );
        if servers.is_empty() {
            yaml = yaml.replace("servers:", "servers: []");
        }
        for (index, server) in servers.iter().enumerate() {
            yaml.push_str(&format!(
                "  - dns: s{index}.{domain}\n    endpoint: {}\n",
                server.to_z32()
            ));
        }
        ServersJws::sign(&yaml, version, &self.signing, &self.signing_key).unwrap()
    }

    fn clients(&self, version: OffsetDateTime, clients: &[EndpointId]) -> ClientsJws {
        let devices = clients
            .iter()
            .map(|client| Device {
                description: "client".into(),
                endpoint: *client,
                seed: Default::default(),
                dns: Default::default(),
            })
            .collect();
        ClientsJws::sign_devices(devices, version, &self.signing, &self.signing_key).unwrap()
    }
}

fn sign_grant(
    root: &RootGrant,
    root_key: &GrantSecretKey,
    signing_key: &GrantSecretKey,
    seeds: &[EndpointId],
    created_at: OffsetDateTime,
) -> SigningGrant {
    SigningGrant::sign(
        root,
        root_key,
        signing_key,
        &GrantPolicy::new(seeds, false, NetworkRelays::N0),
        created_at,
        None,
        None,
    )
    .unwrap()
}

/// A test node with its own trust store and endpoint.
struct Node {
    key: SecretKey,
    id: EndpointId,
    networks: Arc<Networks>,
    endpoint: Option<Endpoint>,
    lookup: MemoryLookup,
    accepted: Arc<AtomicUsize>,
    shutdown: CancellationToken,
    _dir: tempfile::TempDir,
}

impl Node {
    fn new() -> Self {
        let key = SecretKey::generate();
        let dir = tempfile::TempDir::new().unwrap();
        Self {
            id: key.public(),
            key,
            networks: Networks::load(dir.path()).unwrap(),
            endpoint: None,
            lookup: MemoryLookup::new(),
            accepted: Arc::new(AtomicUsize::new(0)),
            shutdown: CancellationToken::new(),
            _dir: dir,
        }
    }

    async fn import(&self, servers: &ServersJws, clients: Option<&ClientsJws>) -> Arc<Zone> {
        self.networks
            .import_bundle(
                &servers.jws,
                clients.map(|clients| clients.jws.as_str()),
                None,
                None,
            )
            .await
            .unwrap();
        self.networks.zone(servers.signing.root.kid).unwrap()
    }

    /// Binds the endpoint and accepts sync connections. With `manager` the
    /// node also runs its own sync manager.
    async fn start(&mut self, manager: bool) {
        let endpoint = Endpoint::builder(Minimal)
            .secret_key(self.key.clone())
            .relay_mode(RelayMode::Disabled)
            .address_lookup(self.lookup.clone())
            .bind()
            .await
            .unwrap();
        self.networks.attach_endpoint(
            Arc::new(endpoint.clone()),
            self.id,
            crate::policy::AlpnState::new(false),
        );
        if manager {
            self.networks.spawn_sync_tasks(self.shutdown.clone());
        }
        let networks = self.networks.clone();
        let accepted = self.accepted.clone();
        let accept_endpoint = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accept_endpoint.accept().await {
                let Ok(conn) = incoming.await else {
                    continue;
                };
                if conn.alpn() == super::super::NETWORK_SYNC_ALPN {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    let networks = networks.clone();
                    tokio::spawn(async move {
                        let _ = networks.handle_sync_connection(conn).await;
                    });
                }
            }
        });
        self.endpoint = Some(endpoint);
    }

    fn knows(&self, other: &Node) {
        let endpoint = other.endpoint.as_ref().expect("start the node first");
        self.lookup.set_endpoint_info(EndpointInfo::from_parts(
            other.id,
            EndpointData::from_iter(local_addrs(endpoint)),
        ));
    }

    async fn stop(self) {
        self.shutdown.cancel();
        if let Some(endpoint) = self.endpoint {
            endpoint.close().await;
        }
    }
}

fn local_addrs(endpoint: &Endpoint) -> Vec<TransportAddr> {
    endpoint
        .bound_sockets()
        .into_iter()
        .map(|addr| match addr {
            SocketAddr::V4(v4) => TransportAddr::Ip(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                v4.port(),
            ))),
            SocketAddr::V6(v6) => TransportAddr::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                v6.port(),
                0,
                0,
            ))),
        })
        .collect()
}

async fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
    timeout(Duration::from_secs(10), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

fn servers_version(zone: &Zone) -> OffsetDateTime {
    zone.read(|state| state.servers.version)
}

fn secs(base: OffsetDateTime, seconds: i64) -> OffsetDateTime {
    base + time::Duration::seconds(seconds)
}

#[tokio::test]
async fn fetch_returns_current_snapshots() {
    let now = OffsetDateTime::now_utc();
    let mut seed = Node::new();
    let mut app = Node::new();
    let network = TestNetwork::new("example.vpn", &[seed.id, app.id], now);
    seed.import(
        &network.servers(secs(now, 1), &[]),
        Some(&network.clients(now, &[])),
    )
    .await;
    seed.start(false).await;
    app.start(false).await;
    app.knows(&seed);

    let fetched = app
        .networks
        .fetch_once(seed.id, &network.name, SnapshotVersions::default())
        .await
        .unwrap();
    assert!(fetched.servers.is_some());
    assert!(fetched.clients.is_some(), "a seed receives the clients");

    let missing = app
        .networks
        .fetch_once(seed.id, "missing.vpn", SnapshotVersions::default())
        .await
        .unwrap_err();
    assert!(
        missing.to_string().contains("does not trust"),
        "a rejection carries its reason: {missing:#}"
    );

    app.stop().await;
    seed.stop().await;
}

#[tokio::test]
async fn fetch_response_only_carries_what_the_requester_lacks_and_may_see() {
    let now = OffsetDateTime::now_utc();
    let mut seed = Node::new();
    let server = SecretKey::generate().public();
    let client = SecretKey::generate().public();
    let stranger = SecretKey::generate().public();
    let network = TestNetwork::new("example.vpn", &[seed.id], now);
    let servers = network.servers(secs(now, 1), &[server]);
    let clients = network.clients(secs(now, 1), &[server, client]);
    let zone = seed.import(&servers, Some(&clients)).await;
    seed.start(false).await;

    let fetch = |have: SnapshotVersions| Fetch {
        network: zone.fingerprint.to_hex(),
        have,
    };
    let full = zone.read(ZoneState::versions);
    // (requester, have, servers sent, clients sent / rejection)
    let tests = [
        (server, SnapshotVersions::default(), Ok((true, true))),
        (client, SnapshotVersions::default(), Ok((true, false))),
        (server, full.clone(), Ok((false, false))),
        (
            server,
            SnapshotVersions {
                servers: full.servers.clone(),
                clients: None,
            },
            Ok((false, true)),
        ),
        (
            stranger,
            SnapshotVersions::default(),
            Err(SyncReject::NotAuthorized),
        ),
    ];
    for (requester, have, expected) in tests {
        let response = fetch_response(&seed.networks, requester, &fetch(have.clone()));
        let actual = match response {
            FetchResponse::Network(data) => Ok((data.servers.is_some(), data.clients.is_some())),
            FetchResponse::Rejected(reason) => Err(reason),
        };
        assert_eq!(actual, expected, "requester {requester}, have {have:?}");
    }
    seed.stop().await;
}

#[tokio::test]
async fn client_pulls_initial_and_later_updates() {
    let now = OffsetDateTime::now_utc();
    let mut seed = Node::new();
    let mut client = Node::new();
    let network = TestNetwork::new("example.vpn", &[seed.id], now);
    let clients = network.clients(now, &[client.id]);
    let seed_zone = seed
        .import(&network.servers(secs(now, 2), &[]), Some(&clients))
        .await;
    let client_zone = client
        .import(&network.servers(secs(now, 1), &[]), None)
        .await;
    seed.start(false).await;
    client.start(true).await;
    client.knows(&seed);

    wait_for("the initial pull", || {
        servers_version(&client_zone) == secs(now, 2)
    })
    .await;
    wait_for("a live feed", || client_zone.sync_streams() == 1).await;

    seed_zone
        .apply(
            Some(network.servers(secs(now, 3), &[])),
            None,
            SystemTime::now(),
            true,
        )
        .unwrap();
    seed.networks.notify_network_change();
    wait_for("the pushed update", || {
        servers_version(&client_zone) == secs(now, 3)
    })
    .await;
    assert!(!client_zone.read(|state| state.is_full_state()));
    assert_eq!(seed.accepted.load(Ordering::SeqCst), 1);

    client.stop().await;
    seed.stop().await;
}

#[tokio::test]
async fn networks_share_one_connection_per_peer() {
    let now = OffsetDateTime::now_utc();
    let mut seed = Node::new();
    let mut app = Node::new();
    let network_a = TestNetwork::new("example.vpn", &[seed.id], now);
    let network_b = TestNetwork::new("example.vpn@10-dev", &[seed.id], now);
    for network in [&network_a, &network_b] {
        seed.import(
            &network.servers(secs(now, 2), &[]),
            Some(&network.clients(now, &[app.id])),
        )
        .await;
    }
    let app_a = app
        .import(&network_a.servers(secs(now, 1), &[]), None)
        .await;
    seed.start(false).await;
    app.start(true).await;
    app.knows(&seed);
    wait_for("network a", || servers_version(&app_a) == secs(now, 2)).await;

    // A network added later uses the existing connection.
    let app_b = app
        .import(&network_b.servers(secs(now, 1), &[]), None)
        .await;
    wait_for("network b", || servers_version(&app_b) == secs(now, 2)).await;
    assert_eq!(app_a.sync_streams(), 1);
    assert_eq!(app_b.sync_streams(), 1);

    // Removing a network keeps the connection for the other one.
    app.networks.remove(app_b.fingerprint).unwrap();
    let seed_a = seed.networks.zone(app_a.fingerprint).unwrap();
    seed_a
        .apply(
            Some(network_a.servers(secs(now, 3), &[])),
            None,
            SystemTime::now(),
            true,
        )
        .unwrap();
    seed.networks.notify_network_change();
    wait_for("the update after removal", || {
        servers_version(&app_a) == secs(now, 3)
    })
    .await;
    assert_eq!(
        seed.accepted.load(Ordering::SeqCst),
        1,
        "all networks must share one connection"
    );

    app.stop().await;
    seed.stop().await;
}

#[tokio::test]
async fn server_pair_keeps_one_connection_and_syncs_both_ways() {
    let now = OffsetDateTime::now_utc();
    let mut a = Node::new();
    let mut b = Node::new();
    let network = TestNetwork::new("example.vpn", &[a.id, b.id], now);
    let clients = network.clients(now, &[]);
    let a_zone = a
        .import(&network.servers(secs(now, 1), &[]), Some(&clients))
        .await;
    let b_zone = b
        .import(&network.servers(secs(now, 1), &[]), Some(&clients))
        .await;
    a.start(false).await;
    b.start(false).await;
    a.knows(&b);
    b.knows(&a);
    // Both select each other at the same time.
    a.networks.spawn_sync_tasks(a.shutdown.clone());
    b.networks.spawn_sync_tasks(b.shutdown.clone());
    wait_for("feeds on both sides", || {
        a_zone.sync_streams() == 1 && b_zone.sync_streams() == 1
    })
    .await;

    a_zone
        .apply(
            Some(network.servers(secs(now, 2), &[])),
            None,
            SystemTime::now(),
            true,
        )
        .unwrap();
    a.networks.notify_network_change();
    wait_for("a -> b", || servers_version(&b_zone) == secs(now, 2)).await;

    b_zone
        .apply(
            Some(network.servers(secs(now, 3), &[])),
            None,
            SystemTime::now(),
            true,
        )
        .unwrap();
    b.networks.notify_network_change();
    wait_for("b -> a", || servers_version(&a_zone) == secs(now, 3)).await;

    // The tie-break leaves exactly one feed per side.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(a_zone.sync_streams(), 1);
    assert_eq!(b_zone.sync_streams(), 1);

    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn promoted_client_receives_clients_with_the_new_servers() {
    let now = OffsetDateTime::now_utc();
    let mut seed = Node::new();
    let mut client = Node::new();
    let mut network = TestNetwork::new("example.vpn", &[seed.id], now);
    let client_zone = client
        .import(&network.servers(secs(now, 1), &[]), None)
        .await;
    // The seed's newer servers snapshot makes the client a server.
    network.regrant(&[seed.id], secs(now, 1));
    let seed_zone = seed
        .import(
            &network.servers(secs(now, 2), &[client.id]),
            Some(&network.clients(secs(now, 2), &[client.id])),
        )
        .await;
    seed.start(false).await;
    client.start(true).await;
    client.knows(&seed);

    wait_for("the promotion", || {
        client_zone.read(|state| state.is_full_state() && state.is_sync_capable(client.id))
    })
    .await;
    assert_eq!(servers_version(&client_zone), servers_version(&seed_zone));

    client.stop().await;
    seed.stop().await;
}

#[tokio::test]
async fn newer_signing_grant_wins_over_a_higher_version() {
    let now = OffsetDateTime::now_utc();
    let mut seed = Node::new();
    let mut client = Node::new();
    let mut network = TestNetwork::new("example.vpn", &[seed.id], now);
    let clients = |network: &TestNetwork| network.clients(now, &[client.id]);
    let client_zone = client
        .import(&network.servers(secs(now, 10), &[]), None)
        .await;
    network.regrant(&[seed.id], secs(now, 1));
    let rotated = network.servers(secs(now, 5), &[]);
    seed.import(&rotated, Some(&clients(&network))).await;
    seed.start(false).await;
    client.start(true).await;
    client.knows(&seed);

    wait_for("the rotated grant", || {
        client_zone.read(|state| state.servers.signing.created_at) == secs(now, 1)
    })
    .await;
    assert_eq!(servers_version(&client_zone), secs(now, 5));

    client.stop().await;
    seed.stop().await;
}

#[test]
fn mobile_refresh_is_four_hourly_with_failure_backoff() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let node = Node::new();
    let network = TestNetwork::new("example.vpn", &[node.id], OffsetDateTime::now_utc());
    let zone = runtime.block_on(node.import(
        &network.servers(OffsetDateTime::now_utc(), &[]),
        Some(&network.clients(OffsetDateTime::now_utc(), &[])),
    ));
    let now = SystemTime::now();
    let mut state = zone.snapshot();

    state.last_success = Some(now);
    state.last_attempt = None;
    assert!(!should_refresh_mobile(&state, now));

    state.last_success = Some(now - MOBILE_REFRESH_AGE - Duration::from_secs(1));
    assert!(should_refresh_mobile(&state, now));

    state.last_attempt = Some(now - Duration::from_secs(60));
    assert!(!should_refresh_mobile(&state, now));

    state.last_attempt = Some(now - MOBILE_REFRESH_RETRY - Duration::from_secs(1));
    assert!(should_refresh_mobile(&state, now));
}

#[test]
fn client_only_role_drops_the_clients_list() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let node = Node::new();
    let peer = SecretKey::generate().public();
    let network = TestNetwork::new("example.vpn", &[peer], OffsetDateTime::now_utc());
    let zone = runtime.block_on(node.import(
        &network.servers(OffsetDateTime::now_utc(), &[]),
        Some(&network.clients(OffsetDateTime::now_utc(), &[])),
    ));
    assert!(zone.snapshot().is_full_state());
    assert!(zone.drop_clients_if_client_only(node.id).unwrap());
    assert!(!zone.snapshot().is_full_state());
    assert!(!zone.drop_clients_if_client_only(node.id).unwrap());
}

#[test]
fn candidates_are_seeds_and_servers_without_self() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let node = Node::new();
    let seed = SecretKey::generate().public();
    let server = SecretKey::generate().public();
    let network = TestNetwork::new("example.vpn", &[node.id, seed], OffsetDateTime::now_utc());
    let zone = runtime.block_on(node.import(
        &network.servers(OffsetDateTime::now_utc(), &[server]),
        Some(&network.clients(OffsetDateTime::now_utc(), &[server])),
    ));
    let candidates = zone.read(|state| sync_candidates(state, node.id));
    assert_eq!(candidates, BTreeSet::from([seed, server]));
}

/// Nodes of different versions exchange and store these names, so renaming
/// them splits a network and drops its cached state.
#[tokio::test]
async fn stored_and_sent_names_are_stable() {
    let now = OffsetDateTime::now_utc();
    let node = Node::new();
    let network = TestNetwork::new("a.example", &[node.id], now);
    let (servers, clients) = (network.servers(now, &[]), network.clients(now, &[node.id]));
    let zone = node.import(&servers, Some(&clients)).await;

    let decode = |part: &str| {
        data_encoding::BASE64URL_NOPAD
            .decode(part.as_bytes())
            .unwrap()
    };
    let payload = |jws: &str| decode(jws.split('.').nth(1).unwrap());
    let versions = zone.read(|state| state.versions());
    let fetched = FetchedNetwork {
        servers: Some(servers.jws.clone()),
        clients: Some(clients.jws.clone()),
    };
    let cases = [
        ("servers payload", payload(&servers.jws), "servers"),
        ("clients payload", payload(&clients.jws), "devices"),
        (
            "stored servers",
            std::fs::read(zone.path()).unwrap(),
            "entries",
        ),
        (
            "stored clients",
            std::fs::read(zone.path()).unwrap(),
            "members",
        ),
        (
            "servers summary",
            serde_json::to_vec(&versions).unwrap(),
            "dns",
        ),
        (
            "clients summary",
            serde_json::to_vec(&versions).unwrap(),
            "members",
        ),
        (
            "fetched servers",
            serde_json::to_vec(&fetched).unwrap(),
            "dns",
        ),
        (
            "fetched clients",
            serde_json::to_vec(&fetched).unwrap(),
            "members",
        ),
    ];
    for (case, json, key) in cases {
        let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert!(!json[key].is_null(), "{case} should use the key {key}");
    }
}

/// The JWS header doesn't tell the kind of a document, so its payload has to.
#[tokio::test]
async fn signed_documents_cannot_pass_as_another_kind() {
    let now = OffsetDateTime::now_utc();
    let node = Node::new();
    let network = TestNetwork::new("a.example", &[node.id], now);
    let (servers, clients) = (network.servers(now, &[]), network.clients(now, &[node.id]));
    let documents = [
        ("root grant", &servers.signing.root.jws),
        ("signing grant", &servers.signing.jws),
        ("servers", &servers.jws),
        ("clients", &clients.jws),
    ];
    for (kind, jws) in documents {
        let parsed = [
            ("root grant", RootGrant::parse_and_verify(jws).err()),
            ("signing grant", SigningGrant::parse_embedded(jws).err()),
            ("servers", ServersJws::parse_embedded(jws).err()),
            ("clients", ClientsJws::parse_embedded(jws).err()),
        ];
        for (parsed_as, error) in parsed {
            // Rejected because of the payload, not e.g. because of its key.
            let error = error.map(|e| e.to_string());
            let expected = [
                format!("invalid {parsed_as} payload"),
                format!("unsupported {parsed_as} format"),
            ];
            let is_expected = |error: &String| expected.iter().any(|e| error.starts_with(e));
            assert_eq!(kind == parsed_as, error.is_none(), "{kind} as {parsed_as}");
            assert!(
                error.iter().all(is_expected),
                "{kind} as {parsed_as}: {error:?}"
            );
        }
    }
}
