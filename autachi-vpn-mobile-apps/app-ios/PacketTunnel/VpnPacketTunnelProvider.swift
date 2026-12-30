import Network
import NetworkExtension
import os

/// The App Group shared with the main app (must match `IosVpnController`).
let vpnAppGroup = "group.com.autachi.vpn"

/// Runs the autachi-vpn tunnel inside the system's packet tunnel provider.
///
/// The extension process is where the TUN fd exists.  It configures a
/// split tunnel (only `0200::/8` routed, only DNS queries of joined networks sent to the
/// in-tunnel magic resolver), bridges `packetFlow` to a real fd via a
/// socketpair, and hands that fd to the Rust core through the UniFFI Swift
/// bindings (`autachi_vpn_mobile.swift`).
@objc(VpnPacketTunnelProvider)
final class VpnPacketTunnelProvider: NEPacketTunnelProvider {
    private let logger = Logger(subsystem: "com.autachi.vpn", category: "PacketTunnel")
    private var bridge: PacketFlowBridge?
    private var node: Node?
    /// The settings that the node was started with.
    private var documents = Documents(endpoint: "", firewall: "", routes: "")
    /// Reports network changes and wakeups to the core (iroh can't reliably
    /// detect them inside the tunnel extension); cancelled in `stopNode`.
    private var pathMonitor: NWPathMonitor?
    /// Serializes node FFI calls (they block on the core's tokio runtime) so
    /// they can never interleave with each other or with `stop` — the iOS
    /// counterpart of Android's single-thread node executor.
    private let nodeQueue = DispatchQueue(label: "com.autachi.vpn.node")
    /// The last observed path state; `nil` until the first update (captured
    /// without reporting, like Android's `NetworkChangeMonitor`).
    private var lastPathState: PathState?

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        logger.info("startTunnel requested")
        let configDir = Self.vpnConfigDir()
        // Derives the identity (and the tunnel address) from the App Group
        // config dir shared with the app; owns the tokio runtime from here on.
        let node: Node
        let documents: Documents
        do {
            node = try Node(configDir: configDir.path, storageKey: nil)
            documents = try node.storedDocuments() ?? documentsOfOlderVersion()
        } catch {
            logger.error("could not open the saved data: \(error.localizedDescription)")
            completionHandler(error)
            return
        }
        self.node = node
        self.documents = documents
        let matchDomains = (try? node.dnsEntries()) ?? []

        setTunnelNetworkSettings(
            tunnelNetworkSettings(
                nodeIpv6: node.nodeIpv6(),
                mtu: node.tunMtu(endpointConfigYaml: documents.endpoint),
                fullDnsProxy: documents.endpoint.split(separator: "\n").contains {
                    $0.trimmingCharacters(in: .whitespaces).hasPrefix("dns_upstreams:")
                },
                matchDomains: matchDomains
            )
        ) { [weak self] error in
            guard let self = self else {
                completionHandler(VpnTunnelError.cancelled)
                return
            }
            if let error = error {
                self.logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            self.startNode(
                node: node,
                documents: documents,
                completionHandler: completionHandler
            )
        }
    }

    private func startNode(
        node: Node,
        documents: Documents,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let bridge = PacketFlowBridge(packetFlow: packetFlow) else {
            logger.error("could not create the packet flow bridge")
            completionHandler(VpnTunnelError.bridgeCreationFailed)
            return
        }
        self.bridge = bridge
        bridge.start()

        do {
            // Ownership of the fd transfers to the core; it closes it on stop,
            // which unblocks the pump.
            try node.start(
                endpointConfigYaml: documents.endpoint,
                firewallYaml: documents.firewall,
                routesYaml: documents.routes,
                tunFd: bridge.tunFd
            )
            logger.info("node started")

            // iroh can't detect network changes inside the tunnel extension by
            // itself, so watch the network path: a real path change always
            // recovers, and every update is also a wakeup trigger
            // (see handlePathChange).
            let monitor = NWPathMonitor()
            monitor.pathUpdateHandler = { [weak self] path in
                self?.nodeQueue.async {
                    self?.handlePathChange(path)
                }
            }
            monitor.start(queue: DispatchQueue.global(qos: .utility))
            self.pathMonitor = monitor

            completionHandler(nil)
        } catch {
            logger.error("node start failed: \(error.localizedDescription)")
            bridge.stop()
            self.bridge = nil
            completionHandler(error)
        }
    }

    /// Mirrors Android's `NetworkChangeMonitor` + screen-on handling:
    ///
    /// * A **real path change** (satisfaction or the set of available
    ///   interfaces) always recovers via [`networkChange`](Node.networkChange)
    ///   — the counterpart of Android's real-state comparison, so minor path
    ///   updates (quality, "expensive", transient transition states) don't
    ///   churn the relay sessions.
    /// * **Every update** is additionally a wakeup trigger
    ///   ([`wakeupCheck`](Node.wakeupCheck)): when the device wakes and the
    ///   network re-establishes, the path update fires and the core recovers
    ///   if the device really slept since the last trigger.
    ///
    /// A wakeup on an unchanged network produces no path update; that case is
    /// covered by the core's activity triggers at the first DNS lookup /
    /// connection attempt (lazy recovery before using stale state).
    private func handlePathChange(_ path: Network.NWPath) {
        let state = PathState(
            satisfied: path.status == .satisfied,
            interfaces: Set(path.availableInterfaces.map { $0.name })
        )
        // Every update is a wakeup trigger, the first one included (it merely
        // records a fresh sample in the core's detector).
        node?.wakeupCheck()
        if lastPathState == nil {
            // Capture the initial state without reporting (Android does the
            // same at monitor start).
            lastPathState = state
            return
        }
        let changed = lastPathState != state
        lastPathState = state
        if changed {
            logger.info("network path changed: \(state)")
            node?.networkChange()
        }
    }

    /// Re-applies the tunnel settings after the trusted root set changed.  The
    /// split-DNS match domains are fixed in `NEDNSSettings`, so an import or
    /// removal only takes effect after the settings are replaced.
    private func refreshDnsSettings() {
        guard let node = node else { return }
        let endpointConfig = documents.endpoint
        let matchDomains = (try? node.dnsEntries()) ?? []
        let fullDnsProxy = endpointConfig.split(separator: "\n").contains {
            $0.trimmingCharacters(in: .whitespaces).hasPrefix("dns_upstreams:")
        }
        let settings = tunnelNetworkSettings(
            nodeIpv6: node.nodeIpv6(),
            mtu: node.tunMtu(endpointConfigYaml: endpointConfig),
            fullDnsProxy: fullDnsProxy,
            matchDomains: matchDomains
        )
        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                self?.logger.error(
                    "updating DNS settings after a network change failed: \(error.localizedDescription)"
                )
            } else {
                self?.logger.info("updated DNS settings after a network change")
            }
        }
    }

    private func tunnelNetworkSettings(
        nodeIpv6: String,
        mtu: UInt16,
        fullDnsProxy: Bool,
        matchDomains: [String]
    ) -> NEPacketTunnelNetworkSettings {
        // Autachi VPN has no single remote endpoint, but iOS rejects the settings
        // unless this is an IP address.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: mtu)

        // Route only Autachi VPN's 0200::/8 plus the accepted router ranges into the
        // tunnel; the rest of the traffic keeps using the underlying network,
        // so the mesh underlay (QUIC to relays/peers) is never captured by
        // the tunnel itself.  The accepted ranges are added as routes too, so
        // the kernel hands packets for them to autachi-vpn (which forwards them to
        // the router peer).
        let ipv6 = NEIPv6Settings(addresses: [nodeIpv6], networkPrefixLengths: [128])
        var v6Routes = [
            NEIPv6Route(destinationAddress: "0200::", networkPrefixLength: 8),
            // The Wi-Fi can announce routes that are more specific than the /8
            // and redirect DNS queries, but nothing beats a /128.
            NEIPv6Route(destinationAddress: "0200::53", networkPrefixLength: 128),
        ]
        if let node = node,
           let routedRanges = try? node.routedRanges(routesYaml: documents.routes) {
            for range in routedRanges {
                v6Routes.append(
                    NEIPv6Route(
                        destinationAddress: range.address,
                        networkPrefixLength: NSNumber(value: Int(range.prefixLength))
                    )
                )
            }
        }
        ipv6.includedRoutes = v6Routes
        settings.ipv6Settings = ipv6

        // Split DNS by default: only the trusted root domains go to the magic
        // resolver inside the tunnel; everything else uses the device's normal
        // DNS, so no upstream forwarding is needed (unlike Android, where the
        // VPN is catch-all). When the config declares DoH/DoT upstream servers
        // the core resolves everything itself, so the magic resolver becomes a
        // full forwarding proxy for all queries (strict-mode DNS).
        if fullDnsProxy {
            // The empty string matches every domain, so all queries go to the
            // tunnel resolver; the core forwards those outside trusted roots to
            // the configured DoH/DoT upstreams.
            let dns = NEDNSSettings(servers: ["0200::53"])
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        } else if !matchDomains.isEmpty {
            // Split DNS: only the trusted root domains use the tunnel
            // resolver. With no trusted roots, leave the system DNS untouched.
            let dns = NEDNSSettings(servers: ["0200::53"])
            dns.matchDomains = matchDomains
            settings.dnsSettings = dns
        }

        return settings
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("stopping tunnel (reason: \(reason.rawValue))")
        stopNode()
        completionHandler()
    }

    /// Handles network-management requests from the app (join/list/remove/
    /// refresh).  The app cannot touch the live node directly because the core
    /// runs in this extension process, so it sends a small JSON request over
    /// `NETunnelProviderSession.sendProviderMessage`.
    ///
    /// Runs on `nodeQueue` so it serializes with packet-path and stop work.
    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard
            let request = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any]
        else {
            completionHandler?(Self.errorResponse("invalid network request"))
            return
        }
        nodeQueue.async { [weak self] in
            guard let self = self else {
                completionHandler?(Self.errorResponse("the tunnel stopped"))
                return
            }
            completionHandler?(self.handleNetworkRequest(request))
        }
    }

    private func handleNetworkRequest(_ request: [String: Any]) -> Data? {
        guard let op = request["op"] as? String else {
            return Self.errorResponse("missing network operation")
        }
        guard let node = node else {
            return Self.errorResponse("the tunnel is not running")
        }
        do {
            switch op {
            case "list":
                let zones = try node.dnsList()
                return Self.jsonResponse([
                    "ok": true,
                    "zones": zones.map(Self.zoneJson),
                ])
            case "import":
                guard let invite = request["invite"] as? String else {
                    return Self.errorResponse("missing invite")
                }
                let zone = try node.dnsImportBundle(bundle: invite, replace: nil)
                refreshDnsSettings()
                return Self.jsonResponse(["ok": true, "zone": Self.zoneJson(zone)])
            case "remove":
                guard let root = request["root"] as? String else {
                    return Self.errorResponse("missing root")
                }
                try node.dnsRemove(root: root)
                refreshDnsSettings()
                return Self.jsonResponse(["ok": true])
            case "refresh":
                guard let root = request["root"] as? String else {
                    return Self.errorResponse("missing root")
                }
                let result = try node.dnsRefresh(root: root)
                var sync: [String: Any] = [
                    "attempted": Int(result.attempted),
                    "succeeded": Int(result.succeeded),
                    "errors": result.errors,
                ]
                if let version = result.version {
                    sync["version"] = version
                }
                return Self.jsonResponse(["ok": true, "sync": sync])
            default:
                return Self.errorResponse("unknown network operation: \(op)")
            }
        } catch {
            return Self.errorResponse(error.localizedDescription)
        }
    }

    private static func jsonResponse(_ object: [String: Any]) -> Data? {
        try? JSONSerialization.data(withJSONObject: object)
    }

    private static func errorResponse(_ message: String) -> Data? {
        jsonResponse(["ok": false, "error": message])
    }

    private static func zoneJson(_ zone: DnsZoneInfo) -> [String: Any] {
        var result: [String: Any] = [
            "root": zone.root,
            "domain": zone.domain,
            "validNow": zone.validNow,
            "open": zone.open,
            "fullState": zone.fullState,
            "usable": zone.usable,
            "memberCount": Int(zone.memberCount),
            "seedCount": Int(zone.seedCount),
            "recordCount": Int(zone.recordCount),
        ]
        if let validUntil = zone.validUntil {
            result["validUntil"] = validUntil
        }
        if let signingValidUntil = zone.signingValidUntil {
            result["signingValidUntil"] = signingValidUntil
        }
        if let serversVersion = zone.serversVersion {
            result["serversVersion"] = serversVersion
        }
        return result
    }

    /// Stops the node first: the core closes the TUN fd, which unblocks the
    /// bridge's read loop; only then is the packet-flow side torn down.  The
    /// stop runs on `nodeQueue` so it serializes after any in-flight path
    /// handler call.
    private func stopNode() {
        pathMonitor?.cancel()
        pathMonitor = nil
        nodeQueue.sync {
            node?.stop()
            node = nil
        }
        bridge?.stop()
        bridge = nil
    }

    /// Older versions of the app passed the settings in the VPN configuration.
    /// iOS can start the tunnel after an update before the app saves them.
    private func documentsOfOlderVersion() -> Documents {
        let config = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        return Documents(
            endpoint: config?["endpoint_config"] as? String ?? "",
            firewall: config?["firewall"] as? String ?? "",
            routes: config?["routes"] as? String ?? ""
        )
    }

    /// The App Group container subdir where the node identity and peers cache
    /// live; the app reads the same dir through the `vpnBridge` C API.
    static func vpnConfigDir() -> URL {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: vpnAppGroup
        ) else {
            fatalError("App Group \(vpnAppGroup) not available")
        }
        let dir = container.appendingPathComponent("vpn", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}

enum VpnTunnelError: LocalizedError {
    case bridgeCreationFailed
    case cancelled

    var errorDescription: String? {
        switch self {
        case .bridgeCreationFailed:
            return "Could not create the packet flow bridge"
        case .cancelled:
            return "Tunnel cancelled"
        }
    }
}

/// The parts of an `NWPath` that mean a real network change: whether the path
/// is satisfied and which interfaces are available (the iOS analog of
/// Android's default-route-interface + address comparison).
private struct PathState: Equatable, CustomStringConvertible {
    var satisfied: Bool
    var interfaces: Set<String>

    var description: String {
        "satisfied=\(satisfied), interfaces=\(interfaces.sorted().joined(separator: ","))"
    }
}
