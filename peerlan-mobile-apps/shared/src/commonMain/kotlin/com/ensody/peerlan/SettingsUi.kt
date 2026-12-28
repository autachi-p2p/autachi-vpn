package com.ensody.peerlan

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp

/** Well-known DNS servers without a contract or an account. */
private val dnsServers = listOf(
    "Quad9" to "https://dns.quad9.net/dns-query",
    "Cloudflare" to "https://cloudflare-dns.com/dns-query",
    "Google" to "https://dns.google/dns-query",
)

private const val ALL_PORTS = "all"

/** What the settings forms need besides the settings. */
internal class SettingsActions(
    val change: (Settings) -> Unit,
    val copyRelayKey: () -> Unit,
    val pasteYaml: () -> Unit,
    val copyYaml: () -> Unit,
)

@Composable
internal fun SettingsForms(
    settings: Settings,
    networks: List<NetworkInfo>,
    actions: SettingsActions,
) {
    Section("Firewall") {
        FirewallForm(settings.firewall, networks) { actions.change(settings.copy(firewall = it)) }
    }
    Section("DNS servers") { DnsForm(settings, actions.change) }
    Section("Connections") { ConnectionsForm(settings, actions.change) }
    Section("Hidden relay") { RelayForm(settings, networks, actions) }
    Section("Routes") { RoutesForm(settings, networks, actions.change) }
    Section("YAML") {
        Hint("Paste settings in the format of the peerlan command and its config files. Depending on what the YAML contains, this replaces all firewall rules, all routes, all other settings, or several of these. It's only used after you save.")
        ButtonRow {
            OutlinedButton(onClick = actions.pasteYaml) { Text("Paste YAML") }
            OutlinedButton(onClick = actions.copyYaml) { Text("Copy as YAML") }
        }
    }
}

@Composable
private fun FirewallForm(
    rules: List<FirewallRule>,
    networks: List<NetworkInfo>,
    onChange: (List<FirewallRule>) -> Unit,
) {
    Hint("Which ports of this device the members of your networks can reach. Without a rule, they can't reach any.")
    rules.forEachIndexed { index, rule ->
        val change = { new: FirewallRule -> onChange(rules.replaced(index, new)) }
        Entry(removeLabel = "Remove rule", onRemove = { onChange(rules.without(index)) }) {
            PortsForm(rule.ports) { change(rule.copy(ports = it)) }
            Text("Who can reach them", style = MaterialTheme.typography.titleSmall)
            NetworksForm(rule.networks, networks) { change(rule.copy(networks = it)) }
        }
    }
    OutlinedButton(
        onClick = { onChange(rules + FirewallRule(listOf(""), NetworkChoice(all = true))) },
    ) {
        Text("Add rule")
    }
}

@Composable
private fun PortsForm(ports: List<String>, onChange: (List<String>) -> Unit) {
    val all = ports.singleOrNull()?.trim().equals(ALL_PORTS, ignoreCase = true)
    Text("Ports", style = MaterialTheme.typography.titleSmall)
    Column {
        RadioRow("All ports", all) { if (!all) onChange(listOf(ALL_PORTS)) }
        RadioRow("Only these", !all) { if (all) onChange(listOf("")) }
    }
    if (all) return
    ports.forEachIndexed { index, spec ->
        val port = PortSpec.parse(spec)
        val change = { new: PortSpec -> onChange(ports.replaced(index, new.toString())) }
        InputList("Port, e.g. 443 or 8000-9000", listOf(port.port)) { edited ->
            when (val text = edited.singleOrNull()) {
                null -> onChange(ports.without(index))
                else -> change(port.copy(port = text))
            }
        }
        Dropdown("Protocol", PortProtocol.entries, port.protocol, { it.label() }) {
            change(port.copy(protocol = it))
        }
        Dropdown("Goes to", PortTarget.entries, port.target, { it.label() }) {
            change(port.copy(target = it))
        }
        HorizontalDivider()
    }
    TextButton(onClick = { onChange(ports + "") }) { Text("Add port") }
}

@Composable
private fun DnsForm(settings: Settings, onChange: (Settings) -> Unit) {
    val servers = settings.dnsServers
    Hint("Without any, this device uses its normal DNS for everything except your networks. With servers, it sends all DNS queries to them, in this order. https:// and tls:// are encrypted, a plain IP address isn't.")
    InputList("https://…, tls://1.1.1.1, 1.1.1.1", servers, KeyboardType.Uri) {
        onChange(settings.copy(dnsServers = it))
    }
    ButtonRow {
        dnsServers.filter { (_, url) -> url !in servers }.forEach { (name, url) ->
            OutlinedButton(onClick = { onChange(settings.copy(dnsServers = servers + url)) }) {
                Text("Add $name")
            }
        }
        OutlinedButton(onClick = { onChange(settings.copy(dnsServers = servers + "")) }) {
            Text("Add other")
        }
    }
    val resolvers = settings.baseResolvers
    if (servers.isEmpty() && resolvers.isEmpty()) return
    HorizontalDivider()
    Text("Finding the DNS servers", style = MaterialTheme.typography.titleSmall)
    Hint("These servers look up the names of the DNS servers above, so they need IP addresses. Without any, PeerLAN uses Quad9, Google and Cloudflare.")
    InputList("https://9.9.9.9/dns-query, 9.9.9.9", resolvers, KeyboardType.Uri) {
        onChange(settings.copy(baseResolvers = it))
    }
    OutlinedButton(onClick = { onChange(settings.copy(baseResolvers = resolvers + "")) }) {
        Text("Add")
    }
}

@Composable
private fun ConnectionsForm(settings: Settings, onChange: (Settings) -> Unit) {
    SwitchRow("Find members in the local network (mDNS)", settings.mdns) {
        onChange(settings.copy(mdns = it))
    }
    NumberField("Largest packet size (MTU)", settings.mtu) { onChange(settings.copy(mtu = it)) }
    OptionalSetting(
        label = "My Internet router forwards a UDP port to this device",
        value = settings.forwardedPort,
        default = { PortForward(external = "4242", internal = "4242") },
        onChange = { onChange(settings.copy(forwardedPort = it)) },
    ) { port ->
        val change = { new: PortForward -> onChange(settings.copy(forwardedPort = new)) }
        NumberField("Port on the Internet router", port.external) { change(port.copy(external = it)) }
        NumberField("Port on this device", port.internal) { change(port.copy(internal = it)) }
    }
}

@Composable
private fun RelayForm(settings: Settings, networks: List<NetworkInfo>, actions: SettingsActions) {
    Hint("A relay helps members connect when they can't reach each other directly. This one only answers members and is invisible to everyone else.")
    OptionalSetting(
        label = "Serve a hidden relay on this device",
        value = settings.relay,
        default = { RelaySettings(randomPort(), NetworkChoice(all = true)) },
        onChange = { actions.change(settings.copy(relay = it)) },
    ) { relay ->
        val change = { new: RelaySettings -> actions.change(settings.copy(relay = new)) }
        NumberField("UDP port, reachable from the Internet", relay.port) {
            change(relay.copy(port = it))
        }
        OutlinedButton(onClick = actions.copyRelayKey) { Text("Copy relay key") }
        Text("Who can use it", style = MaterialTheme.typography.titleSmall)
        NetworksForm(relay.networks, networks) { change(relay.copy(networks = it)) }
    }
    OptionalSetting(
        label = "Let other apps on this device use the hidden relays of my networks",
        value = settings.relayProxyPort,
        default = ::randomPort,
        onChange = { actions.change(settings.copy(relayProxyPort = it)) },
    ) { port ->
        NumberField("UDP port on 127.0.0.1", port) {
            actions.change(settings.copy(relayProxyPort = it))
        }
    }
}

@Composable
private fun RoutesForm(
    settings: Settings,
    networks: List<NetworkInfo>,
    onChange: (Settings) -> Unit,
) {
    val routes = settings.routes
    Hint("Other IPv6 ranges that members reach through a router in the network. Most people don't need this.")
    routes.forEachIndexed { index, route ->
        val change = { new: RouterEntry ->
            onChange(settings.copy(routes = routes.replaced(index, new)))
        }
        Entry(
            removeLabel = "Remove router",
            onRemove = { onChange(settings.copy(routes = routes.without(index))) },
        ) {
            InputField("Router's name or EndpointID", route.router) { change(route.copy(router = it)) }
            InputList("Range, e.g. 2001:db8::/32", route.ranges) { change(route.copy(ranges = it)) }
            TextButton(onClick = { change(route.copy(ranges = route.ranges + "")) }) {
                Text("Add range")
            }
        }
    }
    OutlinedButton(
        onClick = { onChange(settings.copy(routes = routes + RouterEntry("", listOf("")))) },
    ) {
        Text("Add router")
    }
    HorizontalDivider()
    Text("Be a router for", style = MaterialTheme.typography.titleSmall)
    Hint("This device forwards the traffic of these networks' members to the ranges it can reach.")
    NetworksForm(settings.routerFor, networks) { onChange(settings.copy(routerFor = it)) }
}

/** Lets the user choose all or some of the joined networks, or none. */
@Composable
private fun NetworksForm(
    choice: NetworkChoice,
    joined: List<NetworkInfo>,
    onChange: (NetworkChoice) -> Unit,
) {
    Column {
        CheckboxRow("All networks", choice.all) { onChange(NetworkChoice(all = it)) }
        if (choice.all) return@Column
        val names = choice.names
        Column(modifier = Modifier.padding(start = 24.dp)) {
            for (network in joined) {
                val ids = setOf(network.domain, network.root)
                CheckboxRow(network.domain, names.any { it in ids }) { checked ->
                    val others = names.filter { it !in ids }
                    onChange(choice.copy(names = if (checked) others + network.domain else others))
                }
            }
            // Networks that this device left or hasn't joined yet.
            for (name in names.filter { name -> joined.none { name == it.domain || name == it.root } }) {
                CheckboxRow("$name (not joined)", true) { onChange(choice.copy(names = names - name)) }
            }
        }
    }
}

/** One of several entries of a section. */
@Composable
private fun Entry(removeLabel: String, onRemove: () -> Unit, content: @Composable () -> Unit) {
    OutlinedCard(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.outlinedCardColors(containerColor = Color.Transparent),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            content()
            TextButton(onClick = onRemove) { Text(removeLabel) }
        }
    }
}

/** Buttons that continue on the next line if there are too many. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ButtonRow(content: @Composable () -> Unit) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) { content() }
}

@Composable
private fun PortProtocol.label(): String = when (this) {
    PortProtocol.Both -> "TCP and UDP"
    PortProtocol.Tcp -> "TCP"
    PortProtocol.Udp -> "UDP"
}

@Composable
private fun PortTarget.label(): String = when (this) {
    PortTarget.Normal -> "Normal service"
    PortTarget.LocalhostV4 -> "Service on 127.0.0.1"
    PortTarget.LocalhostV6 -> "Service on ::1"
}
