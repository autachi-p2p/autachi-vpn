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
import com.ensody.peerlan.resources.Res
import com.ensody.peerlan.resources.add
import com.ensody.peerlan.resources.add_dns_server
import com.ensody.peerlan.resources.add_other
import com.ensody.peerlan.resources.add_port
import com.ensody.peerlan.resources.add_range
import com.ensody.peerlan.resources.add_router
import com.ensody.peerlan.resources.add_rule
import com.ensody.peerlan.resources.address_range
import com.ensody.peerlan.resources.all_networks
import com.ensody.peerlan.resources.all_ports
import com.ensody.peerlan.resources.base_resolvers
import com.ensody.peerlan.resources.base_resolvers_hint
import com.ensody.peerlan.resources.connections
import com.ensody.peerlan.resources.copy_as_yaml
import com.ensody.peerlan.resources.copy_relay_key
import com.ensody.peerlan.resources.device_port
import com.ensody.peerlan.resources.dns_servers
import com.ensody.peerlan.resources.dns_servers_hint
import com.ensody.peerlan.resources.firewall
import com.ensody.peerlan.resources.firewall_hint
import com.ensody.peerlan.resources.forwarded_port
import com.ensody.peerlan.resources.goes_to
import com.ensody.peerlan.resources.hidden_relay
import com.ensody.peerlan.resources.hidden_relay_hint
import com.ensody.peerlan.resources.mdns
import com.ensody.peerlan.resources.mtu
import com.ensody.peerlan.resources.normal_service
import com.ensody.peerlan.resources.not_joined
import com.ensody.peerlan.resources.only_these_ports
import com.ensody.peerlan.resources.paste_yaml
import com.ensody.peerlan.resources.port_or_range
import com.ensody.peerlan.resources.ports
import com.ensody.peerlan.resources.protocol
import com.ensody.peerlan.resources.relay_port
import com.ensody.peerlan.resources.relay_proxy
import com.ensody.peerlan.resources.relay_proxy_port
import com.ensody.peerlan.resources.remove_router
import com.ensody.peerlan.resources.remove_rule
import com.ensody.peerlan.resources.router
import com.ensody.peerlan.resources.router_for
import com.ensody.peerlan.resources.router_for_hint
import com.ensody.peerlan.resources.router_port
import com.ensody.peerlan.resources.routes
import com.ensody.peerlan.resources.routes_hint
import com.ensody.peerlan.resources.serve_relay
import com.ensody.peerlan.resources.service_on
import com.ensody.peerlan.resources.tcp_and_udp
import com.ensody.peerlan.resources.who_can_reach
import com.ensody.peerlan.resources.who_can_use
import com.ensody.peerlan.resources.yaml_hint
import org.jetbrains.compose.resources.stringResource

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
    Section(stringResource(Res.string.firewall)) {
        FirewallForm(settings.firewall, networks) { actions.change(settings.copy(firewall = it)) }
    }
    Section(stringResource(Res.string.dns_servers)) { DnsForm(settings, actions.change) }
    Section(stringResource(Res.string.connections)) { ConnectionsForm(settings, actions.change) }
    Section(stringResource(Res.string.hidden_relay)) { RelayForm(settings, networks, actions) }
    Section(stringResource(Res.string.routes)) { RoutesForm(settings, networks, actions.change) }
    Section("YAML") {
        Hint(stringResource(Res.string.yaml_hint))
        ButtonRow {
            OutlinedButton(onClick = actions.pasteYaml) { Text(stringResource(Res.string.paste_yaml)) }
            OutlinedButton(onClick = actions.copyYaml) { Text(stringResource(Res.string.copy_as_yaml)) }
        }
    }
}

@Composable
private fun FirewallForm(
    rules: List<FirewallRule>,
    networks: List<NetworkInfo>,
    onChange: (List<FirewallRule>) -> Unit,
) {
    Hint(stringResource(Res.string.firewall_hint))
    rules.forEachIndexed { index, rule ->
        val change = { new: FirewallRule -> onChange(rules.replaced(index, new)) }
        Entry(removeLabel = stringResource(Res.string.remove_rule), onRemove = { onChange(rules.without(index)) }) {
            PortsForm(rule.ports) { change(rule.copy(ports = it)) }
            Text(stringResource(Res.string.who_can_reach), style = MaterialTheme.typography.titleSmall)
            NetworksForm(rule.networks, networks) { change(rule.copy(networks = it)) }
        }
    }
    OutlinedButton(
        onClick = { onChange(rules + FirewallRule(listOf(""), NetworkChoice(all = true))) },
    ) {
        Text(stringResource(Res.string.add_rule))
    }
}

@Composable
private fun PortsForm(ports: List<String>, onChange: (List<String>) -> Unit) {
    val all = ports.singleOrNull()?.trim().equals(ALL_PORTS, ignoreCase = true)
    Text(stringResource(Res.string.ports), style = MaterialTheme.typography.titleSmall)
    Column {
        RadioRow(stringResource(Res.string.all_ports), all) { if (!all) onChange(listOf(ALL_PORTS)) }
        RadioRow(stringResource(Res.string.only_these_ports), !all) { if (all) onChange(listOf("")) }
    }
    if (all) return
    ports.forEachIndexed { index, spec ->
        val port = PortSpec.parse(spec)
        val change = { new: PortSpec -> onChange(ports.replaced(index, new.toString())) }
        InputList(stringResource(Res.string.port_or_range), listOf(port.port)) { edited ->
            when (val text = edited.singleOrNull()) {
                null -> onChange(ports.without(index))
                else -> change(port.copy(port = text))
            }
        }
        Dropdown(stringResource(Res.string.protocol), PortProtocol.entries, port.protocol, { it.label() }) {
            change(port.copy(protocol = it))
        }
        Dropdown(stringResource(Res.string.goes_to), PortTarget.entries, port.target, { it.label() }) {
            change(port.copy(target = it))
        }
        HorizontalDivider()
    }
    TextButton(onClick = { onChange(ports + "") }) { Text(stringResource(Res.string.add_port)) }
}

@Composable
private fun DnsForm(settings: Settings, onChange: (Settings) -> Unit) {
    val servers = settings.dnsServers
    Hint(stringResource(Res.string.dns_servers_hint))
    InputList("https://…, tls://1.1.1.1, 1.1.1.1", servers, KeyboardType.Uri) {
        onChange(settings.copy(dnsServers = it))
    }
    ButtonRow {
        dnsServers.filter { (_, url) -> url !in servers }.forEach { (name, url) ->
            OutlinedButton(onClick = { onChange(settings.copy(dnsServers = servers + url)) }) {
                Text(stringResource(Res.string.add_dns_server, name))
            }
        }
        OutlinedButton(onClick = { onChange(settings.copy(dnsServers = servers + "")) }) {
            Text(stringResource(Res.string.add_other))
        }
    }
    val resolvers = settings.baseResolvers
    if (servers.isEmpty() && resolvers.isEmpty()) return
    HorizontalDivider()
    Text(stringResource(Res.string.base_resolvers), style = MaterialTheme.typography.titleSmall)
    Hint(stringResource(Res.string.base_resolvers_hint))
    InputList("https://9.9.9.9/dns-query, 9.9.9.9", resolvers, KeyboardType.Uri) {
        onChange(settings.copy(baseResolvers = it))
    }
    OutlinedButton(onClick = { onChange(settings.copy(baseResolvers = resolvers + "")) }) {
        Text(stringResource(Res.string.add))
    }
}

@Composable
private fun ConnectionsForm(settings: Settings, onChange: (Settings) -> Unit) {
    SwitchRow(stringResource(Res.string.mdns), settings.mdns) {
        onChange(settings.copy(mdns = it))
    }
    NumberField(stringResource(Res.string.mtu), settings.mtu) { onChange(settings.copy(mtu = it)) }
    OptionalSetting(
        label = stringResource(Res.string.forwarded_port),
        value = settings.forwardedPort,
        default = { PortForward(external = "4242", internal = "4242") },
        onChange = { onChange(settings.copy(forwardedPort = it)) },
    ) { port ->
        val change = { new: PortForward -> onChange(settings.copy(forwardedPort = new)) }
        NumberField(stringResource(Res.string.router_port), port.external) { change(port.copy(external = it)) }
        NumberField(stringResource(Res.string.device_port), port.internal) { change(port.copy(internal = it)) }
    }
}

@Composable
private fun RelayForm(settings: Settings, networks: List<NetworkInfo>, actions: SettingsActions) {
    Hint(stringResource(Res.string.hidden_relay_hint))
    OptionalSetting(
        label = stringResource(Res.string.serve_relay),
        value = settings.relay,
        default = { RelaySettings(randomPort(), NetworkChoice(all = true)) },
        onChange = { actions.change(settings.copy(relay = it)) },
    ) { relay ->
        val change = { new: RelaySettings -> actions.change(settings.copy(relay = new)) }
        NumberField(stringResource(Res.string.relay_port), relay.port) {
            change(relay.copy(port = it))
        }
        OutlinedButton(onClick = actions.copyRelayKey) { Text(stringResource(Res.string.copy_relay_key)) }
        Text(stringResource(Res.string.who_can_use), style = MaterialTheme.typography.titleSmall)
        NetworksForm(relay.networks, networks) { change(relay.copy(networks = it)) }
    }
    OptionalSetting(
        label = stringResource(Res.string.relay_proxy),
        value = settings.relayProxyPort,
        default = ::randomPort,
        onChange = { actions.change(settings.copy(relayProxyPort = it)) },
    ) { port ->
        NumberField(stringResource(Res.string.relay_proxy_port), port) {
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
    Hint(stringResource(Res.string.routes_hint))
    routes.forEachIndexed { index, route ->
        val change = { new: RouterEntry ->
            onChange(settings.copy(routes = routes.replaced(index, new)))
        }
        Entry(
            removeLabel = stringResource(Res.string.remove_router),
            onRemove = { onChange(settings.copy(routes = routes.without(index))) },
        ) {
            InputField(stringResource(Res.string.router), route.router) { change(route.copy(router = it)) }
            InputList(stringResource(Res.string.address_range), route.ranges) { change(route.copy(ranges = it)) }
            TextButton(onClick = { change(route.copy(ranges = route.ranges + "")) }) {
                Text(stringResource(Res.string.add_range))
            }
        }
    }
    OutlinedButton(
        onClick = { onChange(settings.copy(routes = routes + RouterEntry("", listOf("")))) },
    ) {
        Text(stringResource(Res.string.add_router))
    }
    HorizontalDivider()
    Text(stringResource(Res.string.router_for), style = MaterialTheme.typography.titleSmall)
    Hint(stringResource(Res.string.router_for_hint))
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
        CheckboxRow(stringResource(Res.string.all_networks), choice.all) { onChange(NetworkChoice(all = it)) }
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
                CheckboxRow(stringResource(Res.string.not_joined, name), true) { onChange(choice.copy(names = names - name)) }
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
    PortProtocol.Both -> stringResource(Res.string.tcp_and_udp)
    PortProtocol.Tcp -> "TCP"
    PortProtocol.Udp -> "UDP"
}

@Composable
private fun PortTarget.label(): String = when (this) {
    PortTarget.Normal -> stringResource(Res.string.normal_service)
    PortTarget.LocalhostV4 -> stringResource(Res.string.service_on, "127.0.0.1")
    PortTarget.LocalhostV6 -> stringResource(Res.string.service_on, "::1")
}
