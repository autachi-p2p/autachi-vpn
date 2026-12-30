package com.autachi.vpn

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.text.input.KeyboardType
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.autachi.vpn.resources.Res
import com.autachi.vpn.resources.add_dns_server
import com.autachi.vpn.resources.all_settings_yaml
import com.autachi.vpn.resources.clipboard_empty
import com.autachi.vpn.resources.copy_as_yaml
import com.autachi.vpn.resources.custom_dns_hint
import com.autachi.vpn.resources.dns_hint
import com.autachi.vpn.resources.encrypted_dns
import com.autachi.vpn.resources.mdns
import com.autachi.vpn.resources.mtu
import com.autachi.vpn.resources.normal_dns
import com.autachi.vpn.resources.other_servers
import com.autachi.vpn.resources.paste_yaml
import com.autachi.vpn.resources.relay_proxy
import com.autachi.vpn.resources.relay_proxy_port
import com.autachi.vpn.resources.yaml_format
import com.autachi.vpn.resources.yaml_only_hint
import org.jetbrains.compose.resources.stringResource

/** Well-known DNS servers without a contract or an account. */
private val knownDnsServers = listOf(
    "Quad9" to "https://dns.quad9.net/dns-query",
    "Cloudflare" to "https://cloudflare-dns.com/dns-query",
    "Google" to "https://dns.google/dns-query",
)

@Composable
internal fun SettingsPage(viewModel: VpnViewModel) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    settings?.let {
        FlatCard { ConnectionForm(it, viewModel::updateSettings) }
        YamlSection(viewModel)
    }
}

@Composable
private fun ColumnScope.ConnectionForm(settings: Settings, onChange: (Settings) -> Unit) {
    SwitchRow(stringResource(Res.string.mdns), settings.mdns) {
        onChange(settings.copy(mdns = it))
    }
    HorizontalDivider()
    val proxyPort = settings.relayProxyPort
    SwitchRow(stringResource(Res.string.relay_proxy), proxyPort != null) {
        onChange(settings.copy(relayProxyPort = if (it) randomPort() else null))
    }
    if (proxyPort != null) {
        NumberField(stringResource(Res.string.relay_proxy_port), proxyPort) {
            onChange(settings.copy(relayProxyPort = it))
        }
    }
    HorizontalDivider()
    NumberField(stringResource(Res.string.mtu), settings.mtu) { onChange(settings.copy(mtu = it)) }
}

@Composable
private fun YamlSection(viewModel: VpnViewModel) {
    val clipboard = rememberClipboard()
    val errorDisplay = LocalErrorDisplay.current
    val clipboardEmpty = stringResource(Res.string.clipboard_empty)
    Section(stringResource(Res.string.all_settings_yaml)) {
        Hint(stringResource(Res.string.yaml_format))
        Hint(stringResource(Res.string.yaml_only_hint))
        ButtonRow {
            OutlinedButton(
                onClick = {
                    val yaml = clipboard.read()
                    if (yaml.isNullOrBlank()) {
                        errorDisplay.showError(clipboardEmpty)
                    } else {
                        viewModel.pasteSettings(yaml)
                    }
                },
            ) {
                Text(stringResource(Res.string.paste_yaml))
            }
            OutlinedButton(onClick = { viewModel.copySettings(clipboard::write) }) {
                Text(stringResource(Res.string.copy_as_yaml))
            }
        }
    }
}

/** The chosen [servers] for the overview. */
@Composable
internal fun describeDns(servers: List<String>): String {
    if (servers.isEmpty()) return stringResource(Res.string.normal_dns)
    val known = knownDnsServers.firstOrNull { (_, url) -> servers == listOf(url) }
    return known?.let { (name, _) -> stringResource(Res.string.encrypted_dns, name) }
        ?: servers.filter(String::isNotBlank).joinToString(", ")
            .ifEmpty { stringResource(Res.string.other_servers) }
}

@Composable
internal fun DnsPage(viewModel: VpnViewModel) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    settings?.let { current ->
        FlatCard {
            DnsForm(current.dnsServers) { viewModel.updateSettings(current.copy(dnsServers = it)) }
        }
    }
}

@Composable
private fun DnsForm(servers: List<String>, onChange: (List<String>) -> Unit) {
    Hint(stringResource(Res.string.dns_hint))
    val isOther = servers.isNotEmpty() && knownDnsServers.none { (_, url) -> servers == listOf(url) }
    Column {
        RadioRow(stringResource(Res.string.normal_dns), servers.isEmpty()) { onChange(emptyList()) }
        for ((name, url) in knownDnsServers) {
            RadioRow(stringResource(Res.string.encrypted_dns, name), servers == listOf(url)) {
                onChange(listOf(url))
            }
        }
        // An empty field to fill in.
        RadioRow(stringResource(Res.string.other_servers), isOther) {
            if (!isOther) onChange(listOf(""))
        }
    }
    if (!isOther) return
    Hint(stringResource(Res.string.custom_dns_hint))
    InputList("https://…, tls://1.1.1.1, 1.1.1.1", servers, KeyboardType.Uri) {
        // Without any, the choice would jump to the normal DNS.
        onChange(it.ifEmpty { listOf("") })
    }
    OutlinedButton(onClick = { onChange(servers + "") }) {
        Text(stringResource(Res.string.add_dns_server))
    }
}
