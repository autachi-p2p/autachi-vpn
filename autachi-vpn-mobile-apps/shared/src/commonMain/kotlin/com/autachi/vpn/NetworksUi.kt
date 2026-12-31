package com.autachi.vpn

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.autachi.vpn.resources.Res
import com.autachi.vpn.resources.cancel
import com.autachi.vpn.resources.cant_read_file
import com.autachi.vpn.resources.choose_file
import com.autachi.vpn.resources.choose_profile
import com.autachi.vpn.resources.clipboard_empty
import com.autachi.vpn.resources.copy_my_endpoint_id
import com.autachi.vpn.resources.join
import com.autachi.vpn.resources.join_hint
import com.autachi.vpn.resources.join_network
import com.autachi.vpn.resources.join_text
import com.autachi.vpn.resources.join_title
import com.autachi.vpn.resources.joining
import com.autachi.vpn.resources.leave_and_delete
import com.autachi.vpn.resources.leave_network
import com.autachi.vpn.resources.leave_text
import com.autachi.vpn.resources.leave_title
import com.autachi.vpn.resources.network_profile
import com.autachi.vpn.resources.no_networks
import com.autachi.vpn.resources.open_network
import com.autachi.vpn.resources.open_to_everyone
import com.autachi.vpn.resources.paste
import com.autachi.vpn.resources.profile_guest_hint
import com.autachi.vpn.resources.refresh
import com.autachi.vpn.resources.root_id
import com.autachi.vpn.resources.root_key_expired
import com.autachi.vpn.resources.server_without_ports
import com.autachi.vpn.resources.servers
import com.autachi.vpn.resources.servers_hint
import com.autachi.vpn.resources.share_profile
import com.autachi.vpn.resources.signing_key_valid_until
import org.jetbrains.compose.resources.stringResource

@Composable
internal fun NetworksPage(viewModel: VpnViewModel, onOpen: (NetworkInfo) -> Unit) {
    val networks by viewModel.networks.collectAsStateWithLifecycle()
    val importing by viewModel.importing.collectAsStateWithLifecycle()
    var showJoinDialog by remember { mutableStateOf(false) }

    Button(onClick = { showJoinDialog = true }, enabled = !importing) {
        Text(stringResource(if (importing) Res.string.joining else Res.string.join_network))
    }
    if (networks.isEmpty()) {
        Hint(stringResource(Res.string.no_networks))
    }
    networks.forEach { NetworkEntry(it, onClick = { onOpen(it) }) }
    JoinDialog(viewModel, showJoinDialog, onClose = { showJoinDialog = false })
}

@Composable
private fun NetworkEntry(network: NetworkInfo, onClick: () -> Unit) {
    Card(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainer,
        ),
    ) {
        Row(
            modifier = Modifier.padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(network.domain, style = MaterialTheme.typography.titleMedium)
                val servers = "${stringResource(Res.string.servers)}: ${network.servers.size}"
                val open = stringResource(Res.string.open_to_everyone)
                Hint(if (network.open) "$servers · $open" else servers)
                ExpiredWarning(network)
                if (network.serverWithoutPorts) {
                    Text(
                        stringResource(Res.string.server_without_ports),
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
            Icon(ForwardIcon, contentDescription = null)
        }
    }
}

@Composable
private fun ExpiredWarning(network: NetworkInfo) {
    if (network.validNow) return
    Text(stringResource(Res.string.root_key_expired), color = MaterialTheme.colorScheme.error)
}

@Composable
internal fun NetworkPage(viewModel: VpnViewModel, network: NetworkInfo, onLeave: () -> Unit) {
    val busyNetworks by viewModel.busyNetworks.collectAsStateWithLifecycle()
    val busy = network.root in busyNetworks
    val shareProfile = rememberProfileSharer()
    var showLeaveDialog by remember { mutableStateOf(false) }

    ExpiredWarning(network)
    Section(stringResource(Res.string.servers)) {
        Hint(stringResource(Res.string.servers_hint))
        for (server in network.servers) {
            HorizontalDivider()
            Text(server)
        }
    }
    Section(stringResource(Res.string.network_profile)) {
        val hint = if (network.open) Res.string.open_network else Res.string.profile_guest_hint
        Hint(stringResource(hint))
        OutlinedButton(onClick = { viewModel.shareProfile(network, shareProfile) }) {
            Text(stringResource(Res.string.share_profile))
        }
    }
    AdvancedOptions {
        FlatCard {
            Text(stringResource(Res.string.root_id, ""))
            TechnicalText(network.root)
            network.signingValidUntil?.let {
                HorizontalDivider()
                Text(stringResource(Res.string.signing_key_valid_until, it.substringBefore('T')))
            }
            OutlinedButton(onClick = { viewModel.refreshNetwork(network.root) }, enabled = !busy) {
                Text(stringResource(Res.string.refresh))
            }
        }
    }
    TextButton(onClick = { showLeaveDialog = true }, enabled = !busy) {
        Text(stringResource(Res.string.leave_network), color = MaterialTheme.colorScheme.error)
    }

    if (showLeaveDialog) {
        ConfirmDialog(
            title = stringResource(Res.string.leave_title, network.domain),
            text = stringResource(Res.string.leave_text),
            confirm = stringResource(Res.string.leave_and_delete),
            onConfirm = {
                onLeave()
                viewModel.removeNetwork(network.root)
            },
            onDismiss = { showLeaveDialog = false },
        )
    }
}

@Composable
private fun JoinDialog(viewModel: VpnViewModel, isOpen: Boolean, onClose: () -> Unit) {
    val errorDisplay = LocalErrorDisplay.current
    val clipboard = rememberClipboard()
    val clipboardEmpty = stringResource(Res.string.clipboard_empty)
    val cantReadFile = stringResource(Res.string.cant_read_file)
    // The picker is still open after the dialog is closed.
    val pickProfileFile = rememberProfileFilePicker(
        onError = { errorDisplay.showError("$cantReadFile: ${ErrorManager.mapError(it)}") },
        onPicked = { viewModel.reviewProfile(it) },
    )
    if (!isOpen) return
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(stringResource(Res.string.join_network)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(Res.string.join_hint))
                OutlinedButton(onClick = { clipboard.write(viewModel.nodeId) }) {
                    Text(stringResource(Res.string.copy_my_endpoint_id))
                }
                HorizontalDivider()
                Text(stringResource(Res.string.choose_profile))
                ButtonRow {
                    OutlinedButton(
                        onClick = {
                            onClose()
                            val profile = clipboard.read()
                            if (profile.isNullOrBlank()) {
                                errorDisplay.showError(clipboardEmpty)
                            } else {
                                viewModel.reviewProfile(profile)
                            }
                        },
                    ) {
                        Text(stringResource(Res.string.paste))
                    }
                    OutlinedButton(
                        onClick = {
                            onClose()
                            pickProfileFile()
                        },
                    ) {
                        Text(stringResource(Res.string.choose_file))
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onClose) { Text(stringResource(Res.string.cancel)) }
        },
    )
}

/** Asks before joining a network that this device doesn't trust yet. */
@Composable
internal fun ProfileDialog(viewModel: VpnViewModel) {
    val profileToConfirm by viewModel.profileToConfirm.collectAsStateWithLifecycle()
    val openedProfile by IncomingProfiles.pending.collectAsStateWithLifecycle()
    LaunchedEffect(openedProfile) {
        IncomingProfiles.take()?.let { viewModel.reviewProfile(it) }
    }
    profileToConfirm?.let { pending ->
        ConfirmDialog(
            title = stringResource(Res.string.join_title, pending.info.name),
            text = stringResource(Res.string.join_text, pending.info.domain),
            confirm = stringResource(Res.string.join),
            onConfirm = viewModel::confirmProfile,
            onDismiss = viewModel::dismissProfile,
        )
    }
}
