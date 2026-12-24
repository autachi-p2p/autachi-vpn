package com.ensody.peerlan

import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@Composable
public fun MainUi() {
    MaterialTheme {
        val snackbarHostState = remember { SnackbarHostState() }
        val scope = rememberCoroutineScope()
        val errorDisplay = remember { SnackbarErrorDisplay(snackbarHostState, scope) }
        CompositionLocalProvider(LocalErrorDisplay provides errorDisplay) {
            Scaffold(snackbarHost = { SnackbarHost(snackbarHostState) }) { padding ->
                // imePadding shrinks the scroll area to what the keyboard leaves visible.
                VpnScreen(
                    snackbarHostState,
                    Modifier.padding(padding).consumeWindowInsets(padding).imePadding(),
                )
            }
        }
    }
}

@Composable
private fun VpnScreen(snackbarHostState: SnackbarHostState, modifier: Modifier = Modifier) {
    val viewModel by buildViewModel {
        VpnViewModel(scope, VpnControllerProvider.obtain())
    }
    val errorDisplay = LocalErrorDisplay.current
    val isRunning by viewModel.isRunning.collectAsStateWithLifecycle()
    val isStarting by viewModel.isStarting.collectAsStateWithLifecycle()
    val endpointDraft by viewModel.endpointDraft.collectAsStateWithLifecycle()
    val firewallDraft by viewModel.firewallDraft.collectAsStateWithLifecycle()
    val routesDraft by viewModel.routesDraft.collectAsStateWithLifecycle()
    val isDirty by viewModel.isDirty.collectAsStateWithLifecycle()
    val networks by viewModel.networks.collectAsStateWithLifecycle()
    val busyNetworks by viewModel.busyNetworks.collectAsStateWithLifecycle()
    val importing by viewModel.importing.collectAsStateWithLifecycle()
    val privateDnsWarning by viewModel.privateDnsWarning.collectAsStateWithLifecycle()
    val connectionStats by viewModel.connectionStats.collectAsStateWithLifecycle()
    val message by viewModel.message.collectAsStateWithLifecycle()
    val inviteToConfirm by viewModel.inviteToConfirm.collectAsStateWithLifecycle()
    val openedInvite by IncomingInvites.pending.collectAsStateWithLifecycle()
    val clipboard = rememberClipboard()
    val pickInviteFile = rememberInviteFilePicker(
        onError = { errorDisplay.showError(ErrorManager.mapError(it)) },
        onPicked = { viewModel.reviewInvite(it) },
    )
    var showJoinDialog by remember { mutableStateOf(false) }
    val closeJoinDialog = { showJoinDialog = false }
    var networkToRemove by remember { mutableStateOf<NetworkInfo?>(null) }

    LaunchedEffect(openedInvite) {
        IncomingInvites.take()?.let { viewModel.reviewInvite(it) }
    }

    LaunchedEffect(message) {
        message?.let {
            snackbarHostState.showSnackbar(it)
            viewModel.clearMessage()
        }
    }

    val focusManager = LocalFocusManager.current
    Column(
        modifier = modifier
            .fillMaxSize()
            // Tapping outside of a text field closes the keyboard.
            .pointerInput(focusManager) { detectTapGestures { focusManager.clearFocus() } }
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("PeerLAN", style = MaterialTheme.typography.headlineMedium)
        Text(
            when {
                isRunning -> "Tunnel active"
                isStarting -> "Tunnel connecting…"
                else -> "Tunnel stopped"
            },
        )
        Text(
            "Connections: ${connectionStats.active} active, ${connectionStats.dialing} dialing",
            style = MaterialTheme.typography.bodySmall,
        )
        if (viewModel.nodeId.isNotBlank()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "EndpointID: ${viewModel.nodeId}",
                    modifier = Modifier.weight(1f),
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                )
                OutlinedButton(onClick = { clipboard.write(viewModel.nodeId) }) {
                    Text("Copy")
                }
            }
        }
        val canStop = isRunning || isStarting
        Button(onClick = { if (canStop) viewModel.stop() else viewModel.start() }) {
            Text(if (canStop) "Stop" else "Start")
        }

        privateDnsWarning?.let { warning ->
            Text(warning, color = MaterialTheme.colorScheme.error)
        }

        Text("Networks", style = MaterialTheme.typography.titleMedium)
        Button(onClick = { showJoinDialog = true }, enabled = !importing) {
            Text(if (importing) "Joining…" else "Join network")
        }
        if (networks.isEmpty()) {
            Text("(no joined networks)", style = MaterialTheme.typography.bodyMedium)
        } else {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                networks.forEach { network ->
                    NetworkCard(
                        network = network,
                        busy = network.root in busyNetworks,
                        onRefresh = { viewModel.refreshNetwork(network.root) },
                        onRemove = { networkToRemove = network },
                    )
                }
            }
        }

        ConfigEditor("Endpoint config", endpointDraft) { viewModel.updateEndpointDraft(it) }
        ConfigEditor("Firewall", firewallDraft) { viewModel.updateFirewallDraft(it) }
        ConfigEditor("Routes", routesDraft) { viewModel.updateRoutesDraft(it) }
        Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            Button(onClick = { viewModel.save() }, enabled = isDirty) {
                Text("Save")
            }
            OutlinedButton(onClick = { viewModel.cancel() }, enabled = isDirty) {
                Text("Cancel")
            }
        }
    }

    if (showJoinDialog) {
        AlertDialog(

            onDismissRequest = closeJoinDialog,
            title = { Text("Join network") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Import an invite (a .peerlan file or its text):")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                closeJoinDialog()
                                val invite = clipboard.read()
                                if (invite.isNullOrBlank()) {
                                    errorDisplay.showError(
                                        "Clipboard is empty or access was denied",
                                    )
                                } else {
                                    viewModel.reviewInvite(invite)
                                }
                            },
                        ) {
                            Text("From clipboard")
                        }
                        OutlinedButton(
                            onClick = {
                                closeJoinDialog()
                                pickInviteFile()
                            },
                        ) {
                            Text("From file")
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = closeJoinDialog) {
                    Text("Cancel")
                }
            },
        )
    }

    inviteToConfirm?.let { pending ->
        AlertDialog(
            onDismissRequest = viewModel::dismissInvite,
            title = { Text("Join ${pending.info.name}?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("This network takes over the DNS domain ${pending.info.domain} and all its subdomains.")
                    Text(
                        "Names under it will only be resolved by this network's owner, not by the " +
                            "Internet's DNS. Only join if you trust whoever sent you this invite " +
                            "with that domain.",
                    )
                    Text(
                        "Root ID: ${pending.info.root}",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = viewModel::confirmInvite) {
                    Text("Join")
                }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissInvite) {
                    Text("Cancel")
                }
            },
        )
    }

    networkToRemove?.let { network ->
        AlertDialog(
            onDismissRequest = { networkToRemove = null },
            title = { Text("Remove network?") },
            text = {
                Text(
                    "Remove ${network.domain} from this device?",
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        networkToRemove = null
                        viewModel.removeNetwork(network.root)
                    },
                ) {
                    Text("Remove")
                }
            },
            dismissButton = {
                TextButton(onClick = { networkToRemove = null }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@Composable
private fun ConfigEditor(label: String, value: String, onValueChange: (String) -> Unit) {
    Text(label, style = MaterialTheme.typography.titleMedium)
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = Modifier.fillMaxWidth().height(160.dp),
        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
    )
}

@Composable
private fun NetworkCard(
    network: NetworkInfo,
    busy: Boolean,
    onRefresh: () -> Unit,
    onRemove: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(network.domain, style = MaterialTheme.typography.titleSmall)
            Text(
                "Root ID: ${network.root}",
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            )
            Text(networkDetails(network), style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = onRefresh, enabled = !busy) {
                    Text(if (busy) "Working…" else "Refresh")
                }
                TextButton(onClick = onRemove, enabled = !busy) {
                    Text("Remove", color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}

internal fun networkDetails(network: NetworkInfo): String =
    buildString {
        append(if (network.open) "Open" else "Closed")
        append(" · ")
        if (network.fullState) {
            append("full state")
            append(" · ${network.memberCount} members")
        } else {
            append("client-only")
            append(" · ${network.seedCount} seeds")
            append(" · members unknown")
        }
        append(" · ${network.recordCount} records")
        network.signingValidUntil?.let { append(" · signing until $it") }
        if (!network.validNow) append(" · root expired")
    }
