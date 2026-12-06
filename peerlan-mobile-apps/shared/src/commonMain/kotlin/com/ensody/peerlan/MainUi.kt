package com.ensody.peerlan

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
                VpnScreen(snackbarHostState, Modifier.padding(padding))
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
    val clipboard = rememberClipboard()
    val pickInviteFile = rememberInviteFilePicker(
        onError = { errorDisplay.showError(ErrorManager.mapError(it)) },
        onPicked = { viewModel.importInvite(it) },
    )
    var showJoinDialog by remember { mutableStateOf(false) }
    var joinSelector by remember { mutableStateOf("") }
    var joinVia by remember { mutableStateOf("") }
    val closeJoinDialog = {
        showJoinDialog = false
        joinSelector = ""
        joinVia = ""
    }
    var networkToRemove by remember { mutableStateOf<NetworkInfo?>(null) }

    LaunchedEffect(message) {
        message?.let {
            snackbarHostState.showSnackbar(it)
            viewModel.clearMessage()
        }
    }

    Column(
        modifier = modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("PeerLAN", style = MaterialTheme.typography.headlineMedium)
        Text(if (isRunning) "Tunnel active" else "Tunnel stopped")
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
        Button(onClick = { if (isRunning) viewModel.stop() else viewModel.start() }) {
            Text(if (isRunning) "Stop" else "Start")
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
                    Text("Import a one- or two-line invite:")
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
                                    viewModel.importInvite(invite)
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
                    Text("Or join through a node that already trusts the network:")
                    OutlinedTextField(
                        value = joinSelector,
                        onValueChange = { joinSelector = it },
                        label = { Text("Root key ID or network name") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        textStyle = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                    )
                    OutlinedTextField(
                        value = joinVia,
                        onValueChange = { joinVia = it },
                        label = { Text("EndpointID of a node in the network") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        textStyle = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = FontFamily.Monospace,
                        ),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !importing,
                    onClick = {
                        val selector = joinSelector.trim()
                        val via = joinVia.trim()
                        if (selector.isEmpty() || via.isEmpty()) {
                            errorDisplay.showError(
                                "Enter a root key ID or network name and an EndpointID",
                            )
                        } else {
                            closeJoinDialog()
                            viewModel.joinNetwork(selector, via)
                        }
                    },
                ) {
                    Text("Join via endpoint")
                }
            },
            dismissButton = {
                TextButton(onClick = closeJoinDialog) {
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
            append("DNS-only")
            append(" · ${network.seedCount} seeds")
            append(" · members unknown")
        }
        append(" · ${network.recordCount} records")
        network.signingValidUntil?.let { append(" · signing until $it") }
        if (!network.validNow) append(" · root expired")
    }
