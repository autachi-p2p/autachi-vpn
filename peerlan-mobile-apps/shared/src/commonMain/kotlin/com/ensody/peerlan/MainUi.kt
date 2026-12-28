package com.ensody.peerlan

import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

/** The pages of the app. */
private enum class Page(val title: String) {
    Overview("Overview"),
    Networks("Networks"),
    Settings("Settings"),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
public fun MainUi() {
    PeerLanTheme {
        val snackbarHostState = remember { SnackbarHostState() }
        val uiScope = rememberCoroutineScope()
        val errorDisplay = remember { SnackbarErrorDisplay(snackbarHostState, uiScope) }
        var page by rememberSaveable { mutableStateOf(Page.Overview) }
        CompositionLocalProvider(LocalErrorDisplay provides errorDisplay) {
            val viewModel by buildViewModel {
                VpnViewModel(scope, VpnControllerProvider.get())
            }
            Scaffold(
                topBar = {
                    Column {
                        TopAppBar(title = { Text("PeerLAN") })
                        PrimaryTabRow(selectedTabIndex = page.ordinal) {
                            Page.entries.forEach {
                                Tab(
                                    selected = it == page,
                                    onClick = { page = it },
                                    text = { Text((it.title)) },
                                    unselectedContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                },
                // Stays visible while the user scrolls through the settings.
                bottomBar = { if (page == Page.Settings) SaveBar(viewModel) },
                snackbarHost = { SnackbarHost(snackbarHostState) },
            ) { padding ->
                // imePadding shrinks the scroll area to what the keyboard leaves visible.
                VpnScreen(
                    page,
                    viewModel,
                    snackbarHostState,
                    Modifier.padding(padding).consumeWindowInsets(padding).imePadding(),
                )
            }
        }
    }
}

@Composable
private fun VpnScreen(
    page: Page,
    viewModel: VpnViewModel,
    snackbarHostState: SnackbarHostState,
    modifier: Modifier = Modifier,
) {
    val message by viewModel.message.collectAsStateWithLifecycle()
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
            .pointerInput(focusManager) { detectTapGestures { focusManager.clearFocus() } },
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // Every page keeps its own scroll position.
        key(page) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    // Lines get too long on tablets otherwise.
                    .widthIn(max = 640.dp)
                    .fillMaxWidth()
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                when (page) {
                    Page.Overview -> OverviewPage(viewModel)
                    Page.Networks -> NetworksPage(viewModel)
                    Page.Settings -> SettingsPage(viewModel)
                }
            }
        }
    }
    InviteDialog(viewModel)
}

@Composable
private fun OverviewPage(viewModel: VpnViewModel) {
    val isRunning by viewModel.isRunning.collectAsStateWithLifecycle()
    val isStarting by viewModel.isStarting.collectAsStateWithLifecycle()
    val privateDns by viewModel.privateDns.collectAsStateWithLifecycle()
    val connectionStats by viewModel.connectionStats.collectAsStateWithLifecycle()
    val clipboard = rememberClipboard()
    Section("VPN") {
        Text(
            when {
                isRunning -> "VPN active"
                isStarting -> "VPN is connecting…"
                else -> "VPN stopped"
            },
            style = MaterialTheme.typography.titleLarge,
        )
        Hint("Open connections: ${connectionStats.active}")
        if (connectionStats.dialing > 0) {
            Hint("Still connecting: ${connectionStats.dialing}")
        }
        // All queries go encrypted to that server and never reach PeerLAN.
        if (privateDns.mode == PrivateDnsMode.Strict) {
            Text(
                "Private DNS (${privateDns.hostname.orEmpty()}) is turned on in the Android settings, so the names in your networks don't work. Set it to Automatic or turn it off.",
                color = MaterialTheme.colorScheme.error,
            )
        }
        if (isRunning || isStarting) {
            OutlinedButton(onClick = viewModel::stop) { Text("Stop") }
        } else {
            Button(onClick = viewModel::start) { Text("Start") }
        }
    }
    if (viewModel.nodeId.isNotBlank()) {
        Section("This device") {
            Hint("To join a network, send your EndpointID to the person who manages it.")
            Text(
                viewModel.nodeId,
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            )
            OutlinedButton(onClick = { clipboard.write(viewModel.nodeId) }) {
                Text("Copy EndpointID")
            }
        }
    }
}

@Composable
private fun SettingsPage(viewModel: VpnViewModel) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val networks by viewModel.networks.collectAsStateWithLifecycle()
    val clipboard = rememberClipboard()
    val errorDisplay = LocalErrorDisplay.current
    val clipboardEmpty = "The clipboard is empty or access was denied"
    val actions = SettingsActions(
        change = viewModel::updateSettings,
        copyRelayKey = { viewModel.copyRelayKey(clipboard::write) },
        pasteYaml = {
            val yaml = clipboard.read()
            if (yaml.isNullOrBlank()) {
                errorDisplay.showError(clipboardEmpty)
            } else {
                viewModel.pasteSettings(yaml)
            }
        },
        copyYaml = { viewModel.copySettings(clipboard::write) },
    )
    settings?.let { SettingsForms(it, networks, actions) }
}

@Composable
private fun SaveBar(viewModel: VpnViewModel) {
    val hasChanges by viewModel.hasChanges.collectAsStateWithLifecycle()
    if (!hasChanges) return
    Surface(color = MaterialTheme.colorScheme.surfaceContainer) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                // Above the keyboard, too.
                .windowInsetsPadding(
                    WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal + WindowInsetsSides.Bottom),
                )
                .padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
        ) {
            TextButton(onClick = viewModel::revertSettings) { Text("Revert") }
            Button(onClick = viewModel::saveSettings) { Text("Save") }
        }
    }
}

@Composable
private fun NetworksPage(viewModel: VpnViewModel) {
    val errorDisplay = LocalErrorDisplay.current
    val networks by viewModel.networks.collectAsStateWithLifecycle()
    val busyNetworks by viewModel.busyNetworks.collectAsStateWithLifecycle()
    val importing by viewModel.importing.collectAsStateWithLifecycle()
    val clipboard = rememberClipboard()
    val clipboardEmpty = "The clipboard is empty or access was denied"
    val cantReadFile = "Can't read the file"
    val pickInviteFile = rememberInviteFilePicker(
        onError = { errorDisplay.showError("$cantReadFile: ${ErrorManager.mapError(it)}") },
        onPicked = { viewModel.reviewInvite(it) },
    )
    var showJoinDialog by remember { mutableStateOf(false) }
    val closeJoinDialog = { showJoinDialog = false }
    var networkToRemove by remember { mutableStateOf<NetworkInfo?>(null) }

    Button(onClick = { showJoinDialog = true }, enabled = !importing) {
        Text(if (importing) "Joining…" else "Join network")
    }
    if (networks.isEmpty()) {
        Hint("This device isn't in a network yet. Open an invite (a .peerlan file) to join one.")
    }
    networks.forEach { network ->
        NetworkCard(
            network = network,
            busy = network.root in busyNetworks,
            onRefresh = { viewModel.refreshNetwork(network.root) },
            onRemove = { networkToRemove = network },
        )
    }

    if (showJoinDialog) {
        AlertDialog(
            onDismissRequest = closeJoinDialog,
            title = { Text("Join network") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Choose an invite (a .peerlan file) or paste its text:")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                closeJoinDialog()
                                val invite = clipboard.read()
                                if (invite.isNullOrBlank()) {
                                    errorDisplay.showError(clipboardEmpty)
                                } else {
                                    viewModel.reviewInvite(invite)
                                }
                            },
                        ) {
                            Text("Paste")
                        }
                        OutlinedButton(
                            onClick = {
                                closeJoinDialog()
                                pickInviteFile()
                            },
                        ) {
                            Text("Choose file")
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

    networkToRemove?.let { network ->
        AlertDialog(
            onDismissRequest = { networkToRemove = null },
            title = { Text("Leave ${network.domain}?") },
            text = {
                Text("This device can't reach the network's members anymore, and it needs a new invite to join again. Everything stored about the network is deleted from this device.")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        networkToRemove = null
                        viewModel.removeNetwork(network.root)
                    },
                ) {
                    Text("Leave and delete")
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

/** Asks before joining a network that this device doesn't trust yet. */
@Composable
private fun InviteDialog(viewModel: VpnViewModel) {
    val inviteToConfirm by viewModel.inviteToConfirm.collectAsStateWithLifecycle()
    val openedInvite by IncomingInvites.pending.collectAsStateWithLifecycle()
    LaunchedEffect(openedInvite) {
        IncomingInvites.take()?.let { viewModel.reviewInvite(it) }
    }
    inviteToConfirm?.let { pending ->
        AlertDialog(
            onDismissRequest = viewModel::dismissInvite,
            title = { Text("Join ${pending.info.name}?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("This network takes over the DNS domain ${pending.info.domain} and all its subdomains. Names under it will only be resolved by this network's owner, not by the Internet's DNS. Only join if you trust whoever sent you this invite with that domain.")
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
}

@Composable
private fun NetworkCard(
    network: NetworkInfo,
    busy: Boolean,
    onRefresh: () -> Unit,
    onRemove: () -> Unit,
) {
    FlatCard {
        Text(network.domain, style = MaterialTheme.typography.titleMedium)
        Text(
            "Root ID: ${network.root}",
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
        )
        Text(networkDetails(network), style = MaterialTheme.typography.bodyMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onRefresh, enabled = !busy) {
                Text("Refresh")
            }
            TextButton(onClick = onRemove, enabled = !busy) {
                Text("Leave", color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun networkDetails(network: NetworkInfo): String {
    val details = buildList {
        if (network.fullState) {
            add("Members: ${network.memberCount}")
        } else {
            // A client only knows the seeds and servers.
            add("Seeds: ${network.seedCount}")
        }
        add("DNS records: ${network.recordCount}")
        if (network.open) add("open to everyone")
        network.signingValidUntil?.let {
            add("Signing key valid until $it")
        }
        if (!network.validNow) add("The root key has expired")
    }
    return details.joinToString(" · ")
}
