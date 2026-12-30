package com.autachi.vpn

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
import com.autachi.vpn.resources.Res
import com.autachi.vpn.resources.cancel
import com.autachi.vpn.resources.cant_read_file
import com.autachi.vpn.resources.choose_file
import com.autachi.vpn.resources.choose_invite
import com.autachi.vpn.resources.clipboard_empty
import com.autachi.vpn.resources.connecting_peers
import com.autachi.vpn.resources.copy_endpoint_id
import com.autachi.vpn.resources.dns_records
import com.autachi.vpn.resources.join
import com.autachi.vpn.resources.join_network
import com.autachi.vpn.resources.join_text
import com.autachi.vpn.resources.join_title
import com.autachi.vpn.resources.joining
import com.autachi.vpn.resources.leave
import com.autachi.vpn.resources.leave_and_delete
import com.autachi.vpn.resources.leave_text
import com.autachi.vpn.resources.leave_title
import com.autachi.vpn.resources.member_count
import com.autachi.vpn.resources.networks
import com.autachi.vpn.resources.no_networks
import com.autachi.vpn.resources.open_connections
import com.autachi.vpn.resources.open_to_everyone
import com.autachi.vpn.resources.overview
import com.autachi.vpn.resources.paste
import com.autachi.vpn.resources.peerlan_import_failed
import com.autachi.vpn.resources.peerlan_imported
import com.autachi.vpn.resources.private_dns_warning
import com.autachi.vpn.resources.refresh
import com.autachi.vpn.resources.revert
import com.autachi.vpn.resources.root_id
import com.autachi.vpn.resources.root_key_expired
import com.autachi.vpn.resources.save
import com.autachi.vpn.resources.seed_count
import com.autachi.vpn.resources.send_endpoint_id
import com.autachi.vpn.resources.settings
import com.autachi.vpn.resources.signing_key_valid_until
import com.autachi.vpn.resources.start
import com.autachi.vpn.resources.stop
import com.autachi.vpn.resources.this_device
import com.autachi.vpn.resources.vpn_active
import com.autachi.vpn.resources.vpn_connecting
import com.autachi.vpn.resources.vpn_stopped
import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.stringResource

/** The pages of the app. */
private enum class Page(val title: StringResource) {
    Overview(Res.string.overview),
    Networks(Res.string.networks),
    Settings(Res.string.settings),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
public fun MainUi() {
    AutachiTheme {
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
                        TopAppBar(title = { Text("Autachi VPN") })
                        PrimaryTabRow(selectedTabIndex = page.ordinal) {
                            Page.entries.forEach {
                                Tab(
                                    selected = it == page,
                                    onClick = { page = it },
                                    text = { Text(stringResource(it.title)) },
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
    PeerLanImportDialog()
}

@Composable
private fun OverviewPage(viewModel: VpnViewModel) {
    val isRunning by viewModel.isRunning.collectAsStateWithLifecycle()
    val isStarting by viewModel.isStarting.collectAsStateWithLifecycle()
    val privateDns by viewModel.privateDns.collectAsStateWithLifecycle()
    val connectionStats by viewModel.connectionStats.collectAsStateWithLifecycle()
    val loadError by viewModel.loadError.collectAsStateWithLifecycle()
    loadError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    val clipboard = rememberClipboard()
    Section("VPN") {
        Text(
            when {
                isRunning -> stringResource(Res.string.vpn_active)
                isStarting -> stringResource(Res.string.vpn_connecting)
                else -> stringResource(Res.string.vpn_stopped)
            },
            style = MaterialTheme.typography.titleLarge,
        )
        Hint(stringResource(Res.string.open_connections, connectionStats.active))
        if (connectionStats.dialing > 0) {
            Hint(stringResource(Res.string.connecting_peers, connectionStats.dialing))
        }
        // All queries go encrypted to that server and never reach Autachi VPN.
        if (privateDns.mode == PrivateDnsMode.Strict) {
            Text(
                stringResource(Res.string.private_dns_warning, privateDns.hostname.orEmpty()),
                color = MaterialTheme.colorScheme.error,
            )
        }
        if (isRunning || isStarting) {
            OutlinedButton(onClick = viewModel::stop) { Text(stringResource(Res.string.stop)) }
        } else {
            Button(onClick = viewModel::start) { Text(stringResource(Res.string.start)) }
        }
    }
    if (viewModel.nodeId.isNotBlank()) {
        Section(stringResource(Res.string.this_device)) {
            Hint(stringResource(Res.string.send_endpoint_id))
            Text(
                viewModel.nodeId,
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            )
            OutlinedButton(onClick = { clipboard.write(viewModel.nodeId) }) {
                Text(stringResource(Res.string.copy_endpoint_id))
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
    val clipboardEmpty = stringResource(Res.string.clipboard_empty)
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
            TextButton(onClick = viewModel::revertSettings) { Text(stringResource(Res.string.revert)) }
            Button(onClick = viewModel::saveSettings) { Text(stringResource(Res.string.save)) }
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
    val clipboardEmpty = stringResource(Res.string.clipboard_empty)
    val cantReadFile = stringResource(Res.string.cant_read_file)
    val pickInviteFile = rememberInviteFilePicker(
        onError = { errorDisplay.showError("$cantReadFile: ${ErrorManager.mapError(it)}") },
        onPicked = { viewModel.reviewInvite(it) },
    )
    var showJoinDialog by remember { mutableStateOf(false) }
    val closeJoinDialog = { showJoinDialog = false }
    var networkToRemove by remember { mutableStateOf<NetworkInfo?>(null) }

    Button(onClick = { showJoinDialog = true }, enabled = !importing) {
        Text(stringResource(if (importing) Res.string.joining else Res.string.join_network))
    }
    if (networks.isEmpty()) {
        Hint(stringResource(Res.string.no_networks))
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
            title = { Text(stringResource(Res.string.join_network)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(Res.string.choose_invite))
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
                            Text(stringResource(Res.string.paste))
                        }
                        OutlinedButton(
                            onClick = {
                                closeJoinDialog()
                                pickInviteFile()
                            },
                        ) {
                            Text(stringResource(Res.string.choose_file))
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = closeJoinDialog) {
                    Text(stringResource(Res.string.cancel))
                }
            },
        )
    }

    networkToRemove?.let { network ->
        AlertDialog(
            onDismissRequest = { networkToRemove = null },
            title = { Text(stringResource(Res.string.leave_title, network.domain)) },
            text = {
                Text(stringResource(Res.string.leave_text))
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        networkToRemove = null
                        viewModel.removeNetwork(network.root)
                    },
                ) {
                    Text(stringResource(Res.string.leave_and_delete))
                }
            },
            dismissButton = {
                TextButton(onClick = { networkToRemove = null }) {
                    Text(stringResource(Res.string.cancel))
                }
            },
        )
    }
}

/** Tells what to do with the PeerLAN app after its data was taken over. */
@Composable
private fun PeerLanImportDialog() {
    val result by PeerLanImport.result.collectAsStateWithLifecycle()
    val text = when (val current = result) {
        null -> return
        PeerLanImportResult.Imported -> stringResource(Res.string.peerlan_imported)
        is PeerLanImportResult.Failed ->
            stringResource(Res.string.peerlan_import_failed, current.reason)
    }
    AlertDialog(
        onDismissRequest = PeerLanImport::dismiss,
        title = { Text("PeerLAN → Autachi VPN") },
        text = { Text(text) },
        confirmButton = {
            TextButton(onClick = PeerLanImport::dismiss) { Text("OK") }
        },
    )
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
            title = { Text(stringResource(Res.string.join_title, pending.info.name)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(Res.string.join_text, pending.info.domain))
                    Text(
                        stringResource(Res.string.root_id, pending.info.root),
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = viewModel::confirmInvite) {
                    Text(stringResource(Res.string.join))
                }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissInvite) {
                    Text(stringResource(Res.string.cancel))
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
            stringResource(Res.string.root_id, network.root),
            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
        )
        Text(networkDetails(network), style = MaterialTheme.typography.bodyMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = onRefresh, enabled = !busy) {
                Text(stringResource(Res.string.refresh))
            }
            TextButton(onClick = onRemove, enabled = !busy) {
                Text(stringResource(Res.string.leave), color = MaterialTheme.colorScheme.error)
            }
        }
    }
}

@Composable
private fun networkDetails(network: NetworkInfo): String {
    val details = buildList {
        if (network.fullState) {
            add(stringResource(Res.string.member_count, network.memberCount))
        } else {
            // A client only knows the seeds and servers.
            add(stringResource(Res.string.seed_count, network.seedCount))
        }
        add(stringResource(Res.string.dns_records, network.recordCount))
        if (network.open) add(stringResource(Res.string.open_to_everyone))
        network.signingValidUntil?.let {
            add(stringResource(Res.string.signing_key_valid_until, it))
        }
        if (!network.validNow) add(stringResource(Res.string.root_key_expired))
    }
    return details.joinToString(" · ")
}
