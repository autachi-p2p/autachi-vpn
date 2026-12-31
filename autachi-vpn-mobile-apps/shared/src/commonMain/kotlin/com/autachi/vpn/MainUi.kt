package com.autachi.vpn

import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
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
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigationevent.NavigationEventInfo
import androidx.navigationevent.compose.NavigationBackHandler
import androidx.navigationevent.compose.rememberNavigationEventState
import com.autachi.vpn.resources.Res
import com.autachi.vpn.resources.back
import com.autachi.vpn.resources.connected_peers
import com.autachi.vpn.resources.connecting_peers
import com.autachi.vpn.resources.copy
import com.autachi.vpn.resources.dns_servers
import com.autachi.vpn.resources.networks
import com.autachi.vpn.resources.none
import com.autachi.vpn.resources.overview
import com.autachi.vpn.resources.peerlan_import_failed
import com.autachi.vpn.resources.peerlan_imported
import com.autachi.vpn.resources.private_dns_warning
import com.autachi.vpn.resources.revert
import com.autachi.vpn.resources.save
import com.autachi.vpn.resources.send_endpoint_id
import com.autachi.vpn.resources.server_without_ports
import com.autachi.vpn.resources.settings
import com.autachi.vpn.resources.start
import com.autachi.vpn.resources.stop
import com.autachi.vpn.resources.this_device
import com.autachi.vpn.resources.vpn_active
import com.autachi.vpn.resources.vpn_connecting
import com.autachi.vpn.resources.vpn_stopped
import org.jetbrains.compose.resources.stringResource

/** The pages of the app. Those without a [parent] are tabs. */
private enum class Page(val parent: Page? = null) {
    Overview,
    Networks,
    Settings,
    DnsServers(parent = Overview),
    Network(parent = Networks),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
public fun MainUi() {
    AutachiTheme {
        val snackbarHostState = remember { SnackbarHostState() }
        val uiScope = rememberCoroutineScope()
        val errorDisplay = remember { SnackbarErrorDisplay(snackbarHostState, uiScope) }
        var page by rememberSaveable { mutableStateOf(Page.Overview) }
        // The root ID of the network that Page.Network shows.
        var openNetwork by rememberSaveable { mutableStateOf("") }
        CompositionLocalProvider(LocalErrorDisplay provides errorDisplay) {
            val viewModel by buildViewModel {
                VpnViewModel(scope, VpnControllerProvider.get())
            }
            LifecycleEventEffect(Lifecycle.Event.ON_START) { viewModel.loadNetworks() }
            val networks by viewModel.networks.collectAsStateWithLifecycle()
            val network = networks.firstOrNull { it.root == openNetwork }
            val goBack = { page = page.parent ?: page }
            NavigationBackHandler(
                state = rememberNavigationEventState(NavigationEventInfo.None),
                isBackEnabled = page.parent != null,
                onBackCompleted = goBack,
            )
            Scaffold(
                topBar = {
                    Column {
                        when (page) {
                            Page.DnsServers -> SubpageBar(stringResource(Res.string.dns_servers), goBack)
                            Page.Network -> SubpageBar(network?.domain.orEmpty(), goBack)
                            else -> Tabs(page) { page = it }
                        }
                        PortsWarning(networks.filter { it.serverWithoutPorts })
                    }
                },
                // Stays visible until the user saves or reverts the changes.
                bottomBar = { SaveBar(viewModel) },
                snackbarHost = { SnackbarHost(snackbarHostState) },
            ) { padding ->
                // imePadding shrinks the scroll area to what the keyboard leaves visible.
                val modifier = Modifier.padding(padding).consumeWindowInsets(padding).imePadding()
                ShowMessages(viewModel, snackbarHostState)
                // Every page keeps its own scroll position.
                key(page) {
                    ScrollingPage(modifier) {
                        when (page) {
                            Page.Overview -> OverviewPage(viewModel, onEditDns = { page = Page.DnsServers })
                            Page.Networks -> NetworksPage(viewModel) {
                                openNetwork = it.root
                                page = Page.Network
                            }
                            Page.Settings -> SettingsPage(viewModel)
                            Page.DnsServers -> DnsPage(viewModel)
                            Page.Network -> network?.let { NetworkPage(viewModel, it, onLeave = goBack) }
                        }
                    }
                }
                ProfileDialog(viewModel)
                PeerLanImportDialog()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Tabs(page: Page, onSelect: (Page) -> Unit) {
    val tabs = listOf(
        Page.Overview to stringResource(Res.string.overview),
        Page.Networks to stringResource(Res.string.networks),
        Page.Settings to stringResource(Res.string.settings),
    )
    Column {
        TopAppBar(title = { Text("Autachi VPN") })
        PrimaryTabRow(selectedTabIndex = page.ordinal) {
            for ((tab, title) in tabs) {
                Tab(
                    selected = tab == page,
                    onClick = { onSelect(tab) },
                    text = { Text(title) },
                    unselectedContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SubpageBar(title: String, onBack: () -> Unit) {
    TopAppBar(
        title = { Text(title) },
        navigationIcon = {
            IconButton(onClick = onBack) { Icon(BackIcon, stringResource(Res.string.back)) }
        },
    )
}

/** Warns about the [networks] where this device is a server without open ports. */
@Composable
private fun PortsWarning(networks: List<NetworkInfo>) {
    if (networks.isEmpty()) return
    val names = networks.joinToString { it.domain }
    Surface(color = MaterialTheme.colorScheme.errorContainer) {
        Text(
            "${stringResource(Res.string.server_without_ports)}: $names",
            modifier = Modifier
                .fillMaxWidth()
                .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal))
                .padding(horizontal = 16.dp, vertical = 12.dp),
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

@Composable
private fun ShowMessages(viewModel: VpnViewModel, snackbarHostState: SnackbarHostState) {
    val message by viewModel.message.collectAsStateWithLifecycle()
    LaunchedEffect(message) {
        message?.let {
            snackbarHostState.showSnackbar(it)
            viewModel.clearMessage()
        }
    }
}

@Composable
private fun ScrollingPage(modifier: Modifier, content: @Composable ColumnScope.() -> Unit) {
    val focusManager = LocalFocusManager.current
    Column(
        modifier = modifier
            .fillMaxSize()
            // Tapping outside of a text field closes the keyboard.
            .pointerInput(focusManager) { detectTapGestures { focusManager.clearFocus() } },
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                // Lines get too long on tablets otherwise.
                .widthIn(max = 640.dp)
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
            content = content,
        )
    }
}

@Composable
private fun OverviewPage(viewModel: VpnViewModel, onEditDns: () -> Unit) {
    val loadError by viewModel.loadError.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    loadError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    StatusCard(viewModel)
    if (viewModel.nodeId.isNotBlank()) {
        val clipboard = rememberClipboard()
        Section(stringResource(Res.string.this_device)) {
            Hint(stringResource(Res.string.send_endpoint_id))
            TechnicalText(viewModel.nodeId)
            OutlinedButton(onClick = { clipboard.write(viewModel.nodeId) }) {
                Text(stringResource(Res.string.copy))
            }
        }
    }
    settings?.let {
        FlatCard {
            SettingRow(stringResource(Res.string.dns_servers), describeDns(it.dnsServers), onEditDns)
        }
    }
}

@Composable
private fun StatusCard(viewModel: VpnViewModel) {
    val isRunning by viewModel.isRunning.collectAsStateWithLifecycle()
    val isStarting by viewModel.isStarting.collectAsStateWithLifecycle()
    val privateDns by viewModel.privateDns.collectAsStateWithLifecycle()
    val title = when {
        isRunning -> Res.string.vpn_active
        isStarting -> Res.string.vpn_connecting
        else -> Res.string.vpn_stopped
    }
    Section(stringResource(title)) {
        if (isRunning) ConnectedDevices(viewModel)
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
}

@Composable
private fun ConnectedDevices(viewModel: VpnViewModel) {
    val stats by viewModel.connectionStats.collectAsStateWithLifecycle()
    val connected = if (stats.active > 0) stats.active.toString() else stringResource(Res.string.none)
    Hint(stringResource(Res.string.connected_peers, connected))
    if (stats.dialing > 0) {
        Hint(stringResource(Res.string.connecting_peers, stats.dialing))
    }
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
