package com.github.vortexvpn.ui.home

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import android.util.Log
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.delay
import com.github.vortexvpn.R
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.ui.GeoAssetsActivity
import com.github.vortexvpn.ui.ui.theme.ExpiredRedBorder
import com.github.vortexvpn.ui.ui.theme.ExpiredRedContainerDark
import com.github.vortexvpn.ui.ui.theme.ExpiredRedContainerLight
import com.github.vortexvpn.ui.ui.theme.ExpiredRedTextDark
import com.github.vortexvpn.ui.ui.theme.ExpiredRedTextLight
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme
import okio.IOException
import java.io.File

class HomeFragment : Fragment() {

    private val TAG = "HomeFragment"

    private val viewModel: HomeViewModel by lazy {
        ViewModelProvider(this)[HomeViewModel::class.java]
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnServiceInternal()
        } else if (isAdded) {
            viewModel.updateMessage(getString(R.string.home_permission_needed))
        }
    }

    private var binder by mutableStateOf<VortexVpnService.VortexVpnBinder?>(null)
    private var bound = false

    private val vpnStatusListener = object : VortexVpnService.VPNStateListener {
        override fun onStateChanged(state: VortexVpnService.VPNState) {
            Log.i(TAG, "onStatusChanged $state")
            viewModel.updateVpnState(state)
        }

        override fun onMessage(msg: String) {
            viewModel.updateMessage(msg)
        }

        override fun onQuickPopupEvent(
            event: VortexVpnService.QuickPopupEvent,
            attemptNumber: Int
        ) {
            viewModel.triggerQuickPopup(event, attemptNumber)
        }
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, service: IBinder) {
            val current = service as VortexVpnService.VortexVpnBinder
            current.addListener(vpnStatusListener)
            viewModel.updateVpnState(current.state)
            binder = current
        }

        override fun onServiceDisconnected(name: ComponentName) {
            binder = null
        }
    }

    override fun onStart() {
        super.onStart()
        bound = requireContext().bindService(
            Intent(requireContext(), VortexVpnService::class.java),
            connection,
            Context.BIND_AUTO_CREATE
        )
    }

    override fun onStop() {
        binder?.removeListener(vpnStatusListener)
        binder = null
        if (bound) requireContext().unbindService(connection)
        bound = false
        super.onStop()
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        return inflater.inflate(R.layout.fragment_home, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        val composeView = view.findViewById<ComposeView>(R.id.compose_view)
        composeView.setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnViewTreeLifecycleDestroyed)
        composeView.setContent {
            VortexVpnTheme {
                HomeScreen()
            }
        }
    }

    private fun navigateToProxiesTab() {
        (activity as? MainActivity)?.openProxiesTab()
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun HomeScreen() {
        val vpnState = viewModel.vpnState.takeIf { binder != null }
        val quickPopup = viewModel.quickPopup
        val groups = viewModel.groups
        val activeTab = viewModel.activeTab

        LaunchedEffect(quickPopup?.id) {
            val currentPopup = quickPopup ?: return@LaunchedEffect
            delay(3000L)
            viewModel.dismissQuickPopup(currentPopup.id)
        }

        val popup = quickPopup?.takeIf { it.event.matchesState(vpnState) }
        val state = connectionPresentation(vpnState, viewModel.profilesReady,
            viewModel.selectedEntry != null, viewModel.selectedEntry?.expired == true)

        Box(modifier = Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
            if (vpnState == VortexVpnService.VPNState.CONNECTED && groups.isNotEmpty()) {
                // Scroll the controls and group picker together on short displays and large fonts.
                val tabs = groups.keys.toList()
                val selected = activeTab?.let { groups[it] }
                LazyVerticalGrid(
                    modifier = Modifier.fillMaxSize().padding(horizontal = 12.dp),
                    columns = GridCells.Adaptive(minSize = 160.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    item(span = { GridItemSpan(maxLineSpan) }) {
                        Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            ConnectionControls(state)
                        }
                    }
                    item(span = { GridItemSpan(maxLineSpan) }) {
                        PrimaryScrollableTabRow(
                            tabs.indexOfFirst { it == activeTab }.coerceAtLeast(0),
                            edgePadding = 0.dp,
                        ) {
                            for (tab in tabs) {
                                Tab(
                                    selected = tab == activeTab,
                                    onClick = { viewModel.updateActiveTab(tab) },
                                    text = { Text(tab.label) },
                                )
                            }
                        }
                    }
                    items(count = selected?.first?.size ?: 0) { i ->
                        val proxy = selected!!.first[i]
                        val highlighted = selected.second == proxy

                        Card(
                            shape = RoundedCornerShape(14.dp),
                            border = if (highlighted) BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary) else null,
                            colors = CardDefaults.cardColors(
                                containerColor = if (highlighted) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainer
                            ),
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                if (!highlighted) {
                                    AlertDialog.Builder(requireContext())
                                        .setTitle(R.string.switch_profile_confirm_title)
                                        .setMessage(R.string.switch_profile_confirm_message)
                                        .setPositiveButton(R.string.yes_action) { _, _ ->
                                            viewModel.onServerSelected(activeTab!!, proxy)
                                        }
                                        .setNegativeButton(R.string.no_action, null)
                                        .show()
                                }
                            }
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(
                                    proxy.label,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    style = MaterialTheme.typography.bodyLarge,
                                    fontWeight = if (highlighted) FontWeight.SemiBold else FontWeight.Medium
                                )
                                proxy.subscription?.takeIf { it.isNotBlank() && it != "none" }?.let {
                                    Text(it, style = MaterialTheme.typography.bodySmall,
                                        maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                        }
                    }
                }
            } else {
                Box(
                    modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
                        .padding(horizontal = 20.dp),
                    contentAlignment = Alignment.Center
                ) {
                    ConnectionControls(state)
                }
            }

            QuickStatusPopupOverlay(
                popup = popup,
                modifier = Modifier.align(Alignment.BottomCenter)
                    .padding(bottom = 16.dp, start = 24.dp, end = 24.dp)
            )
        }
    }

    @Composable
    private fun ConnectionControls(state: ConnectionPresentation) {
        val message = viewModel.message
        val entry = viewModel.selectedEntry
        val status = getString(state.title)
        val connected = state.action == HomeAction.DISCONNECT
        val accent by animateColorAsState(
            if (connected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
            animationSpec = tween(180),
            label = "ConnectionStatusColor",
        )
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
            modifier = Modifier.widthIn(max = 440.dp).fillMaxWidth().padding(vertical = 24.dp)
        ) {
            Text(
                text = status,
                style = MaterialTheme.typography.headlineSmall,
                color = accent,
                textAlign = TextAlign.Center,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
            )
            if (message.isNotBlank() && message != status && state.enabled && !connected) {
                Text(
                    text = when (message) {
                        "Could not build core configuration", "Core configuration handoff failed" ->
                            getString(R.string.home_core_config_failed)
                        else -> message
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }
                )
            }
            if (viewModel.profilesReady && entry != null) {
                SelectedProfileCard(entry = entry, onClick = { navigateToProxiesTab() })
            } else if (state.action == HomeAction.CHOOSE) {
                Text(getString(R.string.no_proxy_selected_subtitle),
                    style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Center,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (state.enabled) {
                Button(
                    modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp),
                    shape = RoundedCornerShape(16.dp),
                    onClick = {
                        when (state.action) {
                            HomeAction.CHOOSE -> navigateToProxiesTab()
                            HomeAction.CONNECT -> onSwitchCheckedChange(true)
                            HomeAction.CANCEL, HomeAction.DISCONNECT -> onSwitchCheckedChange(false)
                            HomeAction.STOPPING, HomeAction.WAIT -> Unit
                        }
                    }
                ) {
                    Text(getString(state.action.label),
                        style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center)
                }
            }
        }
    }

    @Composable
    private fun QuickStatusPopupOverlay(
        popup: HomeViewModel.QuickStatusPopupData?,
        modifier: Modifier = Modifier
    ) {
        val darkTheme = isSystemInDarkTheme()
        AnimatedVisibility(
            visible = popup != null,
            enter = fadeIn(animationSpec = tween(180)) + scaleIn(initialScale = 0.94f, animationSpec = tween(180)),
            exit = fadeOut(animationSpec = tween(180)) + scaleOut(targetScale = 0.94f, animationSpec = tween(180)),
            modifier = modifier
        ) {
            val current = popup ?: return@AnimatedVisibility
            val isSuccess = current.event == VortexVpnService.QuickPopupEvent.CONNECTED_SUCCESS
            val isFailure = current.event == VortexVpnService.QuickPopupEvent.CONNECTION_FAILED_RETRYING

            val containerColor = when {
                isSuccess -> if (darkTheme) Color(0xFF0A2E22) else Color(0xFFE6F8F0)
                isFailure -> if (darkTheme) ExpiredRedContainerDark else ExpiredRedContainerLight
                else -> MaterialTheme.colorScheme.secondaryContainer
            }
            val borderColor = when {
                isSuccess -> if (darkTheme) Color(0xFF10B981) else Color(0xFF059669)
                isFailure -> ExpiredRedBorder
                else -> MaterialTheme.colorScheme.primary
            }
            val contentColor = when {
                isSuccess -> if (darkTheme) Color(0xFF6EE7B7) else Color(0xFF065F46)
                isFailure -> if (darkTheme) ExpiredRedTextDark else ExpiredRedTextLight
                else -> MaterialTheme.colorScheme.onSecondaryContainer
            }
            val iconRes = when (current.event) {
                VortexVpnService.QuickPopupEvent.CONNECTED_SUCCESS -> R.drawable.baseline_check_24
                VortexVpnService.QuickPopupEvent.CONNECTION_FAILED_RETRYING -> R.drawable.baseline_refresh_24
                VortexVpnService.QuickPopupEvent.PAUSED_AIRPLANE_MODE -> R.drawable.outline_info_24
                VortexVpnService.QuickPopupEvent.NETWORK_RESTORED_RESUMING -> R.drawable.baseline_refresh_24
            }
            val titleText = when (current.event) {
                VortexVpnService.QuickPopupEvent.CONNECTED_SUCCESS -> getString(R.string.quick_popup_connected_title)
                VortexVpnService.QuickPopupEvent.CONNECTION_FAILED_RETRYING -> getString(R.string.quick_popup_failed_retrying_title)
                VortexVpnService.QuickPopupEvent.PAUSED_AIRPLANE_MODE -> getString(R.string.quick_popup_airplane_paused_title)
                VortexVpnService.QuickPopupEvent.NETWORK_RESTORED_RESUMING -> getString(R.string.quick_popup_network_restored_title)
            }

            Card(
                shape = RoundedCornerShape(50),
                border = BorderStroke(1.2.dp, borderColor),
                colors = CardDefaults.cardColors(containerColor = containerColor),
                elevation = CardDefaults.cardElevation(defaultElevation = 6.dp),
                modifier = Modifier.widthIn(max = 340.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp)
                ) {
                    Icon(
                        painter = painterResource(iconRes),
                        tint = contentColor,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = titleText,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = contentColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        textAlign = TextAlign.Center
                    )
                }
            }
        }
    }

    @Composable
    private fun SelectedProfileCard(entry: ProfileListEntry, onClick: () -> Unit) {
        val darkTheme = isSystemInDarkTheme()
        AnimatedContent(
            targetState = entry,
            transitionSpec = {
                fadeIn(animationSpec = tween(180)).togetherWith(fadeOut(animationSpec = tween(120)))
            },
            label = "SelectedProfileCardTransition"
        ) { current ->
            val p = current.profile
            val isLocked = current.locked
            val isExpired = current.expired
            val targetContainerColor = if (isExpired) {
                if (darkTheme) ExpiredRedContainerDark else ExpiredRedContainerLight
            } else {
                MaterialTheme.colorScheme.primaryContainer
            }
            val animatedContainerColor by animateColorAsState(
                targetValue = targetContainerColor,
                animationSpec = tween(250),
                label = "SelectedCardContainerColor"
            )

            val cardBorder = if (isExpired) {
                BorderStroke(1.5.dp, ExpiredRedBorder)
            } else {
                BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary)
            }

            val expiredTextColor = if (darkTheme) ExpiredRedTextDark else ExpiredRedTextLight

            val displayLabel = p.label ?: getString(R.string.no_proxy_selected)

            val protocolSubtitle = profileProtocolTitle(p.protocol)

            Card(
                shape = RoundedCornerShape(16.dp),
                border = cardBorder,
                colors = CardDefaults.cardColors(
                    containerColor = animatedContainerColor
                ),
                modifier = Modifier.fillMaxWidth(),
                onClick = onClick
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 14.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = displayLabel,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = if (isExpired) expiredTextColor else MaterialTheme.colorScheme.onPrimaryContainer
                        )

                        if (isLocked) {
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = getString(R.string.profile_locked_badge),
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Medium,
                                color = if (isExpired) expiredTextColor else MaterialTheme.colorScheme.primary
                            )
                        }

                        if (isExpired) {
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = getString(R.string.profile_expired_badge),
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = expiredTextColor
                            )
                        }

                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = protocolSubtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (isExpired) expiredTextColor.copy(alpha = 0.85f) else MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f)
                        )
                    }

                    Spacer(modifier = Modifier.width(8.dp))
                    Icon(
                        painter = painterResource(R.drawable.baseline_chevron_right_24),
                        tint = if (isExpired) expiredTextColor else MaterialTheme.colorScheme.onPrimaryContainer,
                        contentDescription = null,
                        modifier = Modifier.size(22.dp)
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        (activity as? AppCompatActivity)?.supportActionBar?.setTitle(R.string.app_name)
        viewModel.refreshGroups()
    }

    private fun onSwitchCheckedChange(isChecked: Boolean) {
        val current = binder?.state ?: return
        if (current != viewModel.vpnState) {
            viewModel.updateVpnState(current)
            return
        }
        viewModel.updateMessage("")

        if (isChecked) {
            if (!viewModel.profilesReady || viewModel.selectedEntry == null || viewModel.selectedEntry?.expired == true) {
                android.widget.Toast.makeText(
                    requireContext(),
                    R.string.select_profile_first_toast,
                    android.widget.Toast.LENGTH_SHORT
                ).show()
                navigateToProxiesTab()
                return
            }

            val intent = VortexVpnService.prepare(requireContext())
            if (intent != null) {
                vpnPermissionLauncher.launch(intent)
                return
            }

            startVpnServiceInternal()

        } else {
            viewModel.updateVpnState(VortexVpnService.VPNState.STOPPING_VPN)
            val intent2 = Intent(requireContext(), VortexVpnService::class.java)
            intent2.action = VortexVpnService.ACTION_STOP
            intent2.putExtra("always-on", false)
            requireContext().startService(intent2)
        }
    }

    private fun startVpnServiceInternal() {
        if (!isAdded) return
        try {
            var geoip = false
            var geosite = false
            for (routingRule in Rules.readRules(requireContext().filesDir)) {
                for (s in routingRule.ip) {
                    if (s.startsWith("geoip:")) {
                        geoip = true
                    }
                    if (s.startsWith("geosite:")) {
                        geosite = true
                    }
                }
                for (s in routingRule.domain) {
                    if (s.startsWith("geoip:")) {
                        geoip = true
                    }
                    if (s.startsWith("geosite:")) {
                        geosite = true
                    }
                }
            }
            if ((geoip && !File(requireContext().filesDir, "geoip.dat").isFile) || (geosite && !File(requireContext().filesDir, "geosite.dat").isFile)) {
                AlertDialog.Builder(requireContext())
                    .setTitle(R.string.warning)
                    .setMessage(R.string.geoip_not_downloaded)
                    .setPositiveButton(R.string.download) { _, _ ->
                        startActivity(Intent(requireContext(), GeoAssetsActivity::class.java))
                    }
                    .show()
                return
            }
        } catch (e: IOException) {
            Log.e(TAG, "read rules", e)
        }

        com.github.vortexvpn.tunnel.VortexLogManager.clear()

        val intent2 = Intent(requireContext(), VortexVpnService::class.java)
        intent2.action = VortexVpnService.ACTION_START
        intent2.putExtra("always-on", false)
        requireContext().startForegroundService(intent2)
    }
}
