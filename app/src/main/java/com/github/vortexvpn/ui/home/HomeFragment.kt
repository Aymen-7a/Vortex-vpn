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
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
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
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import kotlinx.coroutines.delay
import com.github.vortexvpn.R
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.service.sharing.LockedProfileVault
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
        }
    }

    private var binder: VortexVpnService.VortexVpnBinder? = null
    private var notices by mutableStateOf<VortexVpnService.ConnectionNotices?>(null)

    private val vpnStatusListener = object : VortexVpnService.VPNStateListener {
        override fun onStateChanged(state: VortexVpnService.VPNState) {
            Log.i(TAG, "onStatusChanged $state")
            viewModel.updateVpnState(state)
            notices = if (state == VortexVpnService.VPNState.CONNECTED) binder?.connectionNotices else null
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
            binder = service as VortexVpnService.VortexVpnBinder
            binder!!.addListener(vpnStatusListener)
            vpnStatusListener.onStateChanged(binder!!.state)
        }

        override fun onServiceDisconnected(name: ComponentName) {
            binder = null
            notices = null
        }
    }

    override fun onStart() {
        super.onStart()
        requireContext().bindService(
            Intent(requireContext(), VortexVpnService::class.java),
            connection,
            Context.BIND_AUTO_CREATE
        )
    }

    override fun onStop() {
        super.onStop()
        binder?.removeListener(vpnStatusListener)
        binder = null
        notices = null
        requireContext().unbindService(connection)
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        return inflater.inflate(R.layout.fragment_home, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        viewModel.refreshGroups()
        val composeView = view.findViewById<ComposeView>(R.id.compose_view)
        composeView.setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnLifecycleDestroyed(this))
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
        val vpnState = viewModel.vpnState
        val message = viewModel.message
        val quickPopup = viewModel.quickPopup
        val groups = viewModel.groups
        val activeTab = viewModel.activeTab
        val selectedProxy = viewModel.selectedProxy

        LaunchedEffect(quickPopup?.id) {
            val currentPopup = quickPopup ?: return@LaunchedEffect
            delay(3000L)
            viewModel.dismissQuickPopup(currentPopup.id)
        }

        val connected = vpnState != VortexVpnService.VPNState.DISCONNECTED

        val enabled = vpnState != VortexVpnService.VPNState.STOPPING_VPN
        val checked = vpnState != VortexVpnService.VPNState.DISCONNECTED &&
            vpnState != VortexVpnService.VPNState.STOPPING_VPN

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.background)
        ) {
            Column(
                modifier = Modifier.fillMaxSize(),
            ) {
            if (connected && groups.isNotEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 16.dp, start = 16.dp, end = 16.dp, bottom = 12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    BigSwitch(
                        checked = checked,
                        vpnState = vpnState,
                        enabled = enabled,
                        onCheckedChange = { onSwitchCheckedChange(it) }
                    )

                    AnimatedVisibility(visible = message.isNotEmpty() && quickPopup == null) {
                        Text(
                            text = message,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onBackground,
                            modifier = Modifier.padding(top = 8.dp)
                        )
                    }

                    ConnectionMessages(vpnState)
                    Spacer(modifier = Modifier.height(16.dp))

                    SelectedProfileCard(
                        proxy = selectedProxy,
                        onClick = { navigateToProxiesTab() }
                    )
                }

                val tabs = groups.keys.toList()

                PrimaryScrollableTabRow(
                    tabs.indexOfFirst { it == activeTab }.coerceAtLeast(0),
                    edgePadding = 0.dp,
                ) {
                    for (tab in tabs) {
                        Tab(
                            selected = tab == activeTab,
                            onClick = { viewModel.updateActiveTab(tab) },
                            text = { Text(tab.label) }
                        )
                    }
                }

                val selected = activeTab?.let { groups[it] }

                LazyVerticalGrid(
                    modifier = Modifier.padding(10.dp),
                    columns = GridCells.Adaptive(minSize = 160.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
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
                                Text(proxy.subscription ?: "", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            } else {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 20.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier
                            .fillMaxWidth()
                            .widthIn(max = 420.dp)
                    ) {
                        BigSwitch(
                            checked = checked,
                            vpnState = vpnState,
                            enabled = enabled,
                            onCheckedChange = { onSwitchCheckedChange(it) }
                        )

                        AnimatedVisibility(visible = message.isNotEmpty() && quickPopup == null) {
                            Text(
                                text = message,
                                color = MaterialTheme.colorScheme.onBackground,
                                style = MaterialTheme.typography.bodyMedium,
                                modifier = Modifier.padding(top = 12.dp)
                            )
                        }

                        ConnectionMessages(vpnState)
                        Spacer(modifier = Modifier.height(24.dp))

                        SelectedProfileCard(
                            proxy = selectedProxy,
                            onClick = { navigateToProxiesTab() }
                        )
                    }
                }
            }
            }

            QuickStatusPopupOverlay(
                popup = quickPopup,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 16.dp, start = 24.dp, end = 24.dp)
            )
        }
    }

    @Composable
    private fun ConnectionMessages(state: VortexVpnService.VPNState) {
        if (state != VortexVpnService.VPNState.CONNECTED) return
        val current = notices ?: return
        ConnectionNoticeCard(current.ssh, current.proxy)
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

    /**
     * Displays ONLY the currently selected profile card directly below the main Connect switch,
     * matching the exact visual styling of the profile cards on the Proxies screen:
     * - Line 1: Selected profile name
     * - Locked / Expired status badge (if applicable)
     * - Protocol subtitle (e.g., `ssh / ssh`)
     * - Tapping the card navigates to the Proxies tab to change the selected profile.
     */
    @Composable
    private fun SelectedProfileCard(
        proxy: Proxy?,
        onClick: () -> Unit
    ) {
        val darkTheme = isSystemInDarkTheme()
        AnimatedContent(
            targetState = proxy,
            transitionSpec = {
                (fadeIn(animationSpec = tween(220)) + scaleIn(initialScale = 0.96f, animationSpec = tween(220)))
                    .togetherWith(fadeOut(animationSpec = tween(150)) + scaleOut(targetScale = 0.96f, animationSpec = tween(150)))
            },
            label = "SelectedProfileCardTransition"
        ) { p ->
            if (p != null) {
                val isLocked = LockedProfileVault.isLockedConfig(p.config)
                val isExpired = LockedProfileVault.isExpired(requireContext(), p.config)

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

                val protoLower = (p.protocol ?: "").lowercase()
                val protocolSubtitle = if (p.subscription != null && p.subscription != "none" && p.subscription.isNotEmpty()) {
                    "$protoLower / ${p.subscription}"
                } else {
                    "$protoLower / $protoLower"
                }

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
            } else {
                Card(
                    shape = RoundedCornerShape(16.dp),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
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
                                text = getString(R.string.no_proxy_selected),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = getString(R.string.no_proxy_selected_subtitle),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        Spacer(modifier = Modifier.width(8.dp))
                        Icon(
                            painter = painterResource(R.drawable.baseline_chevron_right_24),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            contentDescription = null,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                }
            }
        }
    }

    @Composable
    private fun BigSwitch(
        checked: Boolean,
        vpnState: VortexVpnService.VPNState,
        enabled: Boolean,
        onCheckedChange: (Boolean) -> Unit
    ) {
        val isConnecting = vpnState == VortexVpnService.VPNState.ESTABLISHING_VPN ||
            vpnState == VortexVpnService.VPNState.STARTING_LIBXI

        val infiniteTransition = rememberInfiniteTransition(label = "ConnectPulse")
        val pulseScale by infiniteTransition.animateFloat(
            initialValue = 1.0f,
            targetValue = if (isConnecting) 1.08f else 1.0f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 750, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse
            ),
            label = "PulseScale"
        )

        val switchScale by animateFloatAsState(
            targetValue = if (checked) 2.08f else 1.95f,
            animationSpec = spring(
                dampingRatio = Spring.DampingRatioMediumBouncy,
                stiffness = Spring.StiffnessLow
            ),
            label = "SwitchScale"
        )

        val haloColor by animateColorAsState(
            targetValue = when {
                vpnState == VortexVpnService.VPNState.CONNECTED -> MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                isConnecting -> MaterialTheme.colorScheme.tertiary.copy(alpha = 0.16f)
                else -> MaterialTheme.colorScheme.surfaceContainerHighest.copy(alpha = 0.45f)
            },
            animationSpec = tween(300),
            label = "HaloColor"
        )

        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Surface(
                shape = CircleShape,
                color = haloColor,
                modifier = Modifier
                    .scale(pulseScale)
                    .size(width = 148.dp, height = 88.dp)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Switch(
                        checked = checked,
                        enabled = enabled,
                        onCheckedChange = onCheckedChange,
                        modifier = Modifier.scale(switchScale)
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
        viewModel.updateMessage("")

        if (isChecked) {
            if (viewModel.selectedProxy == null) {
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

@Composable
internal fun ConnectionNoticeCard(ssh: String, proxy: String) {
    val entries = listOf(
        R.string.ssh_server_notice to ssh,
        R.string.proxy_server_notice to proxy
    ).filter { it.second.isNotEmpty() }
    if (entries.isEmpty()) return
    var expanded by remember(ssh, proxy) { mutableStateOf(false) }
    Card(
        onClick = { expanded = true },
        modifier = Modifier.fillMaxWidth().padding(top = 10.dp)
    ) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
            entries.forEach { (title, text) ->
                Text(stringResource(title), style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary)
                Text(text, style = MaterialTheme.typography.bodyMedium, maxLines = 2,
                    overflow = TextOverflow.Ellipsis)
            }
        }
    }
    if (expanded) {
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { expanded = false },
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    entries.forEach { (title, text) ->
                        Text(stringResource(title), style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.primary)
                        Text(text, modifier = Modifier.padding(vertical = 8.dp))
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { expanded = false }) { Text(stringResource(android.R.string.ok)) }
            }
        )
    }
}
