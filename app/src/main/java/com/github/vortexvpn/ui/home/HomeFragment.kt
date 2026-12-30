package com.github.vortexvpn.ui.home

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import com.github.vortexvpn.R
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.service.VortexVpnService.VPNState
import com.github.vortexvpn.service.sharing.LockedProfileVault
import com.github.vortexvpn.ui.GeoAssetsActivity
import com.github.vortexvpn.ui.SafeRichText
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import java.io.File
import okio.IOException

class HomeFragment : Fragment() {

    private val TAG = "HomeFragment"

    private val viewModel: HomeViewModel by lazy {
        ViewModelProvider(requireActivity())[HomeViewModel::class.java]
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnServiceInternal()
        }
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
        val state = viewModel.vpnState
        val groups = viewModel.groups
        val active = viewModel.activeTab
        val showGroups = state != VPNState.DISCONNECTED && groups.isNotEmpty()
        val tabs = groups.keys.toList()
        val selected = if (showGroups) active?.let { groups[it] } else null
        Box(
            modifier = Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background),
            contentAlignment = Alignment.TopCenter
        ) {
            LazyVerticalGrid(
                columns = GridCells.Adaptive(minSize = 152.dp),
                modifier = Modifier.widthIn(max = 680.dp).fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 18.dp, vertical = 20.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp, if (showGroups) Alignment.Top else Alignment.CenterVertically)
            ) {
                item(span = { GridItemSpan(maxLineSpan) }) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        ConnectionControl(state, showGroups, ::onSwitchCheckedChange)
                        val message = viewModel.message
                        if (message.isNotBlank() && state != VPNState.CONNECTED) {
                            Text(
                                text = message, style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)
                            )
                        }
                        Spacer(Modifier.height(if (showGroups) 18.dp else 30.dp))
                        SelectedProfileCard(viewModel.selectedProxy, ::navigateToProxiesTab)
                        ConnectionNoticeCard("", viewModel.proxyNotice)
                    }
                }
                if (showGroups) {
                    item(span = { GridItemSpan(maxLineSpan) }) {
                        PrimaryScrollableTabRow(
                            selectedTabIndex = tabs.indexOf(active).coerceAtLeast(0),
                            edgePadding = 0.dp,
                            containerColor = MaterialTheme.colorScheme.background
                        ) {
                            tabs.forEach { tab ->
                                Tab(selected = tab == active,
                                    onClick = { viewModel.updateActiveTab(tab) },
                                    text = { Text(tab.label, maxLines = 1, overflow = TextOverflow.Ellipsis) })
                            }
                        }
                    }
                }
                if (active != null && selected != null) {
                    items(selected.first.size) { i ->
                        val profile = selected.first[i]
                        val chosen = selected.second == profile
                        Card(
                            shape = MaterialTheme.shapes.medium,
                            border = BorderStroke(1.dp, if (chosen) MaterialTheme.colorScheme.primary
                                else MaterialTheme.colorScheme.outlineVariant),
                            colors = CardDefaults.cardColors(containerColor = if (chosen)
                                MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerLow),
                            modifier = Modifier.fillMaxWidth().semantics { this.selected = chosen },
                            onClick = {
                                if (!chosen) {
                                    MaterialAlertDialogBuilder(requireContext())
                                        .setTitle(R.string.switch_profile_confirm_title)
                                        .setMessage(R.string.switch_profile_confirm_message)
                                        .setPositiveButton(R.string.yes_action) { _, _ ->
                                            viewModel.onServerSelected(active, profile)
                                        }
                                        .setNegativeButton(R.string.no_action, null)
                                        .show()
                                }
                            }
                        ) {
                            Row(
                                modifier = Modifier.padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(profile.label, maxLines = 1, overflow = TextOverflow.Ellipsis,
                                        style = MaterialTheme.typography.titleSmall)
                                    profile.subscription?.takeIf { it.isNotBlank() && it != "none" }?.let {
                                        Text(it, style = MaterialTheme.typography.bodySmall, maxLines = 1,
                                            overflow = TextOverflow.Ellipsis)
                                    }
                                }
                                if (chosen) Icon(painterResource(R.drawable.baseline_check_24), null,
                                    tint = MaterialTheme.colorScheme.primary)
                            }
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun SelectedProfileCard(proxy: Proxy?, onClick: () -> Unit) {
        AnimatedContent(
            targetState = proxy,
            transitionSpec = { fadeIn(tween(160)) togetherWith fadeOut(tween(110)) },
            label = "Profile selection"
        ) { profile ->
            val colors = MaterialTheme.colorScheme
            val locked = remember(profile) { profile != null && LockedProfileVault.isLockedConfig(profile.config) }
            val expired = profile != null && LockedProfileVault.isExpired(requireContext(), profile.config)
            val accent = if (expired) colors.error else colors.primary
            val title = profile?.label ?: getString(R.string.ui_select_profile)
            val subtitle = if (profile == null) getString(R.string.no_proxy_selected_subtitle) else {
                listOfNotNull(
                    profile.protocol?.uppercase(java.util.Locale.ROOT),
                    profile.subscription?.takeIf { it.isNotEmpty() && it != "none" },
                    when {
                        expired -> getString(R.string.profile_expired_badge)
                        locked -> getString(R.string.profile_locked_badge)
                        else -> null
                    }
                ).joinToString("  ·  ")
            }
            Card(
                onClick = onClick,
                modifier = Modifier.widthIn(max = 520.dp).fillMaxWidth(),
                shape = MaterialTheme.shapes.large,
                colors = CardDefaults.cardColors(containerColor = if (expired)
                    colors.errorContainer else colors.surfaceContainerLow),
                border = BorderStroke(1.dp, if (expired) colors.error else colors.outlineVariant)
            ) {
                Row(
                    Modifier.padding(start = 16.dp, end = 12.dp, top = 16.dp, bottom = 16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        Modifier.size(44.dp).background(
                            if (expired) colors.surface else colors.primaryContainer, RoundedCornerShape(14.dp)
                        ), contentAlignment = Alignment.Center
                    ) {
                        Icon(painterResource(if (locked) R.drawable.baseline_lock_24 else R.drawable.ic_ui_profiles),
                            contentDescription = null, tint = accent)
                    }
                    Column(Modifier.weight(1f).padding(horizontal = 12.dp)) {
                        if (profile != null) Text(stringResource(R.string.ui_selected_profile),
                            color = accent, style = MaterialTheme.typography.labelMedium)
                        Text(title, style = MaterialTheme.typography.titleMedium, maxLines = 2,
                            overflow = TextOverflow.Ellipsis)
                        Text(subtitle, style = MaterialTheme.typography.bodySmall,
                            color = if (expired) colors.onErrorContainer else colors.onSurfaceVariant,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                    }
                    val note = profile?.note
                    if (!note.isNullOrBlank()) {
                        IconButton(onClick = { SafeRichText.show(requireContext(), title, note) }) {
                            Icon(painterResource(R.drawable.ic_profile_note),
                                stringResource(R.string.profile_view_note), tint = accent)
                        }
                    }
                    Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                        stringResource(R.string.ui_change_profile), tint = colors.onSurfaceVariant)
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
                MaterialAlertDialogBuilder(requireContext())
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

@Composable
internal fun ConnectionControl(state: VPNState, compact: Boolean, onChange: (Boolean) -> Unit) {
    val active = state == VPNState.CONNECTED
    val starting = state == VPNState.ESTABLISHING_VPN || state == VPNState.STARTING_LIBXI
    val stopping = state == VPNState.STOPPING_VPN || state == VPNState.STOPPING_LIBXI
    val checked = active || starting
    val scheme = MaterialTheme.colorScheme
    val action = stringResource(if (checked) R.string.ui_disconnect else R.string.ui_connect)
    val status = stringResource(when {
        active -> R.string.vpn_connected_status
        starting -> R.string.ui_status_connecting
        stopping -> R.string.ui_status_stopping
        else -> R.string.ui_status_off
    })
    val size = if (compact) 128.dp else 190.dp
    val accent by animateColorAsState(
        if (active) scheme.tertiary else scheme.primary, tween(240), label = "Connection accent"
    )
    val scale by animateFloatAsState(if (active) 1f else .94f,
        spring(dampingRatio = .8f, stiffness = 440f), label = "Connection button")
    Box(Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val radius = this.size.minDimension / 2f
            drawCircle(accent.copy(alpha = .065f), radius)
            drawCircle(accent.copy(alpha = .16f), radius * .85f, style = Stroke(width = 1.dp.toPx()))
        }
        if (starting || stopping) {
            CircularProgressIndicator(modifier = Modifier.size(size * .86f),
                color = accent, strokeWidth = 3.dp, trackColor = scheme.surfaceVariant)
        }
        Box(
            Modifier.size(size * .71f).scale(scale).clip(CircleShape)
                .background(Brush.verticalGradient(listOf(accent, accent.copy(alpha = .91f))))
                .semantics {
                    contentDescription = action
                    stateDescription = status
                }
                .toggleable(value = checked, enabled = !stopping, role = Role.Switch, onValueChange = onChange),
            contentAlignment = Alignment.Center
        ) {
            Icon(painterResource(R.drawable.ic_ui_power), contentDescription = null,
                tint = if (active) scheme.onTertiary else scheme.onPrimary,
                modifier = Modifier.size(size * .31f))
        }
    }
    Spacer(Modifier.height(18.dp))
    AnimatedContent(targetState = status, label = "Connection state",
        transitionSpec = { fadeIn(tween(140)) togetherWith fadeOut(tween(80)) }) {
        Text(it, style = MaterialTheme.typography.headlineSmall,
            color = if (active) accent else scheme.onSurface, textAlign = TextAlign.Center)
    }
}
