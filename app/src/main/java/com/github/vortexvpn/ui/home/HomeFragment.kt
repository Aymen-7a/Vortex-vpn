package com.github.vortexvpn.ui.home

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
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import com.github.vortexvpn.R
import com.github.vortexvpn.database.DnsSettingsManager
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.ui.DNSActivity
import com.github.vortexvpn.ui.GeoAssetsActivity
import com.github.vortexvpn.ui.LogActivity
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme
import okio.IOException
import java.io.File

class HomeFragment : Fragment() {

    private val TAG = "HomeFragment"

    private val viewModel: HomeViewModel by lazy {
        ViewModelProvider(this)[HomeViewModel::class.java]
    }

    private var binder: VortexVpnService.VortexVpnBinder? = null
    private var dnsChecked by mutableStateOf(false)
    private var dnsCheckboxLabel by mutableStateOf("")

    private val vpnStatusListener = object : VortexVpnService.VPNStateListener {
        override fun onStateChanged(state: VortexVpnService.VPNState) {
            Log.i(TAG, "onStatusChanged $state")
            viewModel.updateVpnState(state)
        }

        override fun onMessage(msg: String) {
            viewModel.updateMessage(msg)
        }
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, service: IBinder) {
            binder = service as VortexVpnService.VortexVpnBinder
            viewModel.updateVpnState(binder!!.state)
            binder!!.addListener(vpnStatusListener)
        }

        override fun onServiceDisconnected(name: ComponentName) {
            binder = null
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
        requireContext().unbindService(connection)
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        return inflater.inflate(R.layout.fragment_home, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        refreshDnsState()
        val composeView = view.findViewById<ComposeView>(R.id.compose_view)
        composeView.setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnLifecycleDestroyed(this))
        composeView.setContent {
            VortexVpnTheme {
                HomeScreen()
            }
        }
    }

    private fun refreshDnsState() {
        if (!isAdded) return
        val ctx = requireContext()
        dnsChecked = DnsSettingsManager.isQuickDnsEnabled(ctx)
        dnsCheckboxLabel = DnsSettingsManager.getCheckboxLabel(ctx)
    }

    private fun openLogsQuickAccess() {
        val mainAct = activity as? MainActivity
        if (mainAct != null) {
            mainAct.openLogsTab()
        } else {
            startActivity(Intent(requireContext(), LogActivity::class.java))
        }
    }

    @OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
    @Composable
    private fun HomeScreen() {
        val vpnState = viewModel.vpnState
        val message = viewModel.message
        val groups = viewModel.groups
        val activeTab = viewModel.activeTab

        val connected = vpnState != VortexVpnService.VPNState.DISCONNECTED

        val enabled = vpnState == VortexVpnService.VPNState.CONNECTED ||
            vpnState == VortexVpnService.VPNState.DISCONNECTED ||
            vpnState == VortexVpnService.VPNState.STARTING_LIBXI ||
            vpnState == VortexVpnService.VPNState.ESTABLISHING_VPN
        val checked = when (vpnState) {
            VortexVpnService.VPNState.CONNECTED -> true
            VortexVpnService.VPNState.ESTABLISHING_VPN, VortexVpnService.VPNState.STARTING_LIBXI -> true
            else -> false
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.background),
        ) {
            if (connected && groups.isNotEmpty()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 12.dp, start = 16.dp, end = 16.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    BigSwitch(checked = checked, enabled = enabled, onCheckedChange = { onSwitchCheckedChange(it) })

                    if (message.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(message, style = MaterialTheme.typography.bodySmall)
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedButton(onClick = { openLogsQuickAccess() }) {
                        Icon(
                            painter = painterResource(R.drawable.article),
                            contentDescription = getString(R.string.connection_log),
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(getString(R.string.connection_log))
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                    DnsQuickControlCard()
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
                    modifier = Modifier.padding(8.dp),
                    columns = GridCells.Adaptive(minSize = 160.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    items(count = selected?.first?.size ?: 0) { i ->
                        val proxy = selected!!.first[i]
                        val highlighted = selected.second == proxy

                        Card(
                            colors = CardDefaults.cardColors().copy(
                                containerColor = if (highlighted) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainer
                            ),
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                viewModel.onServerSelected(activeTab!!, proxy)
                            }
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(proxy.label, maxLines = 1, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                Text(proxy.subscription ?: "", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            } else {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 16.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        BigSwitch(checked = checked, enabled = enabled, onCheckedChange = { onSwitchCheckedChange(it) })

                        if (message.isNotEmpty()) {
                            Spacer(modifier = Modifier.height(12.dp))
                            Text(message, color = MaterialTheme.colorScheme.onBackground)
                        }
                        Spacer(modifier = Modifier.height(16.dp))
                        OutlinedButton(onClick = { openLogsQuickAccess() }) {
                            Icon(
                                painter = painterResource(R.drawable.article),
                                contentDescription = getString(R.string.connection_log),
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(getString(R.string.connection_log))
                        }
                        Spacer(modifier = Modifier.height(20.dp))
                        DnsQuickControlCard()
                    }
                }
            }
        }
    }

    @Composable
    private fun DnsQuickControlCard() {
        Card(
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainer
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(14.dp)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            val next = !dnsChecked
                            DnsSettingsManager.setQuickDnsEnabled(requireContext(), next)
                            VortexVpnService.markConfigStale(requireContext())
                            refreshDnsState()
                        }
                ) {
                    Checkbox(
                        checked = dnsChecked,
                        onCheckedChange = { isChecked ->
                            DnsSettingsManager.setQuickDnsEnabled(requireContext(), isChecked)
                            VortexVpnService.markConfigStale(requireContext())
                            refreshDnsState()
                        }
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = dnsCheckboxLabel,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                }

                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 8.dp),
                    onClick = {
                        startActivity(Intent(requireContext(), DNSActivity::class.java))
                    }
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp)
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.baseline_dns_24),
                            tint = MaterialTheme.colorScheme.primary,
                            contentDescription = getString(R.string.set_dns_title),
                            modifier = Modifier.size(24.dp)
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = getString(R.string.set_dns_title),
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = getString(R.string.set_dns_subtitle),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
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
    private fun BigSwitch(checked: Boolean, enabled: Boolean, onCheckedChange: (Boolean) -> Unit) {
        Box(
            modifier = Modifier.size(width = 104.dp, height = 64.dp),
            contentAlignment = Alignment.Center,
        ) {
            Switch(
                checked = checked,
                enabled = enabled,
                onCheckedChange = onCheckedChange,
                modifier = Modifier.scale(2f)
            )
        }
    }

    override fun onResume() {
        super.onResume()
        (activity as? AppCompatActivity)?.supportActionBar?.setTitle(R.string.app_name)
        refreshDnsState()
        viewModel.refreshGroups()
    }

    private fun onSwitchCheckedChange(isChecked: Boolean) {
        viewModel.updateMessage("")

        if (isChecked) {
            val intent = VortexVpnService.prepare(requireContext())
            if (intent != null) {
                startActivityForResult(intent, 200)
                return
            }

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

        } else {
            val intent2 = Intent(requireContext(), VortexVpnService::class.java)
            intent2.action = VortexVpnService.ACTION_STOP
            intent2.putExtra("always-on", false)
            requireContext().startService(intent2)
        }
    }
}
