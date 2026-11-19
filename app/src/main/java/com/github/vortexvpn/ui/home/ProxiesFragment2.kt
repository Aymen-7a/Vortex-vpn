package com.github.vortexvpn.ui.home

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Typeface
import android.os.Bundle
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.isSystemInDarkTheme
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import com.github.vortexvpn.MyApplication
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.github.vortexvpn.R
import com.github.vortexvpn.database.AppDatabase
import com.github.vortexvpn.database.ProfileRenameHelper
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.service.sharing.LockedProfileVault
import com.github.vortexvpn.service.sharing.SecureTimeKeeper
import com.github.vortexvpn.service.sharing.ShareEngine
import com.github.vortexvpn.service.sharing.VortexCryptoEngine
import com.github.vortexvpn.ui.QRScanActivity
import com.github.vortexvpn.ui.ShareUiHelper
import com.github.vortexvpn.ui.proxy.HttpActivity
import com.github.vortexvpn.ui.proxy.HysteriaActivity
import com.github.vortexvpn.ui.proxy.OpenVpnActivity
import com.github.vortexvpn.ui.proxy.ProxyChainActivity
import com.github.vortexvpn.ui.proxy.ProxyGroupActivity
import com.github.vortexvpn.ui.proxy.ShadowsocksActivity
import com.github.vortexvpn.ui.proxy.Socks5Activity
import com.github.vortexvpn.ui.proxy.SshActivity
import com.github.vortexvpn.ui.proxy.TrojanActivity
import com.github.vortexvpn.ui.proxy.VlessActivity
import com.github.vortexvpn.ui.proxy.VmessActivity
import com.github.vortexvpn.ui.proxy.WireguardActivity
import com.github.vortexvpn.ui.ui.theme.ExpiredRedBorder
import com.github.vortexvpn.ui.ui.theme.ExpiredRedContainerDark
import com.github.vortexvpn.ui.ui.theme.ExpiredRedContainerLight
import com.github.vortexvpn.ui.ui.theme.ExpiredRedTextDark
import com.github.vortexvpn.ui.ui.theme.ExpiredRedTextLight
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.textfield.TextInputEditText
import okio.IOException
import java.nio.charset.StandardCharsets
import java.util.Collections
import java.util.Objects

private data class ProfileCategoryChip(
    val key: String,
    val label: String,
    val count: Int,
    val isExpiredCategory: Boolean = false
)

class ProxiesFragment2 : Fragment() {

    private val viewModel: ProxiesViewModel by lazy {
        ViewModelProvider(this)[ProxiesViewModel::class.java]
    }

    private var pendingExportProxy: Proxy? = null
    private var pendingExportIncludeCredentials: Boolean = true
    private var pendingExportPolicy: VortexCryptoEngine.SecurityPolicy? = null

    private val exportVtxLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val proxy = pendingExportProxy
        val includeCreds = pendingExportIncludeCredentials
        val policy = pendingExportPolicy
        pendingExportProxy = null
        pendingExportPolicy = null
        if (uri != null && proxy != null) {
            val hostCtx = context ?: return@registerForActivityResult
            val appCtx = hostCtx.applicationContext ?: hostCtx
            viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
                try {
                    if (policy != null && (policy.expiresAtMillis > 0L || policy.presetDurationMillis > 0L)) {
                        SecureTimeKeeper.syncTrustedTimeBlocking(appCtx, false)
                    }
                    val bytes = ShareEngine.exportVtxBytes(
                        appCtx,
                        Collections.singletonList(proxy),
                        includeCreds,
                        policy
                    )
                    appCtx.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(bytes)
                    }
                    withContext(Dispatchers.Main.immediate) {
                        if (isAdded) {
                            Toast.makeText(requireContext(), R.string.export_vtx_success, Toast.LENGTH_SHORT).show()
                        }
                    }
                } catch (e: Exception) {
                    withContext(Dispatchers.Main.immediate) {
                        if (isAdded) {
                            Toast.makeText(requireContext(), e.message ?: "Export error", Toast.LENGTH_LONG).show()
                        }
                    }
                }
            }
        }
    }

    private val exportOvpnLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-openvpn-profile")
    ) { uri ->
        val proxy = pendingExportProxy
        if (uri != null && proxy != null) {
            try {
                val content = ShareEngine.exportOvpnFileContent(proxy, pendingExportIncludeCredentials)
                requireContext().contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(content.toByteArray(StandardCharsets.UTF_8))
                }
                Toast.makeText(requireContext(), R.string.export_ovpn_success, Toast.LENGTH_SHORT).show()
            } catch (e: Exception) {
                Toast.makeText(requireContext(), e.message, Toast.LENGTH_LONG).show()
            }
        }
    }

    private val importFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            val hostCtx = context ?: return@registerForActivityResult
            val appCtx = hostCtx.applicationContext ?: hostCtx
            viewLifecycleOwner.lifecycleScope.launch(Dispatchers.IO) {
                try {
                    val rawBytes = appCtx.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    if (rawBytes == null || rawBytes.isEmpty()) {
                        throw IllegalArgumentException("Empty file")
                    }
                    val isZipOrVtx = rawBytes.size >= 4 &&
                            rawBytes[0] == 0x50.toByte() &&
                            rawBytes[1] == 0x4B.toByte()
                    withContext(Dispatchers.Main.immediate) {
                        if (!isAdded) return@withContext
                        if (isZipOrVtx) {
                            ShareUiHelper.inspectAndShowArchiveImport(requireContext(), rawBytes, { refresh() }, null)
                        } else {
                            val text = String(rawBytes, StandardCharsets.UTF_8)
                            ShareUiHelper.inspectAndShowTextImport(requireContext(), text, { refresh() }, null)
                        }
                    }
                } catch (e: Exception) {
                    withContext(Dispatchers.Main.immediate) {
                        if (!isAdded) return@withContext
                        AlertDialog.Builder(requireContext())
                            .setTitle(R.string.error)
                            .setMessage(e.message)
                            .setPositiveButton(R.string.ok, null)
                            .show()
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setHasOptionsMenu(true)
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        return inflater.inflate(R.layout.fragment_proxies2, container, false)
    }

    @OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        val sp = MyApplication.getSecureSharedPreferences(requireContext())
        refresh()

        val composeView = view.findViewById<ComposeView>(R.id.compose_view)
        composeView.setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnLifecycleDestroyed(this))
        composeView.setContent {
            VortexVpnTheme {
                val darkTheme = isSystemInDarkTheme()
                val ctx = requireContext()
                var selectedSubTabIndex by rememberSaveable { mutableIntStateOf(0) }
                var searchQuery by rememberSaveable { mutableStateOf("") }
                var selectedCategoryKey by rememberSaveable { mutableStateOf("ALL") }
                var timeSyncVersion by remember { mutableIntStateOf(0) }

                LaunchedEffect(Unit) {
                    val synced = withContext(Dispatchers.IO) {
                        SecureTimeKeeper.syncTrustedTimeBlocking(ctx.applicationContext, false)
                    }
                    if (synced) {
                        timeSyncVersion++
                    }
                }

                val userProxies = viewModel.allProxies.filter { p ->
                    val proto = (p.protocol ?: "").lowercase()
                    proto != "dns" && proto != "freedom" && proto != "blackhole"
                }

                val subscriptions = userProxies
                    .map { p -> p.subscription ?: "none" }
                    .filter { sub -> sub != "none" && sub.isNotEmpty() }
                    .distinct()

                LaunchedEffect(subscriptions.size) {
                    if (selectedSubTabIndex > subscriptions.size + 1) {
                        selectedSubTabIndex = 0
                    }
                }

                var selectedSub = ""
                if (subscriptions.isNotEmpty()) {
                    if (selectedSubTabIndex == 1) {
                        selectedSub = "none"
                    } else if (selectedSubTabIndex >= 2 && selectedSubTabIndex - 2 < subscriptions.size) {
                        selectedSub = subscriptions[selectedSubTabIndex - 2]
                    }
                }

                val subFilteredProxies = userProxies.filter { p ->
                    selectedSub.isEmpty() || selectedSub == (p.subscription ?: "none")
                }

                val expiredCount = remember(subFilteredProxies, timeSyncVersion) {
                    subFilteredProxies.count { p ->
                        LockedProfileVault.isExpired(ctx, p.config)
                    }
                }
                val lockedCount = subFilteredProxies.count { p ->
                    LockedProfileVault.isLockedConfig(p.config)
                }

                val protocolSpecs = listOf(
                    "ssh" to "SSH",
                    "vless" to "VLESS",
                    "trojan" to "Trojan",
                    "vmess" to "VMess",
                    "openvpn" to "OpenVPN",
                    "shadowsocks" to "Shadowsocks",
                    "wireguard" to "WireGuard",
                    "hysteria" to "Hysteria",
                    "http" to "HTTP",
                    "socks" to "Socks5",
                    "groups" to getString(R.string.category_groups)
                )

                val protocolChips = protocolSpecs.map { (protoKey, displayTitle) ->
                    val count = if (protoKey == "groups") {
                        subFilteredProxies.count {
                            val pr = (it.protocol ?: "").lowercase()
                            pr == "proxy-group" || pr == "proxy-chain"
                        }
                    } else {
                        subFilteredProxies.count { (it.protocol ?: "").lowercase() == protoKey }
                    }
                    ProfileCategoryChip(
                        key = "PROTO:$protoKey",
                        label = if (count > 0) "$displayTitle ($count)" else displayTitle,
                        count = count
                    )
                }.sortedByDescending { it.count > 0 }

                val categoryChips = buildList {
                    add(
                        ProfileCategoryChip(
                            key = "ALL",
                            label = if (subFilteredProxies.isNotEmpty()) {
                                "${getString(R.string.category_all)} (${subFilteredProxies.size})"
                            } else {
                                getString(R.string.category_all)
                            },
                            count = subFilteredProxies.size
                        )
                    )
                    add(
                        ProfileCategoryChip(
                            key = "EXPIRED",
                            label = if (expiredCount > 0) {
                                "${getString(R.string.category_expired)} ($expiredCount)"
                            } else {
                                getString(R.string.category_expired)
                            },
                            count = expiredCount,
                            isExpiredCategory = true
                        )
                    )
                    if (lockedCount > 0 || selectedCategoryKey == "LOCKED") {
                        add(
                            ProfileCategoryChip(
                                key = "LOCKED",
                                label = "${getString(R.string.category_locked)} ($lockedCount)",
                                count = lockedCount
                            )
                        )
                    }
                    addAll(protocolChips)
                }

                val trimmedQuery = searchQuery.trim().lowercase()
                val filteredProxies = subFilteredProxies.filter { p ->
                    val protoLower = (p.protocol ?: "").lowercase()
                    val matchesCategory = when {
                        selectedCategoryKey == "ALL" -> true
                        selectedCategoryKey == "EXPIRED" -> timeSyncVersion >= 0 && LockedProfileVault.isExpired(ctx, p.config)
                        selectedCategoryKey == "LOCKED" -> LockedProfileVault.isLockedConfig(p.config)
                        selectedCategoryKey == "PROTO:groups" -> protoLower == "proxy-group" || protoLower == "proxy-chain"
                        selectedCategoryKey.startsWith("PROTO:") -> protoLower == selectedCategoryKey.removePrefix("PROTO:")
                        else -> true
                    }
                    val matchesQuery = trimmedQuery.isEmpty() ||
                            (p.label ?: "").lowercase().contains(trimmedQuery) ||
                            protoLower.contains(trimmedQuery) ||
                            (p.subscription ?: "").lowercase().contains(trimmedQuery)
                    matchesCategory && matchesQuery
                }

                val expiredTextColor = if (darkTheme) ExpiredRedTextDark else ExpiredRedTextLight

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(MaterialTheme.colorScheme.background),
                ) {
                    if (subscriptions.isNotEmpty()) {
                        PrimaryScrollableTabRow(
                            selectedSubTabIndex,
                            edgePadding = 12.dp,
                            containerColor = MaterialTheme.colorScheme.background
                        ) {
                            Tab(
                                selected = selectedSubTabIndex == 0,
                                onClick = { selectedSubTabIndex = 0 },
                                text = { Text(getString(R.string.all)) }
                            )
                            Tab(
                                selected = selectedSubTabIndex == 1,
                                onClick = { selectedSubTabIndex = 1 },
                                text = { Text(getString(R.string.default_)) }
                            )
                            for ((idx, s) in subscriptions.withIndex()) {
                                Tab(
                                    selected = selectedSubTabIndex == idx + 2,
                                    onClick = { selectedSubTabIndex = idx + 2 },
                                    text = { Text(s) }
                                )
                            }
                        }
                    }

                    // Search Bar
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        placeholder = {
                            Text(
                                text = getString(R.string.search_proxies_hint),
                                style = MaterialTheme.typography.bodyMedium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        },
                        leadingIcon = {
                            Icon(
                                painter = painterResource(R.drawable.search),
                                contentDescription = getString(R.string.search),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(20.dp)
                            )
                        },
                        trailingIcon = if (searchQuery.isNotEmpty()) {
                            {
                                IconButton(onClick = { searchQuery = "" }) {
                                    Icon(
                                        painter = painterResource(R.drawable.baseline_stop_24),
                                        contentDescription = getString(R.string.clear_search),
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(18.dp)
                                    )
                                }
                            }
                        } else null,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                            focusedBorderColor = MaterialTheme.colorScheme.primary,
                            unfocusedBorderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp)
                    )

                    // Category Filter Chips (All, Expired, Locked, All Protocols)
                    LazyRow(
                        contentPadding = PaddingValues(horizontal = 12.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 6.dp)
                    ) {
                        items(
                            items = categoryChips,
                            key = { it.key }
                        ) { chip ->
                            val isSelected = selectedCategoryKey == chip.key
                            val chipColors = if (chip.isExpiredCategory) {
                                FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = if (darkTheme) ExpiredRedContainerDark else ExpiredRedContainerLight,
                                    selectedLabelColor = expiredTextColor,
                                    labelColor = if (chip.count > 0) expiredTextColor else MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            } else {
                                FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                                    selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                    containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
                                    labelColor = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }

                            val chipBorder = if (chip.isExpiredCategory && (isSelected || chip.count > 0)) {
                                FilterChipDefaults.filterChipBorder(
                                    enabled = true,
                                    selected = isSelected,
                                    borderColor = ExpiredRedBorder.copy(alpha = 0.7f),
                                    selectedBorderColor = ExpiredRedBorder,
                                    selectedBorderWidth = 1.5.dp
                                )
                            } else {
                                FilterChipDefaults.filterChipBorder(
                                    enabled = true,
                                    selected = isSelected,
                                    borderColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f),
                                    selectedBorderColor = MaterialTheme.colorScheme.primary,
                                    selectedBorderWidth = 1.2.dp
                                )
                            }

                            FilterChip(
                                selected = isSelected,
                                onClick = {
                                    selectedCategoryKey = if (isSelected && chip.key != "ALL") "ALL" else chip.key
                                },
                                label = {
                                    Text(
                                        text = chip.label,
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium
                                    )
                                },
                                shape = RoundedCornerShape(12.dp),
                                colors = chipColors,
                                border = chipBorder
                            )
                        }
                    }

                    if (filteredProxies.isEmpty()) {
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(24.dp)
                        ) {
                            Card(
                                shape = RoundedCornerShape(18.dp),
                                colors = CardDefaults.cardColors(
                                    containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                                ),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 20.dp, vertical = 28.dp)
                                ) {
                                    Text(
                                        text = if (userProxies.isEmpty()) {
                                            getString(R.string.no_proxies_empty_title)
                                        } else {
                                            getString(R.string.no_matching_proxies_title)
                                        },
                                        style = MaterialTheme.typography.titleMedium,
                                        fontWeight = FontWeight.Bold,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        textAlign = TextAlign.Center
                                    )
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Text(
                                        text = if (userProxies.isEmpty()) {
                                            getString(R.string.no_proxies_empty_subtitle)
                                        } else {
                                            getString(R.string.no_matching_proxies_subtitle)
                                        },
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        textAlign = TextAlign.Center
                                    )
                                }
                            }
                        }
                    } else {
                        LazyVerticalGrid(
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                            columns = GridCells.Adaptive(minSize = 156.dp),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            items(
                                count = filteredProxies.size,
                                key = { i -> "${filteredProxies[i].id}_${filteredProxies[i].label}_${filteredProxies[i].subscription}_${filteredProxies[i].config.hashCode()}" }
                            ) { i ->
                                val p = filteredProxies[i]
                                val highlighted = p.subscription == viewModel.currentSub && p.label == viewModel.currentLabel
                                val isLocked = LockedProfileVault.isLockedConfig(p.config)
                                val isExpired = remember(p.config, timeSyncVersion) {
                                    LockedProfileVault.isExpired(ctx, p.config)
                                }
                                var menuExpanded by remember { mutableStateOf(false) }

                                val cardContainerColor = when {
                                    isExpired -> if (darkTheme) ExpiredRedContainerDark else ExpiredRedContainerLight
                                    highlighted -> MaterialTheme.colorScheme.primaryContainer
                                    else -> MaterialTheme.colorScheme.surfaceContainerHigh
                                }

                                val cardBorder = when {
                                    isExpired -> BorderStroke(1.5.dp, ExpiredRedBorder)
                                    highlighted -> BorderStroke(1.8.dp, MaterialTheme.colorScheme.primary)
                                    else -> BorderStroke(0.8.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.18f))
                                }

                                Box(modifier = Modifier.fillMaxSize()) {
                                    Card(
                                        shape = RoundedCornerShape(16.dp),
                                        border = cardBorder,
                                        colors = CardDefaults.cardColors(
                                            containerColor = cardContainerColor
                                        ),
                                        modifier = Modifier
                                            .combinedClickable(
                                                onClick = {
                                                    if (p.label == viewModel.currentLabel && p.subscription == viewModel.currentSub) {
                                                        return@combinedClickable
                                                    }
                                                    if (VortexVpnService.isVpnActive()) {
                                                        AlertDialog.Builder(requireContext())
                                                            .setTitle(R.string.switch_profile_confirm_title)
                                                            .setMessage(R.string.switch_profile_confirm_message)
                                                            .setPositiveButton(R.string.yes_action) { _, _ ->
                                                                Rules.setCatchAll(sp, p.label, p.subscription)
                                                                viewModel.setSelection(p.label, p.subscription)
                                                                VortexVpnService.markConfigStale(ctx)
                                                            }
                                                            .setNegativeButton(R.string.no_action, null)
                                                            .show()
                                                    } else {
                                                        Rules.setCatchAll(sp, p.label, p.subscription)
                                                        viewModel.setSelection(p.label, p.subscription)
                                                    }
                                                },
                                                onLongClick = { menuExpanded = true }
                                            )
                                            .fillMaxWidth()
                                    ) {
                                        Column(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 14.dp, vertical = 12.dp)
                                        ) {
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                modifier = Modifier.fillMaxWidth()
                                            ) {
                                                Text(
                                                    text = p.label,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    style = MaterialTheme.typography.bodyLarge,
                                                    fontWeight = if (highlighted) FontWeight.Bold else FontWeight.SemiBold,
                                                    color = when {
                                                        isExpired -> expiredTextColor
                                                        highlighted -> MaterialTheme.colorScheme.onPrimaryContainer
                                                        else -> MaterialTheme.colorScheme.onSurface
                                                    },
                                                    modifier = Modifier.weight(1f)
                                                )
                                                if (highlighted && !isExpired) {
                                                    Spacer(modifier = Modifier.width(6.dp))
                                                    Icon(
                                                        painter = painterResource(R.drawable.baseline_check_24),
                                                        contentDescription = null,
                                                        tint = MaterialTheme.colorScheme.primary,
                                                        modifier = Modifier.size(18.dp)
                                                    )
                                                }
                                            }

                                            if (isLocked) {
                                                Spacer(modifier = Modifier.height(3.dp))
                                                Text(
                                                    text = getString(R.string.profile_locked_badge),
                                                    style = MaterialTheme.typography.labelMedium,
                                                    fontWeight = FontWeight.Medium,
                                                    color = if (isExpired) expiredTextColor else MaterialTheme.colorScheme.primary
                                                )
                                            }

                                            if (isExpired) {
                                                Spacer(modifier = Modifier.height(3.dp))
                                                Text(
                                                    text = getString(R.string.profile_expired_badge),
                                                    style = MaterialTheme.typography.labelMedium,
                                                    fontWeight = FontWeight.Bold,
                                                    color = expiredTextColor
                                                )
                                            }

                                            Spacer(modifier = Modifier.height(6.dp))
                                            Text(
                                                text = (p.protocol ?: "").uppercase(),
                                                style = MaterialTheme.typography.labelMedium,
                                                fontWeight = FontWeight.Medium,
                                                color = when {
                                                    isExpired -> expiredTextColor.copy(alpha = 0.85f)
                                                    highlighted -> MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f)
                                                    else -> MaterialTheme.colorScheme.onSurfaceVariant
                                                }
                                            )
                                        }
                                    }

                                    DropdownMenu(
                                        expanded = menuExpanded,
                                        onDismissRequest = { menuExpanded = false }
                                    ) {
                                        DropdownMenuItem(
                                            text = { Text(getString(R.string.rename)) },
                                            onClick = {
                                                menuExpanded = false
                                                onRenameProxy(p)
                                            }
                                        )
                                        DropdownMenuItem(
                                            text = { Text(getString(R.string.edit)) },
                                            onClick = {
                                                menuExpanded = false
                                                onEditProxy(p)
                                            }
                                        )
                                        DropdownMenuItem(
                                            text = { Text(getString(R.string.share)) },
                                            onClick = {
                                                menuExpanded = false
                                                onShareProxy(p)
                                            }
                                        )
                                        DropdownMenuItem(
                                            text = { Text(getString(R.string.delete)) },
                                            onClick = {
                                                menuExpanded = false
                                                onDeleteProxy(p)
                                            }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        val ctx = context ?: return
        lifecycleScope.launch(Dispatchers.IO) {
            val all = AppDatabase.getInstance()?.proxyDao()?.findAll() ?: emptyList()
            val sp = MyApplication.getSecureSharedPreferences(ctx)
            val rawLabel = sp?.getString("SELECTED_LABEL", "") ?: ""
            val rawSub = sp?.getString("SELECTED_SUBSCRIPTION", "none") ?: "none"
            val clearedSelection = rawLabel == "No Proxy (Bypass Mode)" || rawLabel == "Direct" || rawLabel == "Block"
            if (clearedSelection && sp != null) {
                Rules.setCatchAll(sp, "", "none")
            }
            withContext(Dispatchers.Main.immediate) {
                if (!isAdded) return@withContext
                viewModel.setProxies(all)
                if (clearedSelection) {
                    viewModel.setSelection("", "none")
                } else {
                    viewModel.setSelection(rawLabel, rawSub)
                }
            }
        }
    }

    private fun onRenameProxy(p: Proxy) {
        lifecycleScope.launch(Dispatchers.IO) {
            val fresh = AppDatabase.getInstance()?.proxyDao()?.find(p.label, p.subscription) ?: p
            withContext(Dispatchers.Main.immediate) {
                if (!isAdded) return@withContext
                if (LockedProfileVault.isLockedConfig(fresh.config)) {
                    ShareUiHelper.showLockedProfileSnackbar(requireView(), requireContext())
                    return@withContext
                }
                ProfileRenameHelper.showRenameDialog(requireContext(), fresh.label, fresh.subscription) {
                    refresh()
                }
            }
        }
    }

    private fun onDeleteProxy(p: Proxy) {
        AlertDialog.Builder(requireContext())
            .setTitle(R.string.warning)
            .setMessage(R.string.delete_confirm)
            .setPositiveButton(R.string.ok) { _, _ ->
                val ctx = requireContext().applicationContext
                lifecycleScope.launch(Dispatchers.IO) {
                    val wasActive = VortexVpnService.isProfileUsedInActiveSession(ctx, p.label, p.subscription)
                    AppDatabase.getInstance()?.proxyDao()?.delete(p.label, p.subscription)
                    try {
                        val sp = MyApplication.getSecureSharedPreferences(ctx)
                        if (sp != null) {
                            Rules.resetDeletedProxies(sp, ctx.filesDir)
                        }
                    } catch (e: IOException) {
                        Log.e("ProxiesFragment", "reset deleted proxies", e)
                    }
                    if (wasActive) {
                        VortexVpnService.markConfigStale(ctx)
                    }
                    withContext(Dispatchers.Main.immediate) {
                        if (isAdded) {
                            refresh()
                        }
                    }
                }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun onEditProxy(p: Proxy) {
        lifecycleScope.launch(Dispatchers.IO) {
            val fresh = AppDatabase.getInstance()?.proxyDao()?.find(p.label, p.subscription) ?: p
            withContext(Dispatchers.Main.immediate) {
                if (!isAdded) return@withContext
                if (LockedProfileVault.isLockedConfig(fresh.config)) {
                    ShareUiHelper.showLockedProfileSnackbar(requireView(), requireContext())
                    return@withContext
                }
                var cls: Class<out AppCompatActivity?>? = null
                when (p.protocol) {
                    "shadowsocks" -> cls = ShadowsocksActivity::class.java
                    "vmess" -> cls = VmessActivity::class.java
                    "vless" -> cls = VlessActivity::class.java
                    "trojan" -> cls = TrojanActivity::class.java
                    "wireguard" -> cls = WireguardActivity::class.java
                    "proxy-chain" -> cls = ProxyChainActivity::class.java
                    "proxy-group" -> cls = ProxyGroupActivity::class.java
                    "http" -> cls = HttpActivity::class.java
                    "socks" -> cls = Socks5Activity::class.java
                    "hysteria" -> cls = HysteriaActivity::class.java
                    "ssh" -> cls = SshActivity::class.java
                    "openvpn" -> cls = OpenVpnActivity::class.java
                }

                if (cls != null) {
                    val intent = Intent(requireContext(), cls)
                    intent.putExtra("LABEL", fresh.label)
                    intent.putExtra("SUBSCRIPTION", fresh.subscription)
                    intent.putExtra("CONFIG", fresh.config)
                    startActivity(intent)
                }
            }
        }
    }

    private fun onShareProxy(p: Proxy) {
        lifecycleScope.launch(Dispatchers.IO) {
            val fresh = AppDatabase.getInstance()?.proxyDao()?.find(p.label, p.subscription) ?: p
            withContext(Dispatchers.Main.immediate) {
                if (!isAdded) return@withContext
                ShareUiHelper.showShareProfileDialog(
                    requireContext(),
                    fresh,
                    object : ShareUiHelper.VtxExportHandler {
                        override fun onRequestExportVtx(proxyToExport: Proxy, includeCreds: Boolean) {
                            onRequestExportVtxWithPolicy(proxyToExport, includeCreds, null)
                        }

                        override fun onRequestExportVtxWithPolicy(
                            proxyToExport: Proxy,
                            includeCreds: Boolean,
                            policy: VortexCryptoEngine.SecurityPolicy?
                        ) {
                            pendingExportProxy = proxyToExport
                            pendingExportIncludeCredentials = includeCreds
                            pendingExportPolicy = policy
                            exportVtxLauncher.launch(ShareUiHelper.sanitizeFilename(proxyToExport.label, ".vtx"))
                        }
                    },
                    { ovpnProxy, includeCreds ->
                        pendingExportProxy = ovpnProxy
                        pendingExportIncludeCredentials = includeCreds
                        exportOvpnLauncher.launch(ShareUiHelper.sanitizeFilename(ovpnProxy.label, ".ovpn"))
                    }
                )
            }
        }
    }

    override fun onCreateOptionsMenu(menu: Menu, inflater: MenuInflater) {
        inflater.inflate(R.menu.proxies_activity, menu)
        super.onCreateOptionsMenu(menu, inflater)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.add -> {
                showModernAddBottomSheet()
                true
            }
            R.id.help -> {
                AlertDialog.Builder(requireContext())
                    .setTitle(R.string.help)
                    .setMessage(R.string.proxies_help)
                    .setPositiveButton(R.string.ok, null)
                    .show()
                true
            }
            else -> super.onOptionsItemSelected(item)
        }
    }

    private fun showModernAddBottomSheet() {
        val ctx = requireContext()
        val sheet = BottomSheetDialog(ctx)
        val density = ctx.resources.displayMetrics.density
        val padH = (20 * density).toInt()
        val padV = (16 * density).toInt()

        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, padV, 0, padV)
        }

        val titleView = TextView(ctx).apply {
            text = getString(R.string.add)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
            setTypeface(typeface, Typeface.BOLD)
            setPadding(padH, 0, padH, (10 * density).toInt())
        }
        root.addView(titleView)

        // 1. Import from Clipboard (إضافة من الحافظة)
        root.addView(
            buildSheetActionRow(
                ctx = ctx,
                iconRes = R.drawable.ic_clipboard_paste,
                title = getString(R.string.import_form_clipboard),
                showTrailingArrow = false
            ) {
                sheet.dismiss()
                handleClipboardImport()
            }
        )

        // 2. Import from File (استرداد من ملف)
        root.addView(
            buildSheetActionRow(
                ctx = ctx,
                iconRes = R.drawable.article,
                title = getString(R.string.import_from_file),
                showTrailingArrow = false
            ) {
                sheet.dismiss()
                importFileLauncher.launch(arrayOf("*/*"))
            }
        )

        // 3. Add Manual Configuration (إضافة إعداد يدوي ▸)
        root.addView(
            buildSheetActionRow(
                ctx = ctx,
                iconRes = R.drawable.build,
                title = getString(R.string.add_manual_config),
                showTrailingArrow = true
            ) {
                sheet.dismiss()
                showManualProtocolsBottomSheet()
            }
        )

        sheet.setContentView(root)
        sheet.show()
    }

    private fun handleClipboardImport() {
        val ctx = requireContext()
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clipText = if (cm != null && cm.hasPrimaryClip()) {
            cm.primaryClip?.getItemAt(0)?.coerceToText(ctx)?.toString()?.trim()
        } else {
            null
        }

        if (!clipText.isNullOrEmpty()) {
            ShareUiHelper.inspectAndShowTextImport(ctx, clipText, { refresh() }, null)
            return
        }

        val view = LayoutInflater.from(ctx).inflate(R.layout.edit_text, null)
        val editText2: TextInputEditText = view.findViewById(R.id.edit_text)
        AlertDialog.Builder(ctx)
            .setTitle(R.string.import_form_clipboard)
            .setView(view)
            .setPositiveButton(R.string.ok) { _, _ ->
                val s = Objects.requireNonNull(editText2.text).toString().trim()
                if (s.isNotEmpty()) {
                    ShareUiHelper.inspectAndShowTextImport(ctx, s, { refresh() }, null)
                }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun showManualProtocolsBottomSheet() {
        val ctx = requireContext()
        val sheet = BottomSheetDialog(ctx)
        val density = ctx.resources.displayMetrics.density
        val padH = (20 * density).toInt()
        val padV = (16 * density).toInt()

        val scroll = ScrollView(ctx)
        val root = LinearLayout(ctx).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, padV, 0, padV)
        }

        val titleView = TextView(ctx).apply {
            text = getString(R.string.add_manual_config)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
            setTypeface(typeface, Typeface.BOLD)
            setPadding(padH, 0, padH, (10 * density).toInt())
        }
        root.addView(titleView)

        val protocols = listOf(
            "SSH" to SshActivity::class.java,
            "VLESS" to VlessActivity::class.java,
            "VMess" to VmessActivity::class.java,
            "Trojan" to TrojanActivity::class.java,
            "Shadowsocks" to ShadowsocksActivity::class.java,
            "OpenVPN" to OpenVpnActivity::class.java,
            "WireGuard" to WireguardActivity::class.java,
            "HTTP" to HttpActivity::class.java,
            "Socks5" to Socks5Activity::class.java,
            "Hysteria" to HysteriaActivity::class.java,
            getString(R.string.proxy_group) to ProxyGroupActivity::class.java,
            getString(R.string.proxy_chain) to ProxyChainActivity::class.java
        )

        for ((protoName, activityClass) in protocols) {
            root.addView(
                buildSheetActionRow(
                    ctx = ctx,
                    iconRes = R.drawable.build,
                    title = protoName,
                    showTrailingArrow = false
                ) {
                    sheet.dismiss()
                    promptNewManualProfile(activityClass)
                }
            )
        }

        // QR Code scanner option inside manual / secondary submenu
        root.addView(
            buildSheetActionRow(
                ctx = ctx,
                iconRes = R.drawable.share,
                title = getString(R.string.import_from_qrcode),
                showTrailingArrow = false
            ) {
                sheet.dismiss()
                startActivity(Intent(ctx, QRScanActivity::class.java))
            }
        )

        scroll.addView(root)
        sheet.setContentView(scroll)
        sheet.show()
    }

    private fun promptNewManualProfile(cls: Class<out AppCompatActivity>) {
        val ctx = requireContext()
        val view = LayoutInflater.from(ctx).inflate(R.layout.label_edit_text, null)
        val editText: TextInputEditText = view.findViewById(R.id.edit_text)

        AlertDialog.Builder(ctx)
            .setTitle(R.string.label)
            .setView(view)
            .setPositiveButton(R.string.ok) { _, _ ->
                val label = editText.text?.toString()?.trim() ?: ""
                if (label.isEmpty() || AppDatabase.getInstance().proxyDao().exists(label, "none") > 0) {
                    Toast.makeText(ctx, R.string.conflict_label, Toast.LENGTH_SHORT).show()
                    return@setPositiveButton
                }
                val intent = Intent(ctx, cls)
                intent.putExtra("LABEL", label)
                intent.putExtra("SUBSCRIPTION", "none")
                startActivity(intent)
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun buildSheetActionRow(
        ctx: Context,
        iconRes: Int,
        title: String,
        showTrailingArrow: Boolean,
        onClick: () -> Unit
    ): View {
        val density = ctx.resources.displayMetrics.density
        val padH = (20 * density).toInt()
        val padV = (14 * density).toInt()
        val iconSize = (24 * density).toInt()

        val outValue = TypedValue()
        ctx.theme.resolveAttribute(android.R.attr.selectableItemBackground, outValue, true)

        val colorValue = TypedValue()
        val tintColor = if (ctx.theme.resolveAttribute(com.google.android.material.R.attr.colorOnSurface, colorValue, true)) {
            colorValue.data
        } else {
            0xFF888888.toInt()
        }

        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(padH, padV, padH, padV)
            setBackgroundResource(outValue.resourceId)
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }

        val icon = ImageView(ctx).apply {
            setImageResource(iconRes)
            setColorFilter(tintColor)
            layoutParams = LinearLayout.LayoutParams(iconSize, iconSize).apply {
                marginEnd = (16 * density).toInt()
            }
        }
        row.addView(icon)

        val textView = TextView(ctx).apply {
            text = title
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        row.addView(textView)

        if (showTrailingArrow) {
            val arrow = ImageView(ctx).apply {
                setImageResource(R.drawable.baseline_chevron_right_24)
                setColorFilter(tintColor)
                layoutParams = LinearLayout.LayoutParams(iconSize, iconSize)
            }
            row.addView(arrow)
        }

        return row
    }
}
