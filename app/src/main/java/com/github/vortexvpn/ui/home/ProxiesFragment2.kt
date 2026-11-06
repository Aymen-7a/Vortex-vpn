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
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import com.github.vortexvpn.MyApplication
import com.github.vortexvpn.R
import com.github.vortexvpn.database.AppDatabase
import com.github.vortexvpn.database.ProfileRenameHelper
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.service.sharing.LockedProfileVault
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
        if (uri != null && proxy != null) {
            try {
                val bytes = ShareEngine.exportVtxBytes(
                    requireContext(),
                    Collections.singletonList(proxy),
                    pendingExportIncludeCredentials,
                    pendingExportPolicy
                )
                requireContext().contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(bytes)
                }
                Toast.makeText(requireContext(), R.string.export_vtx_success, Toast.LENGTH_SHORT).show()
            } catch (e: Exception) {
                Toast.makeText(requireContext(), e.message, Toast.LENGTH_LONG).show()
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
            try {
                val rawBytes = requireContext().contentResolver.openInputStream(uri)?.use { it.readBytes() }
                if (rawBytes == null || rawBytes.isEmpty()) {
                    throw IllegalArgumentException("Empty file")
                }
                val isZipOrVtx = rawBytes.size >= 4 &&
                        rawBytes[0] == 0x50.toByte() &&
                        rawBytes[1] == 0x4B.toByte()
                if (isZipOrVtx) {
                    ShareUiHelper.inspectAndShowArchiveImport(requireContext(), rawBytes, { refresh() }, null)
                } else {
                    val text = String(rawBytes, StandardCharsets.UTF_8)
                    ShareUiHelper.inspectAndShowTextImport(requireContext(), text, { refresh() }, null)
                }
            } catch (e: Exception) {
                AlertDialog.Builder(requireContext())
                    .setTitle(R.string.error)
                    .setMessage(e.message)
                    .setPositiveButton(R.string.ok, null)
                    .show()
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
        val sp = requireContext().getSharedPreferences(MyApplication.PREFS_NAME, Context.MODE_PRIVATE)
        refresh()

        val composeView = view.findViewById<ComposeView>(R.id.compose_view)
        composeView.setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnLifecycleDestroyed(this))
        composeView.setContent {
            VortexVpnTheme {
                val darkTheme = isSystemInDarkTheme()
                var selectedIndex by remember { mutableIntStateOf(0) }

                val subscriptions = viewModel.allProxies
                    .map { p -> p.subscription ?: "none" }
                    .filter { p -> "none" != p }
                    .toSet()
                    .toList()

                LaunchedEffect(subscriptions.size) {
                    if (selectedIndex > subscriptions.size + 1) {
                        selectedIndex = 0
                    }
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(MaterialTheme.colorScheme.background),
                ) {
                    PrimaryScrollableTabRow(
                        selectedIndex,
                        edgePadding = 0.dp,
                    ) {
                        Tab(
                            selected = selectedIndex == 0,
                            onClick = { selectedIndex = 0 },
                            text = { Text(getString(R.string.all)) }
                        )
                        Tab(
                            selected = selectedIndex == 1,
                            onClick = { selectedIndex = 1 },
                            text = { Text(getString(R.string.default_)) }
                        )

                        for ((idx, s) in subscriptions.withIndex()) {
                            Tab(
                                selected = selectedIndex == idx + 2,
                                onClick = { selectedIndex = idx + 2 },
                                text = { Text(s) }
                            )
                        }
                    }

                    var selectedSub = ""
                    if (selectedIndex == 1) {
                        selectedSub = "none"
                    } else if (selectedIndex >= 2) {
                        selectedSub = subscriptions[selectedIndex - 2]
                    }

                    val filteredProxies = viewModel.allProxies
                        .filter { p -> selectedSub == "" || selectedSub == p.subscription }
                        .filter { p -> p.protocol != "dns" }
                        .toMutableList()

                    LazyVerticalGrid(
                        modifier = Modifier.padding(10.dp),
                        columns = GridCells.Adaptive(minSize = 160.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(
                            count = filteredProxies.size,
                            key = { i -> "${filteredProxies[i].id}_${filteredProxies[i].label}_${filteredProxies[i].subscription}_${filteredProxies[i].config.hashCode()}" }
                        ) { i ->
                            val p = filteredProxies[i]
                            val highlighted = p.subscription == viewModel.currentSub && p.label == viewModel.currentLabel
                            val isLocked = LockedProfileVault.isLockedConfig(p.config)
                            val isExpired = LockedProfileVault.isExpired(requireContext(), p.config)
                            val isBuiltInBypass = (p.protocol == "freedom" || p.protocol == "blackhole") && p.subscription == "none"
                            var menuExpanded by remember { mutableStateOf(false) }

                            val cardContainerColor = when {
                                isExpired -> if (darkTheme) ExpiredRedContainerDark else ExpiredRedContainerLight
                                highlighted -> MaterialTheme.colorScheme.primaryContainer
                                else -> MaterialTheme.colorScheme.surfaceContainer
                            }

                            val cardBorder = when {
                                isExpired -> BorderStroke(1.5.dp, ExpiredRedBorder)
                                highlighted -> BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary)
                                else -> null
                            }

                            val expiredTextColor = if (darkTheme) ExpiredRedTextDark else ExpiredRedTextLight

                            Box(modifier = Modifier.fillMaxSize()) {
                                Card(
                                    shape = RoundedCornerShape(14.dp),
                                    border = cardBorder,
                                    colors = CardDefaults.cardColors(
                                        containerColor = cardContainerColor
                                    ),
                                    modifier = Modifier
                                        .combinedClickable(
                                            onClick = {
                                                Rules.setCatchAll(sp, p.label, p.subscription)
                                                VortexVpnService.markConfigStale(requireContext())
                                                viewModel.setSelection(p.label, p.subscription)
                                            },
                                            onLongClick = { menuExpanded = true }
                                        )
                                        .fillMaxWidth()
                                ) {
                                    Column(modifier = Modifier.padding(12.dp)) {
                                        val displayLabel = if (p.protocol == "freedom" && p.subscription == "none") {
                                            "Direct"
                                        } else {
                                            p.label
                                        }

                                        Text(
                                            text = displayLabel,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            style = MaterialTheme.typography.bodyLarge,
                                            fontWeight = if (highlighted) FontWeight.SemiBold else FontWeight.Medium,
                                            color = if (isExpired) expiredTextColor else MaterialTheme.colorScheme.onSurface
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
                                            text = p.protocol.uppercase(),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (isExpired) expiredTextColor.copy(alpha = 0.85f) else MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                }

                                DropdownMenu(
                                    expanded = menuExpanded,
                                    onDismissRequest = { menuExpanded = false }
                                ) {
                                    if (!isBuiltInBypass) {
                                        DropdownMenuItem(
                                            text = { Text(getString(R.string.rename)) },
                                            onClick = {
                                                menuExpanded = false
                                                onRenameProxy(p)
                                            }
                                        )
                                    }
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

    override fun onResume() {
        super.onResume()
        refresh()
    }

    private fun refresh() {
        viewModel.setProxies(AppDatabase.getInstance().proxyDao().findAll())
        val sp = requireContext().getSharedPreferences(MyApplication.PREFS_NAME, Context.MODE_PRIVATE)
        viewModel.setSelection(
            sp.getString("SELECTED_LABEL", "No Proxy (Bypass Mode)") ?: "No Proxy (Bypass Mode)",
            sp.getString("SELECTED_SUBSCRIPTION", "none") ?: "none",
        )
    }

    private fun onRenameProxy(p: Proxy) {
        val fresh = AppDatabase.getInstance().proxyDao().find(p.label, p.subscription) ?: p
        if (LockedProfileVault.isLockedConfig(fresh.config)) {
            ShareUiHelper.showLockedProfileSnackbar(requireView(), requireContext())
            return
        }
        ProfileRenameHelper.showRenameDialog(requireContext(), fresh.label, fresh.subscription) {
            refresh()
        }
    }

    private fun onDeleteProxy(p: Proxy) {
        AlertDialog.Builder(requireContext())
            .setTitle(R.string.warning)
            .setMessage(R.string.delete_confirm)
            .setPositiveButton(R.string.ok) { _, _ ->
                AppDatabase.getInstance().proxyDao().delete(p.label, p.subscription)
                try {
                    Rules.resetDeletedProxies(
                        requireContext().getSharedPreferences(MyApplication.PREFS_NAME, Context.MODE_PRIVATE),
                        requireContext().filesDir
                    )
                } catch (e: IOException) {
                    Log.e("ProxiesFragment", "reset deleted proxies", e)
                }
                VortexVpnService.markConfigStale(requireContext())
                refresh()
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun onEditProxy(p: Proxy) {
        val fresh = AppDatabase.getInstance().proxyDao().find(p.label, p.subscription) ?: p
        if (LockedProfileVault.isLockedConfig(fresh.config)) {
            ShareUiHelper.showLockedProfileSnackbar(requireView(), requireContext())
            return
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

    private fun onShareProxy(p: Proxy) {
        val fresh = AppDatabase.getInstance().proxyDao().find(p.label, p.subscription) ?: p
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
