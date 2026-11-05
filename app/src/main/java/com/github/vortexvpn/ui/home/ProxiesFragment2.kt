package com.github.vortexvpn.ui.home

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Bundle
import android.util.Log
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.unit.dp
import androidx.fragment.app.Fragment
import androidx.lifecycle.ViewModelProvider
import com.github.vortexvpn.MyApplication
import com.github.vortexvpn.R
import com.github.vortexvpn.database.AppDatabase
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.service.SubscriptionWork
import com.github.vortexvpn.service.sharelink.MarshalProxyException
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
import com.google.zxing.BarcodeFormat
import com.google.zxing.WriterException
import com.google.zxing.qrcode.QRCodeWriter
import androidx.core.graphics.set
import androidx.core.graphics.createBitmap
import androidx.activity.result.contract.ActivityResultContracts
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.service.sharing.ImportPreview
import com.github.vortexvpn.service.sharing.LockedProfileVault
import com.github.vortexvpn.service.sharing.ShareEngine
import com.github.vortexvpn.service.sharing.VortexCryptoEngine
import com.github.vortexvpn.tunnel.OvpnParser
import com.github.vortexvpn.ui.LogActivity
import com.github.vortexvpn.ui.QRScanActivity
import com.github.vortexvpn.ui.ShareUiHelper
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme
import com.github.vortexvpn.xrayconfig.OpenVpnSettings
import com.github.vortexvpn.xrayconfig.Outbound
import com.google.android.material.textfield.TextInputEditText
import com.google.gson.GsonBuilder
import okio.IOException
import java.io.ByteArrayInputStream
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

    @OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class, androidx.compose.foundation.ExperimentalFoundationApi::class)
    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {

        val sp = requireContext().getSharedPreferences(MyApplication.PREFS_NAME, Context.MODE_PRIVATE)
        refresh()

        val composeView = view.findViewById<ComposeView>(R.id.compose_view)
        composeView.setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnLifecycleDestroyed(this))
        composeView.setContent {
            VortexVpnTheme {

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

                    // tabs

                    PrimaryScrollableTabRow (
                        selectedIndex,
                        edgePadding = 0.dp,
                    ) {
                        Tab(selected = selectedIndex == 0, onClick = { selectedIndex = 0 }, text = { Text(getString(R.string.all)) })
                        Tab(selected = selectedIndex == 1, onClick = { selectedIndex = 1 }, text = { Text(getString(R.string.default_)) })

                        for ((idx, s) in subscriptions.withIndex()) {
                            Tab(selected = selectedIndex == idx + 2, onClick = { selectedIndex = idx + 2 }, text = { Text(s) })
                        }
                    }

                    // proxies

                    var selectedSub = ""
                    if (selectedIndex == 1) {
                        selectedSub = "none"
                    } else if (selectedIndex >= 2) {
                        selectedSub = subscriptions[selectedIndex - 2]
                    }

                    val filteredProxies = viewModel.allProxies.filter { p -> selectedSub == "" || selectedSub == p.subscription }.filter { p -> p.protocol != "dns" }.toMutableList()

                    LazyVerticalGrid(
                        modifier = Modifier.padding(6.dp),
                        columns = GridCells.Adaptive(minSize = 160.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {

                        items(
                            count = filteredProxies.size,
                            key = { i -> "${filteredProxies[i].id}_${filteredProxies[i].label}_${filteredProxies[i].subscription}_${filteredProxies[i].config.hashCode()}" }
                        ) { i ->
                            val p = filteredProxies[i]
                            val highlighted = p.subscription == viewModel.currentSub && p.label == viewModel.currentLabel
                            var menuExpanded by remember { mutableStateOf(false) }

                            Box(
                                modifier = Modifier.fillMaxSize()
                            ) {
                                // card

                                Card(
                                    colors = CardDefaults.cardColors().copy(
                                        containerColor = if (highlighted) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainer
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
                                        .fillMaxSize()
                                ) {
                                    Column(modifier = Modifier.padding(6.dp)) {
                                        val isLocked = LockedProfileVault.isLockedConfig(p.config)
                                        if (p.protocol == "freedom" && p.subscription == "none") {
                                            Text("Direct", maxLines = 1, style = MaterialTheme.typography.bodyLarge)
                                        } else {
                                            Text(
                                                if (isLocked) "🔒 ${p.label}" else p.label,
                                                maxLines = 1,
                                                style = MaterialTheme.typography.bodyLarge
                                            )
                                        }

                                        Text(
                                            if (isLocked) "${p.protocol.lowercase()} • مقفول" else p.protocol.lowercase(),
                                            style = MaterialTheme.typography.bodySmall
                                        )
                                    }
                                }

                                // dropdown menu

                                DropdownMenu(
                                    expanded = menuExpanded,
                                    onDismissRequest = { menuExpanded = false }
                                ) {

                                    // edit

                                    DropdownMenuItem(
                                        text = { Text(getString(R.string.edit)) },
                                        onClick = { menuExpanded = false; onEditProxy(p) }
                                    )
                                    DropdownMenuItem(
                                        text = { Text(getString(R.string.share)) },
                                        onClick = { menuExpanded = false; onShareProxy(p) }
                                    )
                                    DropdownMenuItem(
                                        text = { Text(getString(R.string.delete)) },
                                        onClick = { menuExpanded = false; onDeleteProxy(p) }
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

    private fun onDeleteProxy(p: Proxy) {
        AlertDialog.Builder(requireContext())
            .setTitle(R.string.warning)
            .setMessage(R.string.delete_confirm)
            .setPositiveButton(R.string.ok) { dialog, which ->

                AppDatabase.getInstance().proxyDao().delete(p.label, p.subscription);

                try {
                    Rules.resetDeletedProxies(requireContext().getSharedPreferences(MyApplication.PREFS_NAME, Context.MODE_PRIVATE), requireContext().getFilesDir());
                } catch (e: IOException) {
                    Log.e("ProxiesFragment", "reset deleted proxies", e);
                }

                VortexVpnService.markConfigStale(requireContext());

                refresh();
            }
            .setNegativeButton(R.string.cancel, null)
            .show();
    }

    private fun onEditProxy(p: Proxy) {
        val fresh = AppDatabase.getInstance().proxyDao().find(p.label, p.subscription) ?: p
        if (LockedProfileVault.isLockedConfig(fresh.config)) {
            AlertDialog.Builder(requireContext())
                .setTitle("🔒 إعداد مقفول (Vortex Shield V2)")
                .setMessage("هذا الإعداد مقفول للقراءة فقط ومشفر داخل قاعدة البيانات. يمكنك الاتصال به مباشرة، لكن لا يمكن عرض أو تعديل بيانات السيرفر والبايلود.")
                .setPositiveButton(R.string.ok, null)
                .show()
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
        inflater.inflate(R.menu.proxies_activity, menu);
        super.onCreateOptionsMenu(menu, inflater)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        val id = item.itemId
        if (id == R.id.open_logs) {
            startActivity(Intent(requireContext(), LogActivity::class.java))
            return true
        } else if (id == R.id.from_clipboard) {

            val view = LayoutInflater.from(requireContext()).inflate(R.layout.edit_text, null);
            val editText2: TextInputEditText = view.findViewById(R.id.edit_text);

            // Auto-fill from system clipboard if available
            val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            if (cm != null && cm.hasPrimaryClip()) {
                val clipItem = cm.primaryClip?.getItemAt(0)
                val clipText = clipItem?.coerceToText(requireContext())?.toString()
                if (!clipText.isNullOrBlank()) {
                    editText2.setText(clipText)
                }
            }

            AlertDialog.Builder(requireContext())
                    .setTitle(R.string.import_form_clipboard)
                    .setView(view)
                    .setPositiveButton(R.string.ok) { _, _ ->

                        val s = Objects.requireNonNull(editText2.getText()).toString()
                        if (s.isEmpty()) {
                            return@setPositiveButton
                        }

                        ShareUiHelper.inspectAndShowTextImport(
                            requireContext(),
                            s,
                            { refresh() },
                            null
                        )

                    }.show()

            view.requestFocus()

            return true
        } else if (id == R.id.import_vtx_file) {
            importFileLauncher.launch(arrayOf("*/*"))
            return true
        } else if (id == R.id.openvpn || id == R.id.ssh || id == R.id.shadowsocks || id == R.id.vmess || id == R.id.socks5 || id == R.id.vless || id == R.id.trojan || id == R.id.wireguard || id == R.id.proxy_chain || id == R.id.proxy_group || id == R.id.http || id == R.id.hysteria) {

            // add

            val view = LayoutInflater.from(requireContext()).inflate(R.layout.label_edit_text, null);
            val editText: TextInputEditText = view.findViewById(R.id.edit_text);

            AlertDialog.Builder(requireContext())
                    .setTitle(R.string.label)
                    .setView(view)
                    .setPositiveButton(R.string.ok, { dialog, which ->

                        val label = editText.text.toString();
                        if (label.isEmpty() || AppDatabase.getInstance().proxyDao().exists(label, "none") > 0) {
                            Toast.makeText(requireContext(), getResources().getText(R.string.conflict_label), Toast.LENGTH_SHORT).show();
                            return@setPositiveButton;
                        }

                        var cls: Class<*>? = null;
                        if (id == R.id.openvpn) {
                            cls = OpenVpnActivity::class.java;
                        } else if (id == R.id.ssh) {
                            cls = SshActivity::class.java;
                        } else if (id == R.id.shadowsocks) {
                            cls = ShadowsocksActivity::class.java;
                        } else if (id == R.id.vmess) {
                            cls = VmessActivity::class.java;
                        } else if (id == R.id.vless) {
                            cls = VlessActivity::class.java;
                        } else if (id == R.id.trojan) {
                            cls = TrojanActivity::class.java;
                        } else if (id == R.id.wireguard) {
                            cls = WireguardActivity::class.java;
                        } else if (id == R.id.proxy_chain) {
                            cls = ProxyChainActivity::class.java;
                        } else if (id == R.id.proxy_group) {
                            cls = ProxyGroupActivity::class.java;
                        } else if (id == R.id.http) {
                            cls = HttpActivity::class.java;
                        } else if (id == R.id.socks5) {
                            cls = Socks5Activity::class.java;
                        } else if (id == R.id.hysteria) {
                            cls = HysteriaActivity::class.java;
                        }

                        val intent = Intent(requireContext(), cls)
                        intent.putExtra("LABEL", label);
                        intent.putExtra("SUBSCRIPTION", "none");
                        startActivity(intent);

                    }).show();

            return true;
        } else if (id == R.id.help) {
            AlertDialog.Builder(requireContext())
                    .setTitle(R.string.help)
                    .setMessage(R.string.proxies_help)
                    .setPositiveButton(R.string.ok, null)
                    .show();
            return true;

        } else if (id == R.id.qrcode) {
            startActivity(Intent(requireContext(), QRScanActivity::class.java));
            return true;
        }
        return false
    }

}
