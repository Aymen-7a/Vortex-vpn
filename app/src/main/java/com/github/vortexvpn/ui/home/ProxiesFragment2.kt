package com.github.vortexvpn.ui.home

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.core.view.MenuProvider
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import com.github.vortexvpn.MyApplication
import com.github.vortexvpn.R
import com.github.vortexvpn.database.AppDatabase
import com.github.vortexvpn.database.ProfileRenameHelper
import com.github.vortexvpn.database.ProfileSelection
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.service.sharing.BackupManager
import com.github.vortexvpn.service.sharing.LockedProfileVault
import com.github.vortexvpn.service.sharing.ProfileImportFile
import com.github.vortexvpn.service.sharing.SecureTimeKeeper
import com.github.vortexvpn.service.sharing.ShareEngine
import com.github.vortexvpn.service.sharing.ShareException
import com.github.vortexvpn.service.sharing.VortexCryptoEngine
import com.github.vortexvpn.service.sharing.VortexFileCodec
import com.github.vortexvpn.ui.QRScanActivity
import com.github.vortexvpn.ui.SafeRichText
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
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import com.google.android.material.textfield.TextInputEditText
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.util.Objects
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class ProxiesFragment2 : Fragment() {

    private val viewModel: ProxiesViewModel by lazy {
        ViewModelProvider(this)[ProxiesViewModel::class.java]
    }

    private val exportVtxLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { writeProfile(it, ovpn = false) }

    private val exportOvpnLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-openvpn-profile")
    ) { writeProfile(it, ovpn = true) }

    private fun writeProfile(uri: Uri?, ovpn: Boolean) {
        val request = viewModel.pendingExport
        viewModel.pendingExport = null
        if (uri == null) return
        if (request == null) {
            notifyUser(R.string.profile_selection_changed)
            return
        }
        val app = requireContext().applicationContext
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val policy = request.policy
                    if (policy != null && (policy.expiresAtMillis > 0L || policy.presetDurationMillis > 0L)) {
                        SecureTimeKeeper.syncTrustedTimeBlocking(app, false)
                    }
                    val profiles = ProfileSelection.forBackup(AppDatabase.getInstance(), longArrayOf(request.id))
                    val bytes = if (ovpn) {
                        ShareEngine.exportOvpnFileContent(profiles.single(), request.includeCredentials)
                            .toByteArray(StandardCharsets.UTF_8)
                    } else {
                        ShareEngine.exportVtxBytes(app, profiles, request.includeCredentials, policy)
                    }
                    val output = app.contentResolver.openOutputStream(uri) ?: throw IOException()
                    output.use { it.write(bytes) }
                }
                notifyUser(if (ovpn) R.string.export_ovpn_success else R.string.export_vtx_success)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                notifyUser(if (error is ShareException && error.code == ShareException.Code.SIZE_LIMIT_EXCEEDED)
                    R.string.profile_backup_split else R.string.profile_backup_failed)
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
                    val rawBytes = appCtx.contentResolver.openInputStream(uri)?.use { ProfileImportFile.read(it) }
                    if (rawBytes == null || rawBytes.isEmpty()) {
                        throw IllegalArgumentException("Empty file")
                    }
                    withContext(Dispatchers.Main.immediate) {
                        if (!isAdded) return@withContext
                        ShareUiHelper.inspectAndShowFileImport(requireContext(), rawBytes, { refresh() }, null)
                    }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    withContext(Dispatchers.Main.immediate) {
                        if (!isAdded) return@withContext
                        MaterialAlertDialogBuilder(requireContext())
                            .setTitle(R.string.error)
                            .setMessage(R.string.profile_restore_failed)
                            .setPositiveButton(R.string.ok, null)
                            .show()
                    }
                }
            }
        }
    }

    private val editors = linkedMapOf(
        "ssh" to SshActivity::class.java,
        "vless" to VlessActivity::class.java,
        "vmess" to VmessActivity::class.java,
        "trojan" to TrojanActivity::class.java,
        "shadowsocks" to ShadowsocksActivity::class.java,
        "openvpn" to OpenVpnActivity::class.java,
        "wireguard" to WireguardActivity::class.java,
        "http" to HttpActivity::class.java,
        "socks" to Socks5Activity::class.java,
        "hysteria" to HysteriaActivity::class.java,
        "proxy-group" to ProxyGroupActivity::class.java,
        "proxy-chain" to ProxyChainActivity::class.java
    )

    private var refreshJob: Job? = null

    private val backupLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val ids = viewModel.pendingBackup
        val credentials = viewModel.includeCredentials
        viewModel.pendingBackup = null
        if (uri == null) return@registerForActivityResult
        if (ids == null || ids.isEmpty()) {
            notifyUser(R.string.profile_selection_changed)
            return@registerForActivityResult
        }
        val app = requireContext().applicationContext
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val profiles = ProfileSelection.forBackup(AppDatabase.getInstance(), ids)
                    val options = BackupManager.BackupOptions().apply {
                        includeCredentials = credentials
                        includeSubscriptions = false
                        includeRules = false
                        includeDns = false
                    }
                    val output = app.contentResolver.openOutputStream(uri) ?: throw IOException()
                    output.use { BackupManager.writeVtxBackupToStream(app, profiles, options, it) }
                }
                viewModel.selection = null
                notifyUser(R.string.backup_finished)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                notifyUser(if (error is ShareException && error.code == ShareException.Code.SIZE_LIMIT_EXCEEDED)
                    R.string.profile_backup_split else R.string.profile_backup_failed)
                refresh()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        savedInstanceState?.let {
            viewModel.pendingBackup = it.getLongArray("pendingBackup")
            viewModel.includeCredentials = it.getBoolean("withCredentials", true)
            viewModel.selection = it.getLongArray("profileSelection")?.toSet()
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putLongArray("pendingBackup", viewModel.pendingBackup)
        outState.putBoolean("withCredentials", viewModel.includeCredentials)
        outState.putLongArray("profileSelection", viewModel.selection?.toLongArray())
    }

    override fun onCreateView(inflater: LayoutInflater, container: ViewGroup?, state: Bundle?): View =
        inflater.inflate(R.layout.fragment_proxies2, container, false)

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        requireActivity().addMenuProvider(object : MenuProvider {
            override fun onCreateMenu(menu: Menu, inflater: MenuInflater) {
                inflater.inflate(R.menu.proxies_activity, menu)
            }
            override fun onMenuItemSelected(item: MenuItem): Boolean = when (item.itemId) {
                R.id.add -> { viewModel.adding = true; true }
                R.id.help -> {
                    MaterialAlertDialogBuilder(requireContext())
                        .setTitle(R.string.help)
                        .setMessage(R.string.profile_list_help)
                        .setPositiveButton(R.string.ok, null).show()
                    true
                }
                else -> false
            }
        }, viewLifecycleOwner, Lifecycle.State.RESUMED)

        val app = requireContext().applicationContext
        viewLifecycleOwner.lifecycleScope.launch {
            val synced = withContext(Dispatchers.IO) { SecureTimeKeeper.syncTrustedTimeBlocking(app, false) }
            if (synced && viewModel.profiles?.any { it.locked } == true) refresh()
        }
        view.findViewById<ComposeView>(R.id.compose_view).apply {
            setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnViewTreeLifecycleDestroyed)
            setContent {
                VortexVpnTheme {
                    ProfileBrowser(
                        model = viewModel, onAction = ::onProfileAction,
                        onDelete = ::confirmDeletion, onBackup = ::confirmBackup,
                        onAdd = { viewModel.adding = true }
                    )
                    if (viewModel.adding) {
                        AddProfilesSheet(
                            protocols = editors.keys.toList(),
                            onDismiss = { viewModel.adding = false },
                            onPaste = ::handleClipboardImport,
                            onFile = { importFileLauncher.launch(arrayOf("*/*")) },
                            onScan = { startActivity(Intent(requireContext(), QRScanActivity::class.java)) },
                            onCreate = { key, title -> startManualProfile(editors.getValue(key), title) }
                        )
                    }
                    viewModel.details?.let { row ->
                        ProfileDetailsDialog(row, onDismiss = { viewModel.details = null }) { label, note ->
                            saveDetails(row, label, note)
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
        val app = context?.applicationContext ?: return
        val owner = viewLifecycleOwnerLiveData.value ?: return
        refreshJob?.cancel()
        refreshJob = owner.lifecycleScope.launch {
            try {
                val rows = withContext(Dispatchers.IO) {
                    AppDatabase.getInstance().proxyDao().findAll().mapNotNull { ProfileItem.from(app, it) }
                }
                val prefs = MyApplication.getSecureSharedPreferences(app)
                val label = prefs?.getString("SELECTED_LABEL", "").orEmpty()
                val sub = prefs?.getString("SELECTED_SUBSCRIPTION", "none") ?: "none"
                viewModel.loaded(rows, label, sub)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                if (viewModel.profiles == null) viewModel.loaded(emptyList(), "", "none")
                notifyUser(R.string.profile_action_failed)
            }
        }
    }

    private fun notifyUser(message: Int) {
        view?.let { Snackbar.make(it, message, Snackbar.LENGTH_SHORT).show() }
    }

    private fun onProfileAction(action: ProfileAction, item: ProfileItem) {
        val ctx = requireContext()
        when (action) {
            ProfileAction.Note -> SafeRichText.show(ctx, item.label, item.note ?: getString(R.string.profile_empty_note))
            ProfileAction.Choose -> {
                if (viewModel.activeId == item.id) return
                if (VortexVpnService.isVpnActive()) {
                    MaterialAlertDialogBuilder(ctx)
                        .setTitle(R.string.switch_profile_confirm_title)
                        .setMessage(R.string.switch_profile_confirm_message)
                        .setPositiveButton(R.string.yes_action) { _, _ -> select(item) }
                        .setNegativeButton(R.string.no_action, null)
                        .show()
                } else select(item)
            }
            ProfileAction.Edit, ProfileAction.Share -> withCurrentProfile(item.id) { fresh ->
                if (LockedProfileVault.isLockedConfig(fresh.config)) {
                    notifyUser(R.string.profile_locked_badge)
                    refresh()
                } else if (action == ProfileAction.Edit) editProfile(fresh) else shareProfile(fresh)
            }
        }
    }

    private fun withCurrentProfile(id: Long, action: (Proxy) -> Unit) {
        viewLifecycleOwner.lifecycleScope.launch {
            val fresh = try {
                withContext(Dispatchers.IO) { AppDatabase.getInstance().proxyDao().findById(id) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                notifyUser(R.string.profile_action_failed)
                return@launch
            }
            if (fresh == null) {
                notifyUser(R.string.profile_selection_changed)
                refresh()
            } else action(fresh)
        }
    }

    private fun select(item: ProfileItem) {
        withCurrentProfile(item.id) { profile ->
            val ctx = requireContext()
            val prefs = MyApplication.getSecureSharedPreferences(ctx) ?: return@withCurrentProfile
            Rules.setCatchAll(prefs, profile.label, profile.subscription)
            viewModel.activeId = profile.id
            if (VortexVpnService.isVpnActive()) VortexVpnService.markConfigStale(ctx)
        }
    }

    private fun confirmDeletion(ids: LongArray) {
        if (ids.isEmpty()) return
        val first = viewModel.profiles?.firstOrNull { it.id == ids.first() } ?: return
        val message = if (ids.size == 1) getString(R.string.profile_delete_one, first.label)
            else getString(R.string.profile_delete_many, ids.size)
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.delete)
            .setMessage(message)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.delete) { _, _ -> deleteProfiles(ids) }
            .show()
    }

    private fun deleteProfiles(ids: LongArray) {
        val app = requireContext().applicationContext
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val deleted = ProfileSelection.delete(AppDatabase.getInstance(), ids)
                    val wasActive = VortexVpnService.isVpnActive() && deleted.any {
                        VortexVpnService.isProfileUsedInActiveSession(app, it.label, it.subscription)
                    }
                    try {
                        MyApplication.getSecureSharedPreferences(app)?.let { Rules.resetDeletedProxies(it, app.filesDir) }
                    } finally {
                        if (wasActive) VortexVpnService.markConfigStale(app)
                    }
                }
                viewModel.selection = null
                view?.let { Snackbar.make(it, getString(R.string.profile_deleted, ids.size), Snackbar.LENGTH_SHORT).show() }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: IOException) {
                viewModel.selection = null
                notifyUser(R.string.profile_deleted_check_rules)
            } catch (_: IllegalStateException) {
                notifyUser(R.string.profile_selection_changed)
            } catch (_: Exception) {
                notifyUser(R.string.profile_action_failed)
            }
            refresh()
        }
    }

    private fun confirmBackup(ids: LongArray) {
        if (ids.isEmpty()) return
        if (ids.size > VortexFileCodec.MAX_PROFILES_COUNT) {
            Snackbar.make(requireView(), getString(R.string.profile_backup_limit, VortexFileCodec.MAX_PROFILES_COUNT),
                Snackbar.LENGTH_SHORT).show()
            return
        }
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.profile_backup_selected)
            .setMessage(getString(R.string.profile_backup_summary, ids.size))
            .setView(R.layout.profile_backup_options)
            .setPositiveButton(R.string.save) { dialog, _ ->
                val check = (dialog as AlertDialog).findViewById<CheckBox>(R.id.profile_backup_credentials)
                viewModel.pendingBackup = ids
                viewModel.includeCredentials = check?.isChecked == true
                backupLauncher.launch("vortex_profiles_${System.currentTimeMillis()}.vtx")
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    private fun editProfile(fresh: Proxy) {
        val editor = editors[fresh.protocol]
        if (editor == null) {
            viewModel.details = viewModel.profiles?.firstOrNull { it.id == fresh.id && !it.locked }
            return
        }
        startActivity(Intent(requireContext(), editor).apply {
            putExtra("LABEL", fresh.label)
            putExtra("SUBSCRIPTION", fresh.subscription)
            putExtra("PROFILE_ID", fresh.id)
        })
    }

    private fun shareProfile(fresh: Proxy) {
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
                    viewModel.pendingExport = ProfileExport(proxyToExport.id, includeCreds, policy)
                    exportVtxLauncher.launch(ShareUiHelper.sanitizeFilename(proxyToExport.label, ".vtx"))
                }
            },
            { ovpnProxy, includeCreds ->
                viewModel.pendingExport = ProfileExport(ovpnProxy.id, includeCreds)
                exportOvpnLauncher.launch(ShareUiHelper.sanitizeFilename(ovpnProxy.label, ".ovpn"))
            }
        )
    }

    private suspend fun saveDetails(row: ProfileItem, label: String, note: String): Boolean {
        val app = requireContext().applicationContext
        val saved = try {
            withContext(Dispatchers.IO) {
                val draft = AppDatabase.getInstance().proxyDao().findById(row.id) ?: return@withContext false
                draft.label = label
                draft.note = note
                ProfileRenameHelper.saveProfile(app, row.id, row.label, draft)
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            notifyUser(R.string.profile_action_failed)
            return false
        }
        if (saved) refresh()
        return saved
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
        MaterialAlertDialogBuilder(ctx)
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

    private fun startManualProfile(cls: Class<out AppCompatActivity>, protocol: String) {
        viewLifecycleOwner.lifecycleScope.launch {
            val label = withContext(Dispatchers.IO) {
                val used = AppDatabase.getInstance().proxyDao().labelsIn("none").toHashSet()
                var candidate = protocol
                var suffix = 2
                while (candidate in used) candidate = "$protocol ${suffix++}"
                candidate
            }
            startActivity(Intent(requireContext(), cls)
                .putExtra("LABEL", label)
                .putExtra("SUBSCRIPTION", "none"))
        }
    }
}
