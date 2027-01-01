package com.github.vortexvpn.ui.home

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.fragment.app.Fragment
import com.github.vortexvpn.BuildConfig
import com.github.vortexvpn.R
import com.github.vortexvpn.database.DnsSettingsManager
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.service.sharing.VortexCryptoEngine
import com.github.vortexvpn.ui.DNSActivity
import com.github.vortexvpn.ui.DNSToolboxActivity
import com.github.vortexvpn.ui.LatencyActivity
import com.github.vortexvpn.ui.LicensesActivity
import com.github.vortexvpn.ui.PreferenceActivity
import com.github.vortexvpn.ui.PrivacyPolicyActivity
import com.github.vortexvpn.ui.RulesActivity
import com.github.vortexvpn.ui.SubscriptionsActivity
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme

@Composable
fun MyListItem(icon: Int, text: String, supportingText: String? = null, onClick: (() -> Unit)? = null) {
    val modifier = if (onClick == null) Modifier else Modifier.clickable(onClick = onClick)
    ListItem(
        leadingContent = {
            Icon(painterResource(icon), contentDescription = null, modifier = Modifier.size(24.dp),
                tint = MaterialTheme.colorScheme.primary)
        },
        headlineContent = { Text(text, style = MaterialTheme.typography.titleSmall) },
        colors = ListItemDefaults.colors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
        supportingContent = supportingText?.let { { Text(it, style = MaterialTheme.typography.bodyMedium) } },
        trailingContent = if (onClick == null) null else {{
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant)
        }},
        modifier = modifier.fillMaxWidth()
    )
}

@Composable
fun DnsSettingsSectionCard(
    checked: Boolean,
    checkboxLabel: String,
    setDnsLabel: String,
    onCheckedChange: (Boolean) -> Unit,
    onOpenDnsSettings: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val background by animateColorAsState(
        targetValue = if (checked) colors.primaryContainer else colors.surfaceContainerLow,
        animationSpec = tween(160), label = "DNS state"
    )
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        border = BorderStroke(1.dp, colors.outlineVariant),
        colors = CardDefaults.cardColors(containerColor = background)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
                    .toggleable(value = checked, role = Role.Switch, onValueChange = onCheckedChange)
                    .padding(vertical = 10.dp)
            ) {
                Switch(checked = checked, onCheckedChange = null)
                Spacer(Modifier.width(12.dp))
                Text(checkboxLabel, style = MaterialTheme.typography.titleSmall,
                    color = if (checked) colors.onPrimaryContainer else colors.onSurface)
            }
            IconButton(onClick = onOpenDnsSettings) {
                Icon(painterResource(R.drawable.ic_ui_settings), setDnsLabel, tint = colors.primary)
            }
        }
    }
}

class AllSettingsFragment : Fragment() {

    private var dnsChecked by mutableStateOf(false)
    private var dnsCheckboxLabel by mutableStateOf("DNS (Default)")
    private var currentLangSummary by mutableStateOf("")

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        return inflater.inflate(R.layout.fragment_all_settings, container, false)
    }

    override fun onResume() {
        super.onResume()
        refreshDnsState()
        refreshLanguageSummary()
    }

    private fun refreshDnsState() {
        val ctx = context ?: return
        dnsChecked = DnsSettingsManager.isQuickDnsEnabled(ctx)
        dnsCheckboxLabel = DnsSettingsManager.getCheckboxLabel(ctx)
    }

    private fun refreshLanguageSummary() {
        val ctx = context ?: return
        val saved = com.github.vortexvpn.MyApplication.getAppLanguage(ctx)
        currentLangSummary = when {
            saved.startsWith("ar", ignoreCase = true) -> getString(R.string.language_arabic)
            saved.startsWith("en", ignoreCase = true) -> getString(R.string.language_english)
            else -> getString(R.string.language_system_default)
        }
    }

    private fun showLanguageSelectionDialog() {
        val ctx = context ?: return
        val options = arrayOf(
            getString(R.string.language_system_default),
            getString(R.string.language_arabic),
            getString(R.string.language_english)
        )
        val tags = arrayOf("", "ar", "en")
        val saved = com.github.vortexvpn.MyApplication.getAppLanguage(ctx)
        val checkedItem = when {
            saved.startsWith("ar", ignoreCase = true) -> 1
            saved.startsWith("en", ignoreCase = true) -> 2
            else -> 0
        }

        com.google.android.material.dialog.MaterialAlertDialogBuilder(ctx)
            .setTitle(R.string.app_language)
            .setSingleChoiceItems(options, checkedItem) { dialog, which ->
                dialog.dismiss()
                val chosenTag = tags.getOrElse(which) { "" }
                if (which != checkedItem) {
                    // Android / AppCompat dispatches exactly one configuration change.
                    com.github.vortexvpn.MyApplication.setAppLanguage(ctx, chosenTag)
                }
            }
            .setNegativeButton(R.string.cancel, null)
            .show()
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        val composeView = view.findViewById<ComposeView>(R.id.compose_view)
        composeView.setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnViewTreeLifecycleDestroyed)

        val deviceHwid = VortexCryptoEngine.getDeviceHwid(requireContext())
        refreshDnsState()
        refreshLanguageSummary()

        composeView.setContent {
            VortexVpnTheme {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .background(MaterialTheme.colorScheme.background)
                        .padding(16.dp),
                ) {
                    Card(
                        shape = MaterialTheme.shapes.large,
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
                        modifier = Modifier.fillMaxWidth().padding(bottom = 12.dp),
                        enabled = deviceHwid.isNotEmpty(),
                        onClick = {
                            val cm = requireContext().getSystemService(ClipboardManager::class.java)
                            cm?.setPrimaryClip(ClipData.newPlainText("Vortex Device ID", deviceHwid))
                            if (android.os.Build.VERSION.SDK_INT < 33) {
                                Toast.makeText(requireContext(), R.string.ui_device_copied, Toast.LENGTH_SHORT).show()
                            }
                        }
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 16.dp)
                        ) {
                            Column(Modifier.weight(1f)) {
                                Text(getString(R.string.ui_device_id), style = MaterialTheme.typography.titleSmall)
                                if (deviceHwid.isEmpty()) {
                                    Text(getString(R.string.share_device_id_unavailable), style = MaterialTheme.typography.bodyMedium)
                                } else {
                                    Text(deviceHwid, style = MaterialTheme.typography.bodyMedium.copy(
                                        textDirection = androidx.compose.ui.text.style.TextDirection.Ltr
                                    ), maxLines = 2, overflow = TextOverflow.Ellipsis)
                                }
                            }
                            Spacer(Modifier.width(12.dp))
                            if (deviceHwid.isNotEmpty()) {
                                Icon(painterResource(R.drawable.ic_ui_copy), getString(R.string.ui_device_copy))
                            }
                        }
                    }

                    DnsSettingsSectionCard(
                        checked = dnsChecked,
                        checkboxLabel = dnsCheckboxLabel,
                        setDnsLabel = getString(R.string.set_dns_title),
                        onCheckedChange = { enabled ->
                            val ctx = requireContext()
                            DnsSettingsManager.setQuickDnsEnabled(ctx, enabled)
                            VortexVpnService.markConfigStale(ctx)
                            refreshDnsState()
                        },
                        onOpenDnsSettings = {
                            startActivity(Intent(requireContext(), DNSActivity::class.java))
                        }
                    )

                    Text(
                        text = getString(R.string.ui_network_tools),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(top = 16.dp, start = 4.dp, end = 4.dp)
                    )

                    Card(
                        shape = MaterialTheme.shapes.large,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        ),
                        modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
                    ) {
                        Column {
                            MyListItem(R.drawable.baseline_cloud_24, getString(R.string.subscriptions)) {
                                startActivity(Intent(requireContext(), SubscriptionsActivity::class.java))
                            }

                            MyListItem(R.drawable.baseline_alt_route_24, getString(R.string.rules)) {
                                startActivity(Intent(requireContext(), RulesActivity::class.java))
                            }

                            MyListItem(R.drawable.build, getString(R.string.dns_toolbox)) {
                                startActivity(Intent(requireContext(), DNSToolboxActivity::class.java))
                            }

                            MyListItem(R.drawable.network_ping, getString(R.string.latency_test)) {
                                startActivity(Intent(requireContext(), LatencyActivity::class.java))
                            }
                        }
                    }

                    Text(
                        text = getString(R.string.preferences),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(top = 16.dp, start = 4.dp, end = 4.dp)
                    )

                    Card(
                        shape = MaterialTheme.shapes.large,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                    ) {
                        Column {
                            MyListItem(
                                R.drawable.ic_ui_language,
                                getString(R.string.app_language),
                                supportingText = currentLangSummary
                            ) {
                                showLanguageSelectionDialog()
                            }

                            MyListItem(R.drawable.ic_ui_settings, getString(R.string.preferences)) {
                                startActivity(Intent(requireContext(), PreferenceActivity::class.java))
                            }
                        }
                    }

                    Text(
                        text = getString(R.string.about),
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(top = 16.dp, start = 4.dp, end = 4.dp)
                    )

                    Card(
                        shape = MaterialTheme.shapes.large,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp, bottom = 12.dp)
                    ) {
                        Column {
                            MyListItem(
                                R.drawable.info,
                                getString(R.string.app_version),
                                supportingText = BuildConfig.VERSION_LABEL
                            )

                            MyListItem(
                                R.drawable.article,
                                getString(R.string.privacy_policy),
                            ) {
                                startActivity(Intent(requireContext(), PrivacyPolicyActivity::class.java))
                            }

                            MyListItem(
                                R.drawable.library_books,
                                getString(R.string.open_source_licenses),
                            ) {
                                startActivity(Intent(requireContext(), LicensesActivity::class.java))
                            }
                        }
                    }
                }
            }
        }
    }
}
