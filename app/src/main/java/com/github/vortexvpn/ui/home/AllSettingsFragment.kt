package com.github.vortexvpn.ui.home

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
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
    var m = Modifier.fillMaxWidth()
    if (onClick != null) m = m.clickable(onClick = onClick)
    ListItem(
        leadingContent = {
            Icon(
                painter = painterResource(icon),
                tint = MaterialTheme.colorScheme.primary,
                contentDescription = null,
                modifier = Modifier.size(24.dp)
            )
        },
        headlineContent = { Text(text) },
        colors = ListItemDefaults.colors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
        ),
        supportingContent = { if (supportingText != null) Text(supportingText) },
        modifier = m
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
    val toggleContainerColor by animateColorAsState(
        targetValue = if (checked) {
            MaterialTheme.colorScheme.secondaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceContainerHigh
        },
        animationSpec = tween(durationMillis = 250),
        label = "dns_toggle_bg"
    )

    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(bottom = 14.dp)
    ) {
        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(
                containerColor = toggleContainerColor
            ),
            modifier = Modifier
                .weight(1.35f)
                .heightIn(min = 52.dp)
                .toggleable(value = checked, role = Role.Checkbox, onValueChange = onCheckedChange)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Checkbox(
                    checked = checked,
                    onCheckedChange = null
                )
                AnimatedContent(
                    targetState = checkboxLabel,
                    transitionSpec = {
                        fadeIn(animationSpec = tween(200)) togetherWith fadeOut(animationSpec = tween(150))
                    },
                    label = "dns_mode_label"
                ) { targetLabel ->
                    Text(
                        text = targetLabel,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        color = if (checked) {
                            MaterialTheme.colorScheme.onSecondaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        }
                    )
                }
            }
        }

        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
            ),
            modifier = Modifier
                .weight(1f)
                .heightIn(min = 52.dp),
            onClick = onOpenDnsSettings
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.Center,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 10.dp, vertical = 8.dp)
            ) {
                Icon(
                    painter = painterResource(R.drawable.baseline_settings_24),
                    tint = MaterialTheme.colorScheme.primary,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = setDnsLabel,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold
                )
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

        androidx.appcompat.app.AlertDialog.Builder(ctx)
            .setTitle(R.string.app_language)
            .setSingleChoiceItems(options, checkedItem) { dialog, which ->
                dialog.dismiss()
                val chosenTag = tags.getOrElse(which) { "" }
                if (!chosenTag.equals(saved, ignoreCase = true)) {
                    // AppCompat applies the locale and recreates the host when needed.
                    com.github.vortexvpn.MyApplication.setAppLanguage(ctx, chosenTag)
                    refreshLanguageSummary()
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
                        .padding(14.dp),
                ) {
                    // 1. Top Device ID Card (Tap to copy)
                    Card(
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.primaryContainer
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 12.dp),
                        onClick = {
                            val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            cm?.setPrimaryClip(ClipData.newPlainText("Vortex Device ID", deviceHwid))
                            Toast.makeText(
                                requireContext(),
                                getString(R.string.device_id_copied, deviceHwid),
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 14.dp)
                        ) {
                            Icon(
                                painter = painterResource(R.drawable.baseline_vpn_key_24),
                                tint = MaterialTheme.colorScheme.onPrimaryContainer,
                                contentDescription = null,
                                modifier = Modifier.size(22.dp)
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                            Text(
                                text = getString(R.string.current_device_id_tap_to_copy, deviceHwid),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onPrimaryContainer
                            )
                        }
                    }

                    // 2. DNS Control Section (Moved from Home Screen directly below Device ID)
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

                    Card(
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        ),
                        modifier = Modifier.fillMaxWidth()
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
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                    ) {
                        Column {
                            MyListItem(
                                R.drawable.baseline_settings_24,
                                getString(R.string.app_language),
                                supportingText = currentLangSummary
                            ) {
                                showLanguageSelectionDialog()
                            }

                            MyListItem(R.drawable.baseline_settings_24, getString(R.string.preferences)) {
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
                        shape = RoundedCornerShape(16.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp, bottom = 12.dp)
                    ) {
                        Column {
                            MyListItem(
                                R.drawable.info,
                                getString(R.string.app_version),
                                supportingText = BuildConfig.VERSION_NAME + " (" + BuildConfig.VERSION_CODE + ")"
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
