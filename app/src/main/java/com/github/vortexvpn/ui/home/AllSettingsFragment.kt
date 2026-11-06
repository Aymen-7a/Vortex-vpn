package com.github.vortexvpn.ui.home

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.fragment.app.Fragment
import com.github.vortexvpn.BuildConfig
import com.github.vortexvpn.R
import com.github.vortexvpn.service.sharing.VortexCryptoEngine
import com.github.vortexvpn.ui.DNSToolboxActivity
import com.github.vortexvpn.ui.LatencyActivity
import com.github.vortexvpn.ui.LicensesActivity
import com.github.vortexvpn.ui.PreferenceActivity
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
                contentDescription = text,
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

class AllSettingsFragment : Fragment() {

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        return inflater.inflate(R.layout.fragment_all_settings, container, false)
    }

    private fun openUrl(url: String) {
        try {
            val browserIntent = Intent(Intent.ACTION_VIEW, url.toUri())
            startActivity(browserIntent)
        } catch (e: ActivityNotFoundException) {
            Log.e("SettingsFragment", "open browser", e)
        }
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        val composeView = view.findViewById<ComposeView>(R.id.compose_view)
        composeView.setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnLifecycleDestroyed(this))

        val deviceHwid = VortexCryptoEngine.getDeviceHwid(requireContext())

        composeView.setContent {
            VortexVpnTheme {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .background(MaterialTheme.colorScheme.background)
                        .padding(14.dp),
                ) {
                    // Top Device ID Card (Tap to copy)
                    Card(
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.primaryContainer
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(bottom = 14.dp),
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

                    Card(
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
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(top = 14.dp)
                    )

                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 10.dp)
                    ) {
                        Column {
                            MyListItem(R.drawable.baseline_settings_24, getString(R.string.preferences)) {
                                startActivity(Intent(requireContext(), PreferenceActivity::class.java))
                            }
                        }
                    }

                    Text(
                        text = getString(R.string.about),
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(top = 14.dp)
                    )

                    Card(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 10.dp)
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
                                openUrl("https://exclude0122.github.io/docs/privacy-policy.html")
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
