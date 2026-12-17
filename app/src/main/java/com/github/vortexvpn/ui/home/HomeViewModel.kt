package com.github.vortexvpn.ui.home

import android.app.Application
import android.content.SharedPreferences
import android.util.Log
import android.util.Pair
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.github.vortexvpn.MyApplication
import com.github.vortexvpn.database.AppDatabase
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.database.Rules
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.xrayconfig.LabelSubscription
import com.github.vortexvpn.xrayconfig.Outbound
import com.github.vortexvpn.xrayconfig.ProxyChainSettings
import com.github.vortexvpn.xrayconfig.ProxyGroupSettings
import com.google.common.reflect.TypeToken
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okio.IOException

class HomeViewModel(application: Application) : AndroidViewModel(application) {

    private val TAG = "HomeViewModel"

    data class QuickStatusPopupData(
        val id: Long,
        val event: VortexVpnService.QuickPopupEvent,
        val attemptNumber: Int
    )

    var vpnState by mutableStateOf(VortexVpnService.VPNState.DISCONNECTED)
        private set

    var message by mutableStateOf("")
        private set

    var quickPopup by mutableStateOf<QuickStatusPopupData?>(null)
        private set

    private var refreshJob: Job? = null

    internal var profilesReady by mutableStateOf(false)
        private set

    internal var selectedEntry by mutableStateOf<ProfileListEntry?>(null)
        private set

    /**
     * proxy group -> (servers in proxy group, selected server)
     */
    var groups by mutableStateOf<Map<LabelSubscription, Pair<List<LabelSubscription>, LabelSubscription>>>(emptyMap())
        private set

    // currently selected proxy group
    var activeTab by mutableStateOf<LabelSubscription?>(null)
        private set

    fun updateVpnState(state: VortexVpnService.VPNState) {
        vpnState = state
        if (quickPopup?.event?.matchesState(state) != true) quickPopup = null
        if (state == VortexVpnService.VPNState.CONNECTED ||
            state == VortexVpnService.VPNState.ESTABLISHING_VPN ||
            state == VortexVpnService.VPNState.STOPPING_VPN ||
            state == VortexVpnService.VPNState.STOPPING_LIBXI
        ) message = ""
    }

    fun updateMessage(msg: String) {
        message = msg
    }

    fun triggerQuickPopup(event: VortexVpnService.QuickPopupEvent, attemptNumber: Int = 0) {
        quickPopup = QuickStatusPopupData(
            id = System.nanoTime(),
            event = event,
            attemptNumber = attemptNumber
        )
    }

    fun dismissQuickPopup(id: Long) {
        if (quickPopup?.id == id) {
            quickPopup = null
        }
    }

    fun updateActiveTab(tab: LabelSubscription?) {
        activeTab = tab
    }

    private fun resolveSelectedProxyBlocking(): Proxy? {
        val sp: SharedPreferences = MyApplication.getSecureSharedPreferences(getApplication()) ?: return null
        val selectedLabel = sp.getString("SELECTED_LABEL", "") ?: ""
        val selectedSubscription = sp.getString("SELECTED_SUBSCRIPTION", "none") ?: "none"

        if (selectedLabel.isEmpty() ||
            selectedLabel == "No Proxy (Bypass Mode)" ||
            selectedLabel == "Direct" ||
            selectedLabel == "Block"
        ) {
            if (selectedLabel.isNotEmpty()) {
                Rules.setCatchAll(sp, "", "none")
            }
            return null
        }

        val database = AppDatabase.getInstance() ?: return null
        val found = try {
            database.proxyDao().find(selectedLabel, selectedSubscription)
        } catch (_: Exception) {
            // A transient read error is not proof the profile was deleted.
            return null
        }

        val proto = (found?.protocol ?: "").lowercase()
        return if (found != null && proto != "freedom" && proto != "blackhole" && proto != "dns") {
            found
        } else {
            Rules.setCatchAll(sp, "", "none")
            null
        }
    }

    fun refreshGroups() {
        refreshJob?.cancel()
        profilesReady = false
        refreshJob = viewModelScope.launch(Dispatchers.IO) {
            val proxy = resolveSelectedProxyBlocking()
            val entry = proxy?.let { ProfileListEntry.build(getApplication(), listOf(it)).firstOrNull() }
            val map = linkedMapOf<LabelSubscription, Pair<List<LabelSubscription>, LabelSubscription>>()
            for (groupProxy in findUsedProxyGroups()) {
                val key = LabelSubscription(groupProxy.label, groupProxy.subscription)

                val gson = Gson()
                val proxyGroupSettings: Outbound<ProxyGroupSettings> =
                    gson.fromJson(groupProxy.config, object : TypeToken<Outbound<ProxyGroupSettings>>() {}.type)

                if (proxyGroupSettings.settings.selected == null && proxyGroupSettings.settings.proxies.isNotEmpty()) {
                    proxyGroupSettings.settings.selected = proxyGroupSettings.settings.proxies[0]
                }

                if (proxyGroupSettings.settings.selected != null) {
                    map[key] = Pair(proxyGroupSettings.settings.proxies, proxyGroupSettings.settings.selected)
                }
            }
            withContext(Dispatchers.Main.immediate) {
                if (selectedEntry?.profile != proxy && vpnState == VortexVpnService.VPNState.DISCONNECTED) {
                    message = ""
                }
                selectedEntry = entry
                groups = map
                activeTab = activeTab?.takeIf { it in map } ?: map.keys.firstOrNull()
                profilesReady = true
            }
        }
    }

    fun onServerSelected(group: LabelSubscription, selected: LabelSubscription) {
        viewModelScope.launch(Dispatchers.IO) {
            val db = AppDatabase.getInstance() ?: return@launch
            val proxyGroup = db.proxyDao().find(group.label, group.subscription) ?: return@launch

            val gson = GsonBuilder().setPrettyPrinting().create()
            val proxyGroupSettings: Outbound<ProxyGroupSettings> =
                gson.fromJson(proxyGroup.config, object : TypeToken<Outbound<ProxyGroupSettings>>() {}.type)

            proxyGroupSettings.settings.selected = selected

            val json = gson.toJson(proxyGroupSettings)

            db.proxyDao().updateConfig(group.label, group.subscription, json)

            VortexVpnService.markConfigStale(getApplication())

            withContext(Dispatchers.Main.immediate) {
                val current = groups[group] ?: return@withContext
                groups = groups.toMutableMap().apply {
                    put(group, Pair(current.first, selected))
                }
            }
        }
    }

    private fun findUsedProxyGroups(): ArrayList<Proxy> {
        val proxies = ArrayList<Proxy>()
        val visited = HashSet<LabelSubscription>()

        val sp: SharedPreferences? = MyApplication.getSecureSharedPreferences(getApplication())
        val selectedLabel = sp?.getString("SELECTED_LABEL", "No Proxy (Bypass Mode)") ?: "No Proxy (Bypass Mode)"
        val selectedSubscription = sp?.getString("SELECTED_SUBSCRIPTION", "none") ?: "none"
        recurseUsedProxyGroups(LabelSubscription(selectedLabel, selectedSubscription), proxies, visited)

        try {
            val rules = Rules.readRules(getApplication<Application>().filesDir)
            for (rule in rules) {
                recurseUsedProxyGroups(LabelSubscription(rule.outboundLabel, rule.outboundSubscription), proxies, visited)
            }
        } catch (e: IOException) {
            Log.wtf(TAG, "build xray config", e)
        }

        return proxies
    }

    private fun recurseUsedProxyGroups(labelSub: LabelSubscription, proxies: ArrayList<Proxy>, visited: HashSet<LabelSubscription>) {
        if (visited.contains(labelSub)) {
            return
        }
        visited.add(labelSub)

        val newProxy = AppDatabase.getInstance()?.proxyDao()?.find(labelSub.label, labelSub.subscription) ?: return

        if (newProxy.protocol == "proxy-group") {
            proxies.add(newProxy)

            val gson = Gson()
            val proxyGroupSettings: Outbound<ProxyGroupSettings> =
                gson.fromJson(newProxy.config, object : TypeToken<Outbound<ProxyGroupSettings>>() {}.type)

            for (newLabelSub in proxyGroupSettings.settings.proxies) {
                recurseUsedProxyGroups(newLabelSub, proxies, visited)
            }
        } else if (newProxy.protocol == "proxy-chain") {
            val gson = Gson()
            val proxyChainSettings: Outbound<ProxyChainSettings> =
                gson.fromJson(newProxy.config, object : TypeToken<Outbound<ProxyChainSettings>>() {}.type)

            for (newLabelSub in proxyChainSettings.settings.proxies) {
                recurseUsedProxyGroups(newLabelSub, proxies, visited)
            }
        }
    }
}

