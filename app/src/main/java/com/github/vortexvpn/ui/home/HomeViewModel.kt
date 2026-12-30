package com.github.vortexvpn.ui.home

import android.app.Application
import android.content.SharedPreferences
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
import com.github.vortexvpn.xrayconfig.ProxyGroupSettings
import com.google.gson.Gson
import com.google.gson.JsonParser
import com.google.gson.JsonObject
import com.google.gson.JsonParseException
import com.github.vortexvpn.service.sharing.LockedProfileVault
import kotlinx.coroutines.Job
import java.util.concurrent.Callable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okio.IOException

class HomeViewModel(application: Application) : AndroidViewModel(application) {

    private val gson = Gson()
    private var refresh: Job? = null

    var vpnState by mutableStateOf(VortexVpnService.VPNState.DISCONNECTED)
        private set

    var message by mutableStateOf("")
        private set

    var proxyNotice by mutableStateOf("")
        private set

    /**
     * Currently selected catch-all profile displayed directly below the Connect switch on Home.
     */
    var selectedProxy by mutableStateOf<Proxy?>(null)
        private set

    /**
     * proxy group -> (servers in proxy group, selected server)
     */
    var groups by mutableStateOf<Map<LabelSubscription, Pair<List<LabelSubscription>, LabelSubscription>>>(emptyMap())
        private set

    // currently selected proxy group
    var activeTab by mutableStateOf<LabelSubscription?>(null)
        private set

    fun updateVpnState(state: VortexVpnService.VPNState, notice: String = "") {
        vpnState = state
        proxyNotice = if (state == VortexVpnService.VPNState.CONNECTED) notice else ""
        if (state == VortexVpnService.VPNState.CONNECTED || state == VortexVpnService.VPNState.STOPPING_VPN) {
            message = ""
        }
    }

    fun clearNotice() { proxyNotice = "" }

    fun updateMessage(msg: String) {
        message = msg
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
            return null
        }

        // A tab refresh is read-only. In particular it must never clear a newer selection.
        val found = AppDatabase.getInstance()?.proxyDao()?.find(selectedLabel, selectedSubscription)
        return found?.takeUnless { it.protocol in setOf("freedom", "blackhole", "dns") }
    }

    fun refreshGroups() {
        refresh?.cancel()
        refresh = viewModelScope.launch {
            val (profile, available) = withContext(Dispatchers.IO) {
                val row = resolveSelectedProxyBlocking()
                row to findUsedProxyGroups(row)
            }
            selectedProxy = profile
            groups = available
            activeTab = activeTab?.takeIf { it in available } ?: available.keys.firstOrNull()
        }
    }

    fun onServerSelected(group: LabelSubscription, selected: LabelSubscription) {
        viewModelScope.launch {
            val changed = withContext(Dispatchers.IO) {
                val db = AppDatabase.getInstance() ?: return@withContext false
                db.runInTransaction(Callable {
                    val row = db.proxyDao().find(group.label, group.subscription) ?: return@Callable false
                    if (row.protocol != "proxy-group") return@Callable false
                    val (root, settings) = readableGroup(row) ?: return@Callable false
                    if (selected !in settings.proxies) return@Callable false
                    // Preserve unknown properties as well as the creator's note.
                    root.getAsJsonObject("settings").add("selected", gson.toJsonTree(selected))
                    db.proxyDao().updateConfig(group.label, group.subscription, gson.toJson(root))
                    true
                })
            }
            if (changed) VortexVpnService.markConfigStale(getApplication())
            refreshGroups()
        }
    }

    // Groups and chains both reference children via settings.proxies. A protected
    // envelope or an incomplete import cannot supply a list of selectable servers.
    private fun readableGroup(row: Proxy): kotlin.Pair<JsonObject, ProxyGroupSettings>? {
        if (row.protocol != "proxy-group" && row.protocol != "proxy-chain") return null
        if (row.config.isNullOrEmpty() || LockedProfileVault.isLockedConfig(row.config)) return null
        return try {
            val json = JsonParser.parseString(row.config).takeIf { it.isJsonObject }?.asJsonObject ?: return null
            val obj = json.get("settings")?.takeIf { it.isJsonObject } ?: return null
            val settings = gson.fromJson(obj, ProxyGroupSettings::class.java) ?: return null
            settings.proxies = settings.proxies.orEmpty().filterNotNull().filter { !it.label.isNullOrBlank() }
            json to settings
        } catch (_: JsonParseException) {
            null
        }
    }

    private fun findUsedProxyGroups(profile: Proxy?): Map<LabelSubscription, Pair<List<LabelSubscription>, LabelSubscription>> {
        val dao = AppDatabase.getInstance()?.proxyDao() ?: return emptyMap()
        val groups = linkedMapOf<LabelSubscription, Pair<List<LabelSubscription>, LabelSubscription>>()
        val pending = ArrayDeque<LabelSubscription>()
        val visited = HashSet<LabelSubscription>()
        if (profile != null) pending.add(LabelSubscription(profile.label, profile.subscription))
        try {
            for (rule in Rules.readRules(getApplication<Application>().filesDir).orEmpty().filterNotNull()) {
                if (!rule.outboundLabel.isNullOrBlank()) {
                    pending.add(LabelSubscription(rule.outboundLabel, rule.outboundSubscription))
                }
            }
        } catch (_: IOException) {
            // New installations can have a selected profile before their first rules file.
        } catch (_: JsonParseException) {
            // An unreadable rules list must not hide the selected profile.
        }
        while (pending.isNotEmpty()) {
            val key = pending.removeFirst()
            if (!visited.add(key)) continue
            val row = dao.find(key.label, key.subscription) ?: continue
            val (_, settings) = readableGroup(row) ?: continue
            val children = settings.proxies
            if (children.isEmpty()) continue
            if (row.protocol == "proxy-group") {
                val active = settings.selected?.takeIf { it in children } ?: children.first()
                groups[key] = Pair(children, active)
            }
            for (child in children.asReversed()) pending.addFirst(child)
        }
        return groups
    }
}
