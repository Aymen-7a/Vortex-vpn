package com.github.vortexvpn.ui.home

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import android.content.Context
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.service.sharing.LockedProfileVault

internal data class ProfileListEntry(
    val profile: Proxy,
    val protocol: String,
    val subscription: String,
    val labelForSearch: String,
    val subscriptionForSearch: String,
    val locked: Boolean,
    val expired: Boolean,
) {
    companion object {
        fun build(context: Context, profiles: List<Proxy>): List<ProfileListEntry> =
            profiles.mapNotNull { proxy ->
                val protocol = (proxy.protocol ?: "").lowercase()
                if (protocol == "freedom" || protocol == "blackhole" || protocol == "dns") {
                    return@mapNotNull null
                }
                val subscription = proxy.subscription ?: "none"
                ProfileListEntry(
                    proxy,
                    protocol,
                    subscription,
                    (proxy.label ?: "").lowercase(),
                    subscription.lowercase(),
                    LockedProfileVault.isLockedConfig(proxy.config),
                    LockedProfileVault.isExpired(context, proxy.config),
                )
            }
    }
}

class ProxiesViewModel : ViewModel() {

    internal var allProxies by mutableStateOf<List<ProfileListEntry>>(emptyList())
        private set

    var currentLabel by mutableStateOf("")
        private set

    var currentSub by mutableStateOf("none")
        private set

    internal fun setProxies(list: List<ProfileListEntry>) {
        allProxies = list
    }

    fun setSelection(label: String, sub: String) {
        if (label == "No Proxy (Bypass Mode)" || label == "Direct" || label == "Block") {
            currentLabel = ""
            currentSub = "none"
        } else {
            currentLabel = label
            currentSub = sub
        }
    }
}
