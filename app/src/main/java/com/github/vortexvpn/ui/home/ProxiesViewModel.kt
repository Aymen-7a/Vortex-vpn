package com.github.vortexvpn.ui.home

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import com.github.vortexvpn.database.Proxy
import com.github.vortexvpn.service.sharing.LockedProfileVault
import com.github.vortexvpn.service.sharing.SharePayload
import com.github.vortexvpn.service.sharing.VortexCryptoEngine

/** No credentials or outbound JSON in the composed list or saved navigation state. */
internal data class ProfileItem(
    val id: Long,
    val label: String,
    val subscription: String,
    val protocol: String,
    val note: String?,
    val locked: Boolean,
    val expired: Boolean
) {
    val category = when (protocol) {
        "proxy-group", "proxy-chain" -> "groups"
        else -> protocol
    }

    fun matches(query: String): Boolean = query.isEmpty() || label.contains(query, true) ||
        protocol.contains(query, true) || subscription.contains(query, true)

    companion object {
        /** Called on the database dispatcher, including protected status checks. */
        fun from(context: Context, proxy: Proxy): ProfileItem? {
            if (SharePayload.isInternalOutbound(proxy)) return null
            return ProfileItem(
                proxy.id, proxy.label.orEmpty(), proxy.subscription ?: "none",
                proxy.protocol.orEmpty().lowercase(), proxy.note?.takeIf { it.isNotBlank() },
                LockedProfileVault.isLockedConfig(proxy.config),
                LockedProfileVault.isExpired(context, proxy.config)
            )
        }
    }
}

internal class ProfileExport(
    val id: Long, val includeCredentials: Boolean, val policy: VortexCryptoEngine.SecurityPolicy? = null
)

class ProxiesViewModel : ViewModel() {
    // Keep an in-progress export across rotation, without writing its policy to a Bundle.
    internal var pendingExport: ProfileExport? = null
    internal var profiles by mutableStateOf<List<ProfileItem>?>(null)
        private set
    internal var activeId by mutableLongStateOf(0L)
    internal var selection by mutableStateOf<Set<Long>?>(null)
    internal var adding by mutableStateOf(false)
    internal var details by mutableStateOf<ProfileItem?>(null)

    override fun onCleared() {
        pendingExport?.policy?.close()
        pendingExport = null
        super.onCleared()
    }

    internal fun loaded(items: List<ProfileItem>, label: String, subscription: String) {
        profiles = items
        activeId = items.firstOrNull { it.label == label && it.subscription == subscription }?.id ?: 0L
        selection = selection?.let { selected ->
            items.mapNotNullTo(mutableSetOf()) { it.id.takeIf(selected::contains) }
        }?.takeIf { items.isNotEmpty() }
    }

    internal fun toggle(id: Long) {
        val ids = selection.orEmpty()
        selection = if (id in ids) ids - id else ids + id
    }

    internal fun toggleResults(visible: Set<Long>) {
        val ids = selection.orEmpty()
        selection = if (ids.containsAll(visible)) ids - visible else ids + visible
    }
}
