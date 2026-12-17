package com.github.vortexvpn.ui.home

import com.github.vortexvpn.R
import com.github.vortexvpn.service.VortexVpnService.QuickPopupEvent
import com.github.vortexvpn.service.VortexVpnService.VPNState

/**
 * Only the service can assert connectivity. A pending attempt is cancellable,
 * but it is never a successful connection. A stale UI is not a service state.
 */
internal enum class HomeAction(val label: Int) {
    WAIT(R.string.home_checking),
    CHOOSE(R.string.home_choose),
    CONNECT(R.string.home_connect),
    CANCEL(R.string.home_cancel_attempt),
    DISCONNECT(R.string.home_disconnect),
    STOPPING(R.string.home_stopping),
}

internal data class ConnectionPresentation(val title: Int, val action: HomeAction) {
    val enabled: Boolean get() = action != HomeAction.WAIT && action != HomeAction.STOPPING
}

internal fun connectionPresentation(
    state: VPNState?,
    profilesReady: Boolean,
    hasProfile: Boolean,
    expired: Boolean,
): ConnectionPresentation = when (state) {
    null -> ConnectionPresentation(R.string.home_checking, HomeAction.WAIT)
    VPNState.DISCONNECTED -> when {
        !profilesReady -> ConnectionPresentation(R.string.home_checking, HomeAction.WAIT)
        expired -> ConnectionPresentation(R.string.profile_expired_badge, HomeAction.CHOOSE)
        !hasProfile -> ConnectionPresentation(R.string.no_proxy_selected, HomeAction.CHOOSE)
        else -> ConnectionPresentation(R.string.home_disconnected, HomeAction.CONNECT)
    }
    VPNState.ESTABLISHING_VPN, VPNState.STARTING_LIBXI ->
        ConnectionPresentation(R.string.vpn_starting, HomeAction.CANCEL)
    VPNState.CONNECTED -> ConnectionPresentation(R.string.vpn_connected_status, HomeAction.DISCONNECT)
    VPNState.STOPPING_LIBXI, VPNState.STOPPING_VPN ->
        ConnectionPresentation(R.string.home_stopping, HomeAction.STOPPING)
}

internal fun QuickPopupEvent.matchesState(state: VPNState?): Boolean = when (this) {
    QuickPopupEvent.CONNECTED_SUCCESS -> state == VPNState.CONNECTED
    QuickPopupEvent.CONNECTION_FAILED_RETRYING, QuickPopupEvent.PAUSED_AIRPLANE_MODE,
    QuickPopupEvent.NETWORK_RESTORED_RESUMING -> state == VPNState.STARTING_LIBXI
}

internal fun profileProtocolTitle(protocol: String?): String = when (val key = protocol?.trim()?.lowercase()) {
    null, "" -> "VPN"
    "openvpn" -> "OpenVPN"
    "vmess" -> "VMess"
    "wireguard" -> "WireGuard"
    "trojan" -> "Trojan"
    "shadowsocks" -> "Shadowsocks"
    "hysteria" -> "Hysteria"
    else -> key.uppercase()
}
