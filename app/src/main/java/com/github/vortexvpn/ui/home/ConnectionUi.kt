package com.github.vortexvpn.ui.home

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.os.SystemClock
import android.view.View
import android.widget.TextView
import androidx.appcompat.content.res.AppCompatResources
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ViewModelProvider
import com.github.vortexvpn.R
import com.github.vortexvpn.service.VortexVpnService
import com.github.vortexvpn.service.VortexVpnService.QuickPopupEvent
import com.github.vortexvpn.service.VortexVpnService.VPNState
import com.google.android.material.color.MaterialColors
import com.google.android.material.snackbar.Snackbar
import com.google.android.material.R as MaterialR

/** One foreground listener for all four tabs. Binding never replays an old notification. */
class ConnectionUi(private val activity: MainActivity) : DefaultLifecycleObserver,
    ServiceConnection, VortexVpnService.VPNStateListener {
    private val model = ViewModelProvider(activity)[HomeViewModel::class.java]
    private var service: VortexVpnService.VortexVpnBinder? = null
    private var bound = false
    private var popup: Snackbar? = null
    private var lastEvent: QuickPopupEvent? = null
    private var shownAt = 0L

    override fun onStart(owner: LifecycleOwner) {
        bound = activity.bindService(
            Intent(activity, VortexVpnService::class.java), this, Context.BIND_AUTO_CREATE
        )
    }

    override fun onStop(owner: LifecycleOwner) {
        service?.removeListener(this)
        service = null
        if (bound) activity.unbindService(this)
        bound = false
        model.clearNotice()
        popup?.dismiss()
        popup = null
    }

    override fun onServiceConnected(name: ComponentName, binder: IBinder) {
        val active = binder as VortexVpnService.VortexVpnBinder
        service = active
        active.addListener(this)
        onStateChanged(active.state)
    }

    override fun onServiceDisconnected(name: ComponentName) {
        service = null
        model.updateVpnState(VPNState.DISCONNECTED)
    }

    override fun onStateChanged(status: VPNState) {
        // SSH messages are rendered exactly once, in the connection log.
        val notices = service?.connectionNotices
        val proxy = if (notices?.ssh.isNullOrEmpty()) notices?.proxy.orEmpty() else ""
        model.updateVpnState(status, proxy)
        if (status == VPNState.STOPPING_VPN) popup?.dismiss()
    }

    override fun onMessage(msg: String?) {
        model.updateMessage(msg.orEmpty())
    }

    override fun onQuickPopupEvent(event: QuickPopupEvent, attemptNumber: Int) {
        if (!bound || activity.isFinishing || activity.isDestroyed) return
        val now = SystemClock.elapsedRealtime()
        if (lastEvent == event && now - shownAt < 1_500) return
        lastEvent = event
        shownAt = now

        val (text, icon) = when (event) {
            QuickPopupEvent.CONNECTED_SUCCESS ->
                activity.getString(R.string.vpn_connected_status) to R.drawable.baseline_check_24
            QuickPopupEvent.CONNECTION_FAILED ->
                activity.getString(R.string.ui_status_failed) to R.drawable.ic_ui_alert
            QuickPopupEvent.CONNECTION_FAILED_RETRYING ->
                activity.getString(R.string.ui_status_retry, attemptNumber.coerceAtLeast(1)) to R.drawable.baseline_refresh_24
            QuickPopupEvent.PAUSED_AIRPLANE_MODE ->
                activity.getString(R.string.ui_status_wait) to R.drawable.outline_info_24
            QuickPopupEvent.NETWORK_RESTORED_RESUMING ->
                activity.getString(R.string.quick_popup_network_restored_title) to R.drawable.baseline_refresh_24
        }
        val nav = activity.findViewById<View>(R.id.navView)
        val ink = MaterialColors.getColor(nav, MaterialR.attr.colorOnPrimary)
        popup?.dismiss()
        popup = Snackbar.make(nav, text, 1_600).apply {
            setAnchorView(nav)
            setAnimationMode(Snackbar.ANIMATION_MODE_FADE)
            setBackgroundTint(MaterialColors.getColor(nav, MaterialR.attr.colorPrimary))
            setTextColor(ink)
            val label = view.findViewById<TextView>(MaterialR.id.snackbar_text)
            label.compoundDrawablePadding = (10 * activity.resources.displayMetrics.density).toInt()
            val glyph = AppCompatResources.getDrawable(activity, icon)?.mutate()?.apply { setTint(ink) }
            label.setCompoundDrawablesRelativeWithIntrinsicBounds(glyph, null, null, null)
            show()
        }
    }
}
