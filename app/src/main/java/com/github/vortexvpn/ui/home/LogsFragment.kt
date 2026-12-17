package com.github.vortexvpn.ui.home

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.core.view.doOnPreDraw
import androidx.core.view.MenuHost
import androidx.core.view.MenuProvider
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import com.github.vortexvpn.R
import com.github.vortexvpn.tunnel.VortexLogManager

class LogsFragment : Fragment(), VortexLogManager.LogListener {

    private var scrollLogs: ScrollView? = null
    private var textLogs: TextView? = null
    private var previousScrollY: Int? = null
    private var needsInitialPosition = true

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        return inflater.inflate(R.layout.activity_log, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        registerViewMenu()
        scrollLogs = view.findViewById(R.id.scroll_logs)
        textLogs = view.findViewById(R.id.text_logs)
        if (previousScrollY == null) {
            previousScrollY = savedInstanceState?.getInt("logs.scrollY", -1)?.takeIf { it >= 0 }
        }
        needsInitialPosition = true
    }

    override fun onStart() {
        super.onStart()
        VortexLogManager.addListener(this)
        renderSnapshot(VortexLogManager.getLogs())
    }

    override fun onStop() {
        VortexLogManager.removeListener(this)
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        val current = scrollLogs
        val saved = if (current != null) {
            if (current.canScrollVertically(1)) current.scrollY else null
        } else previousScrollY
        outState.putInt("logs.scrollY", saved ?: -1)
    }

    override fun onDestroyView() {
        val current = scrollLogs
        previousScrollY = if (current?.canScrollVertically(1) == true) current.scrollY else null
        scrollLogs = null
        textLogs = null
        super.onDestroyView()
    }

    private fun renderSnapshot(lines: List<String>) {
        val tv = textLogs ?: return
        val scroll = scrollLogs ?: return
        val initialPosition = if (needsInitialPosition) previousScrollY else null
        val followTail = initialPosition == null && !scroll.canScrollVertically(1)
        val rendered = if (lines.isEmpty()) getString(R.string.no_logs_yet) else lines.joinToString("\n")
        if (tv.text.toString() == rendered && !needsInitialPosition) return
        needsInitialPosition = false
        tv.text = rendered
        if (followTail || initialPosition != null) {
            scroll.doOnPreDraw {
                if (scrollLogs === scroll) scroll.scrollTo(0, initialPosition ?: tv.height)
            }
        }
    }

    override fun onNewLog(formattedLine: String?, allLogs: MutableList<String>?) {
        if (allLogs != null) renderSnapshot(allLogs)
    }

    override fun onLogsCleared() {
        renderSnapshot(emptyList())
    }

    private fun registerViewMenu() {
        val host: MenuHost = requireActivity()
        host.addMenuProvider(object : MenuProvider {
            override fun onCreateMenu(menu: Menu, menuInflater: MenuInflater) {
                menuInflater.inflate(R.menu.log_activity, menu)
            }

            override fun onMenuItemSelected(menuItem: MenuItem): Boolean =
                handleMenuSelection(menuItem)
        }, viewLifecycleOwner, Lifecycle.State.STARTED)
    }

    private fun handleMenuSelection(item: MenuItem): Boolean {
        return when (item.itemId) {
            R.id.copy_logs -> {
                val content = VortexLogManager.getAllLogsAsText()
                val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("Vortex VPN Logs", content))
                    Toast.makeText(requireContext(), R.string.logs_copied, Toast.LENGTH_SHORT).show()
                }
                true
            }
            R.id.clear_logs -> {
                VortexLogManager.clear()
                true
            }
            else -> false
        }
    }
}
