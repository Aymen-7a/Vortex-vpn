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
import androidx.fragment.app.Fragment
import com.github.vortexvpn.R
import com.github.vortexvpn.tunnel.VortexLogManager

class LogsFragment : Fragment(), VortexLogManager.LogListener {

    private var scrollLogs: ScrollView? = null
    private var textLogs: TextView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setHasOptionsMenu(true)
    }

    override fun onCreateView(
        inflater: LayoutInflater,
        container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        return inflater.inflate(R.layout.activity_log, container, false)
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        scrollLogs = view.findViewById(R.id.scroll_logs)
        textLogs = view.findViewById(R.id.text_logs)
        renderAllLogs()
    }

    override fun onStart() {
        super.onStart()
        VortexLogManager.addListener(this)
        renderAllLogs()
    }

    override fun onStop() {
        super.onStop()
        VortexLogManager.removeListener(this)
    }

    private fun renderAllLogs() {
        val tv = textLogs ?: return
        val allText = VortexLogManager.getAllLogsAsText()
        if (allText.isEmpty()) {
            tv.setText(R.string.no_logs_yet)
        } else {
            tv.text = allText
            scrollLogs?.post { scrollLogs?.fullScroll(View.FOCUS_DOWN) }
        }
    }

    override fun onNewLog(formattedLine: String?, allLogs: MutableList<String>?) {
        renderAllLogs()
    }

    override fun onLogsCleared() {
        textLogs?.setText(R.string.no_logs_yet)
    }

    override fun onCreateOptionsMenu(menu: Menu, inflater: MenuInflater) {
        inflater.inflate(R.menu.log_activity, menu)
        super.onCreateOptionsMenu(menu, inflater)
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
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
            else -> super.onOptionsItemSelected(item)
        }
    }
}
