package com.github.vortexvpn.ui.home

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import com.github.vortexvpn.database.Proxy

class ProxiesViewModel : ViewModel() {

    var allProxies by mutableStateOf<List<Proxy>>(emptyList())
        private set

    var currentLabel by mutableStateOf("")
        private set

    var currentSub by mutableStateOf("none")
        private set

    fun setProxies(list: List<Proxy>) {
        allProxies = list.filter { p ->
            val proto = (p.protocol ?: "").lowercase()
            proto != "freedom" && proto != "blackhole" && proto != "dns"
        }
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
