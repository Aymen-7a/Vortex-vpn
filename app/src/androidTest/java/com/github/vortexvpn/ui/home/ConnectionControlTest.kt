package com.github.vortexvpn.ui.home

import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.LayoutDirection
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.github.vortexvpn.R
import com.github.vortexvpn.service.VortexVpnService.VPNState
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ConnectionControlTest {
    @get:Rule val compose = createComposeRule()

    @Test fun connectionControlFollowsVerifiedStatusAndDisablesWhileStopping() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val state = mutableStateOf(VPNState.DISCONNECTED)
        val requests = mutableListOf<Boolean>()
        compose.setContent {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                VortexVpnTheme(darkTheme = true) {
                    Column { ConnectionControl(state.value, compact = false) { requests.add(it) } }
                }
            }
        }
        compose.onNodeWithContentDescription(ctx.getString(R.string.ui_connect))
            .assertIsOff().assertIsDisplayed().performClick()
        compose.onNodeWithText(ctx.getString(R.string.ui_status_off)).assertIsDisplayed()
        compose.runOnIdle { state.value = VPNState.ESTABLISHING_VPN }
        compose.onNodeWithText(ctx.getString(R.string.ui_status_connecting)).assertIsDisplayed()
        compose.onNodeWithText(ctx.getString(R.string.vpn_connected_status)).assertDoesNotExist()
        compose.runOnIdle { state.value = VPNState.CONNECTED }
        compose.onNodeWithText(ctx.getString(R.string.vpn_connected_status)).assertIsDisplayed()
        compose.onNodeWithContentDescription(ctx.getString(R.string.ui_disconnect))
            .assertIsOn().performClick()
        compose.runOnIdle { state.value = VPNState.STOPPING_VPN }
        compose.onNode(isToggleable()).assertIsNotEnabled()
        compose.onNodeWithText(ctx.getString(R.string.ui_status_stopping)).assertIsDisplayed()
        compose.runOnIdle { assertEquals(listOf(true, false), requests) }
    }
}
