package com.github.vortexvpn.ui.home

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.github.vortexvpn.R
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ConnectionNoticeTest {
    @get:Rule val compose = createComposeRule()

    @Test fun showsSeparateNoticesAndClearsTheDialogWhenTheSessionEnds() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val connected = mutableStateOf(true)
        compose.setContent {
            if (connected.value) ConnectionNoticeCard("مرحباً", "Local relay")
            else ConnectionNoticeCard("", "")
        }
        compose.onNodeWithText(context.getString(R.string.ssh_server_notice)).assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.proxy_server_notice)).assertIsDisplayed()
        compose.onNodeWithText("مرحباً").assertIsDisplayed()
        compose.onNodeWithText("Local relay").assertIsDisplayed().performClick()
        compose.onNode(isDialog()).assertIsDisplayed()
        compose.runOnIdle { connected.value = false }
        compose.onNode(isDialog()).assertDoesNotExist()
        compose.onNodeWithText("مرحباً").assertDoesNotExist()
        compose.onNodeWithText("Local relay").assertDoesNotExist()
    }
}
