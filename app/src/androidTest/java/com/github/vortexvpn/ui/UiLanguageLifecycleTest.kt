package com.github.vortexvpn.ui

import android.Manifest
import android.app.Activity
import android.app.Application
import android.content.Intent
import android.content.res.Resources
import android.os.Build
import android.os.Bundle
import android.text.TextUtils
import android.view.View
import android.widget.EditText
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.closeSoftKeyboard
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.Espresso.pressBack
import androidx.test.espresso.action.ViewActions.click
import androidx.test.espresso.matcher.RootMatchers.isDialog
import androidx.test.espresso.matcher.ViewMatchers.withId
import androidx.test.espresso.matcher.ViewMatchers.withText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.github.vortexvpn.MyApplication
import com.github.vortexvpn.R
import com.github.vortexvpn.database.AppDatabase
import com.github.vortexvpn.ui.home.AllSettingsFragment
import com.github.vortexvpn.ui.home.MainActivity
import com.github.vortexvpn.ui.proxy.SshActivity
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.android.material.chip.Chip
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Requires an isolated debug installation; never connects a tunnel or uses a real profile. */
@RunWith(AndroidJUnit4::class)
class UiLanguageLifecycleTest {
    @get:Rule val compose = createEmptyComposeRule()

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app: Application
        get() = instrumentation.targetContext.applicationContext as Application

    @Before
    fun prepareIsolatedDebugApp() {
        check(app.packageName.endsWith(".debug")) { "Use an isolated Vortex Debug installation." }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(
                app.packageName,
                Manifest.permission.POST_NOTIFICATIONS
            )
        }
    }

    @Test
    fun languagePickerSwitchesDirectionAndKeepsSettingsOnBackAndRecreation() =
        withMain { scenario, tracker ->
            val systemLocale = Resources.getSystem().configuration.locales[0]
            selectLanguage(scenario, tracker, R.string.language_arabic, "ar", View.LAYOUT_DIRECTION_RTL)
            clickSettingsRow(scenario, R.string.preferences)
            pressBack()
            compose.waitUntil(5_000) { tracker.resumed.get() != null }
            assertSettings(scenario, "ar", View.LAYOUT_DIRECTION_RTL)

            selectLanguage(scenario, tracker, R.string.language_english, "en", View.LAYOUT_DIRECTION_LTR)
            scenario.recreate()
            assertSettings(scenario, "en", View.LAYOUT_DIRECTION_LTR)

            selectLanguage(
                scenario, tracker, R.string.language_system_default, "",
                TextUtils.getLayoutDirectionFromLocale(systemLocale), systemLocale.language
            )
        }

    @Test
    fun selectingCurrentLanguageDoesNotRecreateMainActivity() =
        withMain { scenario, tracker ->
            selectLanguage(scenario, tracker, R.string.language_english, "en", View.LAYOUT_DIRECTION_LTR)
            val original = checkNotNull(tracker.resumed.get())
            val before = tracker.created.get()
            val unexpectedCreation = CountDownLatch(1)
            tracker.creationListener.set(unexpectedCreation)
            try {
                chooseLanguage(scenario, R.string.language_english)
                assertFalse(
                    "Choosing the same locale must not recreate MainActivity",
                    unexpectedCreation.await(1, TimeUnit.SECONDS)
                )
                assertEquals(before, tracker.created.get())
                assertSame(original, tracker.resumed.get())
                assertSettings(scenario, "en", View.LAYOUT_DIRECTION_LTR)
            } finally {
                tracker.creationListener.set(null)
            }
        }

    @Test
    fun profileSearchSurvivesTabSwitchAndLocaleRecreation() =
        withMain { scenario, tracker ->
            selectLanguage(scenario, tracker, R.string.language_english, "en", View.LAYOUT_DIRECTION_LTR)
            onView(withId(R.id.proxies)).perform(click())
            compose.onNode(hasSetTextAction()).performTextInput("ui-retained-query")
            compose.onNode(hasSetTextAction()).assertTextEquals("ui-retained-query")
            closeSoftKeyboard()
            waitForSearchKeyboardToClose(scenario)

            onView(withId(R.id.settings)).perform(click())
            selectLanguage(scenario, tracker, R.string.language_arabic, "ar", View.LAYOUT_DIRECTION_RTL)
            scenario.onActivity { activity ->
                val labels = listOf(R.string.home, R.string.proxies, R.string.logs_tab, R.string.settings)
                    .map { activity.getString(it) }
                assertEquals("All Arabic tab labels must be distinct", 4, labels.distinct().size)
            }
            onView(withId(R.id.proxies)).perform(click())
            compose.onNode(hasSetTextAction()).assertTextEquals("ui-retained-query")

            // System Back from any root tab must return to Home rather than close Vortex.
            pressBack()
            scenario.onActivity { activity ->
                assertEquals(R.id.home, activity.findViewById<BottomNavigationView>(R.id.navView).selectedItemId)
                assertEquals(View.LAYOUT_DIRECTION_RTL, activity.resources.configuration.layoutDirection)
            }
            onView(withId(R.id.proxies)).perform(click())
            compose.onNode(hasSetTextAction()).assertTextEquals("ui-retained-query")
            scenario.recreate()
            compose.onNode(hasSetTextAction()).assertTextEquals("ui-retained-query")
            scenario.onActivity { activity ->
                assertEquals(R.id.proxies, activity.findViewById<BottomNavigationView>(R.id.navView).selectedItemId)
                assertEquals(activity.getString(R.string.proxies), activity.supportActionBar?.title?.toString())
                assertEquals(View.LAYOUT_DIRECTION_RTL, activity.resources.configuration.layoutDirection)
            }
        }

    @Test
    fun unsavedSshTransportDraftSurvivesRecreationAndBackDoesNotSave() {
        val label = "ui-lifecycle-" + System.nanoTime()
        val subscription = "__vortex_ui_test__"
        val intent = Intent(app, SshActivity::class.java)
            .putExtra("LABEL", label)
            .putExtra("SUBSCRIPTION", subscription)
            .putExtra("CONFIG", """{"protocol":"ssh","settings":{"hostPort":"saved.invalid:22"}}""")
        ActivityScenario.launch<SshActivity>(intent).use { scenario ->
            scenario.onActivity { activity ->
                assertEquals("saved.invalid:22", activity.editText(R.id.edit_ssh_host_port))
                activity.findViewById<Chip>(R.id.chip_payload).performClick()
                activity.findViewById<Chip>(R.id.chip_tls).performClick()
                activity.findViewById<EditText>(R.id.edit_ssh_host_port).setText("draft.invalid:2222")
                activity.findViewById<EditText>(R.id.edit_payload).setText("fixture payload")
                activity.findViewById<EditText>(R.id.edit_sni).setText("draft.invalid")
            }

            scenario.recreate()
            scenario.onActivity { activity ->
                assertEquals("draft.invalid:2222", activity.editText(R.id.edit_ssh_host_port))
                assertEquals("fixture payload", activity.editText(R.id.edit_payload))
                assertEquals("draft.invalid", activity.editText(R.id.edit_sni))
                assertTrue(activity.findViewById<Chip>(R.id.chip_payload).isChecked)
                assertTrue(activity.findViewById<Chip>(R.id.chip_tls).isChecked)
                assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.layout_payload_fields).visibility)
                assertEquals(View.VISIBLE, activity.findViewById<View>(R.id.layout_tls_fields).visibility)
            }
            // No soft keyboard was opened; this is the existing Back action, not Save.
            // The editor is a standalone activity in this test, so leaving the app is valid.
            androidx.test.espresso.Espresso.pressBackUnconditionally()
            instrumentation.waitForIdleSync()
        }
        assertNull(AppDatabase.getInstance().proxyDao().find(label, subscription))
    }

    private fun Activity.editText(id: Int) = findViewById<EditText>(id).text.toString()

    private fun withMain(block: (ActivityScenario<MainActivity>, MainLifecycle) -> Unit) {
        val tracker = MainLifecycle()
        val originalTag = MyApplication.getAppLanguage(app)
        app.registerActivityLifecycleCallbacks(tracker)
        try {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                try {
                    onView(withId(R.id.settings)).perform(click())
                    block(scenario, tracker)
                } finally {
                    instrumentation.runOnMainSync { MyApplication.setAppLanguage(app, originalTag) }
                }
            }
        } finally {
            app.unregisterActivityLifecycleCallbacks(tracker)
        }
    }

    private fun selectLanguage(
        scenario: ActivityScenario<MainActivity>,
        tracker: MainLifecycle,
        option: Int,
        tag: String,
        expectedDirection: Int,
        effectiveLanguage: String = tag
    ) {
        val before = tracker.created.get()
        chooseLanguage(scenario, option)
        compose.waitUntil(5_000) {
            val current = tracker.resumed.get() ?: return@waitUntil false
            var matches = false
            instrumentation.runOnMainSync {
                matches = current === tracker.resumed.get() &&
                    current.resources.configuration.locales[0].language == effectiveLanguage &&
                    current.resources.configuration.layoutDirection == expectedDirection &&
                    MyApplication.getAppLanguage(app) == tag
            }
            matches
        }
        assertSettings(scenario, effectiveLanguage, expectedDirection)
        assertTrue("Unexpected duplicate activity recreation", tracker.created.get() - before <= 1)
    }

    private fun chooseLanguage(scenario: ActivityScenario<MainActivity>, option: Int) {
        var optionLabel = ""
        scenario.onActivity { optionLabel = it.getString(option) }
        clickSettingsRow(scenario, R.string.app_language)
        onView(withText(optionLabel)).inRoot(isDialog()).perform(click())
    }

    private fun waitForSearchKeyboardToClose(scenario: ActivityScenario<MainActivity>) {
        var imeVisible: Boolean? = null
        try {
            compose.waitUntil(5_000) {
                scenario.onActivity { imeVisible = readImeVisibility(it) }
                imeVisible == false
            }
        } catch (failure: ComposeTimeoutException) {
            throw AssertionError("VTX_UI_DIAG stage=hide_ime ime=$imeVisible", failure)
        }
    }

    private fun readImeVisibility(activity: Activity): Boolean? =
        ViewCompat.getRootWindowInsets(activity.window.decorView)
            ?.isVisible(WindowInsetsCompat.Type.ime())

    private fun clickSettingsRow(scenario: ActivityScenario<MainActivity>, title: Int) {
        var label = ""
        scenario.onActivity { label = it.getString(title) }
        val matchingRow = hasText(label, substring = false) and hasClickAction()
        val row = when (title) {
            R.string.app_language -> "language"
            R.string.preferences -> "preferences"
            else -> "other"
        }

        var settingsSelected = false
        var settingsResumed = false
        var windowFocused = false
        var imeVisible: Boolean? = null
        var matches = -1
        fun diagnostic(stage: String) =
            "VTX_UI_DIAG row=$row stage=$stage tab=$settingsSelected " +
                "resumed=$settingsResumed focus=$windowFocused ime=$imeVisible nodes=$matches"

        try {
            // Fragment completion and IME animation can outlive the Espresso tab click.
            // Wait for the new settings surface, not a timed sleep or repeated taps.
            compose.waitUntil(5_000) {
                scenario.onActivity { activity ->
                    settingsSelected =
                        activity.findViewById<BottomNavigationView>(R.id.navView).selectedItemId == R.id.settings
                    val settings = activity.supportFragmentManager.primaryNavigationFragment as? AllSettingsFragment
                    settingsResumed = settings?.isResumed == true && settings.view?.isLaidOut == true
                    windowFocused = activity.window.decorView.hasWindowFocus()
                    imeVisible = readImeVisibility(activity)
                }
                val ready = settingsSelected && settingsResumed && windowFocused && imeVisible != true
                matches = if (ready) compose.onAllNodes(matchingRow)
                    .fetchSemanticsNodes(atLeastOneRootRequired = false).size else -1
                ready && matches == 1
            }
        } catch (failure: ComposeTimeoutException) {
            throw AssertionError(diagnostic("await_row"), failure)
        }

        val target = compose.onNode(matchingRow)
        try {
            target.performScrollTo()
        } catch (failure: AssertionError) {
            throw AssertionError(diagnostic("scroll_row"), failure)
        }
        try {
            target.performClick()
        } catch (failure: AssertionError) {
            throw AssertionError(diagnostic("tap_row"), failure)
        }
    }

    private fun assertSettings(
        scenario: ActivityScenario<MainActivity>, expectedLanguage: String, expectedDirection: Int
    ) {
        compose.waitForIdle()
        scenario.onActivity { activity ->
            assertEquals(expectedLanguage, activity.resources.configuration.locales[0].language)
            assertEquals(expectedDirection, activity.resources.configuration.layoutDirection)
            assertEquals(
                R.id.settings,
                activity.findViewById<BottomNavigationView>(R.id.navView).selectedItemId
            )
            assertTrue(
                activity.supportFragmentManager.findFragmentById(R.id.nav_host_fragment) is AllSettingsFragment
            )
            assertEquals(activity.getString(R.string.settings), activity.supportActionBar?.title?.toString())
        }
    }

    private class MainLifecycle : Application.ActivityLifecycleCallbacks {
        val resumed = AtomicReference<MainActivity?>()
        val created = AtomicInteger()
        val creationListener = AtomicReference<CountDownLatch?>()

        override fun onActivityCreated(activity: Activity, state: Bundle?) {
            if (activity is MainActivity) {
                created.incrementAndGet()
                creationListener.get()?.countDown()
            }
        }

        override fun onActivityResumed(activity: Activity) {
            if (activity is MainActivity) resumed.set(activity)
        }

        override fun onActivityPaused(activity: Activity) {
            if (activity is MainActivity) resumed.compareAndSet(activity, null)
        }

        override fun onActivityDestroyed(activity: Activity) {
            if (activity is MainActivity) resumed.compareAndSet(activity, null)
        }

        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
    }
}
