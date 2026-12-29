package com.github.vortexvpn.ui.home

import android.app.Application
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.URLSpan
import android.view.ContextThemeWrapper
import android.view.LayoutInflater
import android.widget.CheckBox
import android.widget.FrameLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import com.github.vortexvpn.R
import com.github.vortexvpn.ui.SafeRichText
import com.github.vortexvpn.ui.ui.theme.VortexVpnTheme
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], application = Application::class, qualifiers = "en-w360dp-h720dp-mdpi")
class ProfileBrowserTest {
    @get:Rule val ui = createAndroidComposeRule<ComponentActivity>()
    private val model = ProxiesViewModel()
    private var lastAction: ProfileAction? = null
    private var clickedId = -1L
    private var deleted = longArrayOf()
    private var backup = longArrayOf()

    private fun item(id: Long, name: String, locked: Boolean = false, owner: String = "none") =
        ProfileItem(id, name, owner, "ssh", "<b>Note</b>", locked, false)

    private fun display(entries: List<ProfileItem>, current: ProfileItem, rtl: Boolean = false) {
        model.loaded(entries, current.label, current.subscription)
        ui.setContent {
            CompositionLocalProvider(
                LocalLayoutDirection provides if (rtl) LayoutDirection.Rtl else LayoutDirection.Ltr,
                LocalDensity provides Density(LocalDensity.current.density, if (rtl) 1.4f else 1f)
            ) {
                VortexVpnTheme(darkTheme = rtl) {
                    ProfileBrowser(
                        model, { action, row -> lastAction = action; clickedId = row.id },
                        { deleted = it }, { backup = it }, {}
                    )
                }
            }
        }
        ui.waitForIdle()
    }

    private fun button(res: Int) = ui.onNodeWithContentDescription(ui.activity.getString(res))

    @Test fun opensAtLastSelectedProfileWithoutMovingItOrConfusingOwners() {
        val current = item(40, "Office", owner = "work")
        val rows = listOf(item(1, "Office")) + (2L..39L).map { item(it, "VPN $it") } + current
        display(rows, current)
        ui.onNode(hasText("Office") and isSelected()).assertIsDisplayed()
        ui.onNodeWithText("VPN 2").assertDoesNotExist()
        val currentBounds = ui.onNode(hasText("Office") and isSelected()).fetchSemanticsNode().boundsInRoot
        val previousBounds = ui.onNodeWithText("VPN 39").fetchSemanticsNode().boundsInRoot
        assertTrue(currentBounds.top <= previousBounds.top)
        ui.onNodeWithContentDescription(ui.activity.getString(R.string.profile_note_for, "Office")).performClick()
        ui.runOnIdle {
            assertEquals(40L, model.activeId)
            assertEquals(rows, model.profiles)
            assertEquals(ProfileAction.Note, lastAction)
            assertEquals(40L, clickedId)
        }
    }

    @Test fun longPressOnLockedProfileOffersOnlyDelete() {
        val locked = item(1, "Read only", true)
        display(listOf(locked), locked)
        ui.onNodeWithText(locked.label).performSemanticsAction(SemanticsActions.OnLongClick)
        for (res in listOf(R.string.edit, R.string.rename, R.string.share, R.string.profile_select)) {
            ui.onNodeWithText(ui.activity.getString(res)).assertDoesNotExist()
        }
        ui.onNodeWithText(ui.activity.getString(R.string.delete)).assertIsDisplayed().performClick()
        ui.runOnIdle {
            assertArrayEquals(longArrayOf(1), deleted)
            assertNull(lastAction)
        }
    }

    @Test fun selectAllBlocksMixedBackupsUntilLocksAreRemoved() {
        val rows = listOf(item(1, "First"), item(2, "Protected", true), item(3, "Third"))
        display(rows, rows.first())
        button(R.string.profile_select_mode).performClick()
        button(R.string.profile_select_visible).performClick()
        button(R.string.profile_backup_selected).assertIsNotEnabled()
        ui.onNodeWithText(ui.activity.getString(R.string.profile_exclude_locked)).performClick()
        button(R.string.profile_backup_selected).assertIsEnabled().performClick()
        ui.runOnIdle {
            assertArrayEquals(longArrayOf(1, 3), backup)
            assertNull(lastAction)
        }
    }

    @Test fun selectingFilteredResultsNeverDeletesNonMatchingProfiles() {
        val rows = listOf(item(1, "West"), item(2, "East A"), item(3, "East B"))
        display(rows, rows.first())
        ui.onNode(hasSetTextAction()).performTextInput("east")
        button(R.string.profile_select_mode).performClick()
        button(R.string.profile_select_visible).performClick()
        button(R.string.delete).performClick()
        ui.runOnIdle { assertArrayEquals(longArrayOf(2, 3), deleted) }
        button(R.string.profile_end_selection).performClick()
        ui.onNode(hasSetTextAction()).assertTextContains("east")
    }

    @Test
    @Config(qualifiers = "ar-rSA-ldrtl-w320dp-h640dp-mdpi")
    fun arabicCompactLayoutKeepsNoteSeparateFromSelection() {
        val first = item(1, "العمل")
        val second = item(2, "إعداد تجريبي طويل جدًّا لاختبار الشاشة الصغيرة")
        display(listOf(first, second), first, rtl = true)
        ui.onNodeWithContentDescription(ui.activity.getString(R.string.profile_note_for, second.label))
            .assertIsDisplayed().performClick()
        ui.runOnIdle {
            assertEquals(ProfileAction.Note, lastAction)
            assertEquals(2L, clickedId)
            assertEquals(1L, model.activeId)
        }
        button(R.string.profile_select_mode).performClick()
        button(R.string.profile_select_visible).assertIsDisplayed()
        button(R.string.profile_backup_selected).assertIsDisplayed()
    }

    @Test fun addSheetShowsQrNextToImportsAndOpensProtocolWithoutSecondNamePrompt() {
        var opened = ""
        ui.setContent {
            VortexVpnTheme {
                AddProfilesSheet(listOf("ssh", "openvpn", "wireguard"), {}, {}, {}, {}) { key, title ->
                    opened = "$key $title"
                }
            }
        }
        ui.onNodeWithText(ui.activity.getString(R.string.import_from_qrcode)).assertIsDisplayed()
        ui.onNodeWithText("SSH").performClick()
        ui.runOnIdle { assertEquals("ssh SSH", opened) }
    }

    @Test fun instructionsDialogShowsFormattedInertText() {
        ui.runOnIdle {
            val ctx = ContextThemeWrapper(ui.activity, R.style.Theme_VortexVPN)
            SafeRichText.show(ctx, "Office", "<b>تعليمات</b><br><span style='color:#008577'>profile</span>" +
                "<a href='https://example.invalid'>link</a><script>hidden</script>")
            val dialog = ShadowDialog.getLatestDialog()
            try {
                val text = dialog.findViewById<TextView>(android.R.id.message).text as Spanned
                assertTrue(text.toString().startsWith("تعليمات\nprofile"))
                assertFalse(text.toString().contains("hidden"))
                assertTrue(text.getSpans(0, text.length, ForegroundColorSpan::class.java).isNotEmpty())
                assertTrue(text.getSpans(0, text.length, URLSpan::class.java).isEmpty())
            } finally {
                dialog.dismiss()
            }
        }
    }

    @Test fun pickerAndBackupControlsInflateInMaterialTheme() {
        ui.runOnIdle {
            val ctx = ContextThemeWrapper(ui.activity, R.style.Theme_VortexVPN)
            val root = FrameLayout(ctx)
            val picker = LayoutInflater.from(ctx).inflate(R.layout.item_proxy_select, root, false)
            assertNotNull(picker.findViewById<android.view.View>(R.id.profile_note))
            val options = LayoutInflater.from(ctx).inflate(R.layout.profile_backup_options, root, false)
            assertTrue(options.findViewById<CheckBox>(R.id.profile_backup_credentials).isChecked)
        }
    }
}
