package com.github.vortexvpn.ui;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Typeface;
import android.text.InputType;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.io.ByteArrayInputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.ImportManager;
import com.github.vortexvpn.service.sharing.ImportPreview;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.ShareFormatDetector;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;

/**
 * Unified UI helper for sharing profiles (URL, QR Code, Android Sharesheet, .vtx, .ovpn),
 * configuring Vortex Shield V2 encryption/locking policies, and previewing/confirming imports.
 */
public class ShareUiHelper {

    public interface VtxExportHandler {
        void onRequestExportVtx(Proxy proxy, boolean includeCredentials);

        default void onRequestExportVtxWithPolicy(
                Proxy proxy,
                boolean includeCredentials,
                VortexCryptoEngine.SecurityPolicy policy
        ) {
            onRequestExportVtx(proxy, includeCredentials);
        }
    }

    public interface OvpnExportHandler {
        void onRequestExportOvpn(Proxy proxy, boolean includeCredentials);
    }

    public static void showShareProfileDialog(
            Context context,
            Proxy proxy,
            VtxExportHandler vtxExportHandler,
            OvpnExportHandler ovpnExportHandler
    ) {
        if (context == null || proxy == null) return;

        if (LockedProfileVault.isLockedConfig(proxy.config)) {
            new MaterialAlertDialogBuilder(context)
                    .setTitle("🔒 إعداد مقفول (Vortex Shield V2)")
                    .setMessage("هذا الإعداد محمي ومقفول للقراءة فقط من قِبل منشئ الإعداد ولا يمكن عرضه أو تعديله أو إعادة مشاركته.")
                    .setPositiveButton(R.string.ok, null)
                    .show();
            return;
        }

        int pad = dp(context, 16);
        int spacing = dp(context, 8);

        ScrollView scrollView = new ScrollView(context);
        LinearLayout container = new LinearLayout(context);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(pad, pad, pad, pad);
        scrollView.addView(container);

        TextView subtitle = new TextView(context);
        String protoUpper = proxy.protocol != null ? proxy.protocol.toUpperCase(Locale.ROOT) : "PROXY";
        boolean canStandard = ShareFormatDetector.canExportAsStandardUri(proxy);
        subtitle.setText(proxy.label + " (" + protoUpper + ")\n"
                + (canStandard
                ? "الوضع التلقائي: متوافق 100% مع الرابط القياسي ورابط Vortex"
                : "الوضع التلقائي: رابط Vortex الموحّد (يحفظ جميع إعدادات البايلود والـ TLS والـ SSH/OpenVPN دون فقدان)"));
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        container.addView(subtitle);

        final CheckBox includeCredentialsCheck = new CheckBox(context);
        includeCredentialsCheck.setText(R.string.share_include_credentials);
        includeCredentialsCheck.setChecked(true);

        boolean hasSecrets = SharePayload.hasSensitiveCredentials(proxy);
        if (hasSecrets) {
            LinearLayout.LayoutParams checkLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            checkLp.topMargin = spacing;
            includeCredentialsCheck.setLayoutParams(checkLp);
            container.addView(includeCredentialsCheck);

            TextView warningTv = new TextView(context);
            warningTv.setText(R.string.share_credentials_warning);
            warningTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            container.addView(warningTv);
        }

        // --- Vortex Shield V2 Security & Encryption Panel ---
        final CheckBox enableShieldCheck = new CheckBox(context);
        LinearLayout.LayoutParams shieldCheckLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        shieldCheckLp.topMargin = spacing;
        enableShieldCheck.setLayoutParams(shieldCheckLp);
        enableShieldCheck.setText("🛡️ تفعيل التشفير الأسطوري وقفل الإعداد (Vortex Shield V2)");
        enableShieldCheck.setTypeface(enableShieldCheck.getTypeface(), Typeface.BOLD);
        container.addView(enableShieldCheck);

        final LinearLayout shieldPanel = new LinearLayout(context);
        shieldPanel.setOrientation(LinearLayout.VERTICAL);
        shieldPanel.setPadding(dp(context, 10), dp(context, 6), dp(context, 10), dp(context, 6));
        shieldPanel.setVisibility(View.GONE);
        container.addView(shieldPanel);

        final CheckBox lockReadOnlyCheck = new CheckBox(context);
        lockReadOnlyCheck.setText("🔒 قفل الإعداد للقراءة فقط (إخفاء السيرفر والبايلود ومنع التعديل)");
        lockReadOnlyCheck.setChecked(true);
        shieldPanel.addView(lockReadOnlyCheck);

        final EditText passwordInput = new EditText(context);
        passwordInput.setHint("🔑 كلمة مرور التشفير (اختياري - AES-256-GCM)");
        passwordInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        shieldPanel.addView(passwordInput);

        final EditText hwidInput = new EditText(context);
        hwidInput.setHint("📱 قفل بمعرّف جهاز المستلم HWID (اختياري: VTX-XXXX-...)");
        hwidInput.setSingleLine(true);
        shieldPanel.addView(hwidInput);

        String myHwid = VortexCryptoEngine.getDeviceHwid(context);
        TextView myHwidTv = new TextView(context);
        myHwidTv.setText("معرّف جهازك الحالي (اضغط للنسخ): " + myHwid);
        myHwidTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        myHwidTv.setOnClickListener(v -> {
            copyToClipboard(context, "Vortex HWID", myHwid);
            Toast.makeText(context, "تم نسخ معرّف الجهاز: " + myHwid, Toast.LENGTH_SHORT).show();
        });
        shieldPanel.addView(myHwidTv);

        TextView expiryTitle = new TextView(context);
        expiryTitle.setText("⏳ صلاحية الإعداد المقفول:");
        expiryTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        expiryTitle.setPadding(0, dp(context, 6), 0, 0);
        shieldPanel.addView(expiryTitle);

        final RadioGroup expiryGroup = new RadioGroup(context);
        expiryGroup.setOrientation(RadioGroup.VERTICAL);
        final int ID_EXP_NONE = 2001;
        final int ID_EXP_24H = 2002;
        final int ID_EXP_7D = 2003;
        final int ID_EXP_30D = 2004;

        RadioButton rbExpNone = new RadioButton(context);
        rbExpNone.setId(ID_EXP_NONE);
        rbExpNone.setText("بدون تاريخ انتهاء");
        expiryGroup.addView(rbExpNone);

        RadioButton rbExp24h = new RadioButton(context);
        rbExp24h.setId(ID_EXP_24H);
        rbExp24h.setText("صالح لمدة 24 ساعة");
        expiryGroup.addView(rbExp24h);

        RadioButton rbExp7d = new RadioButton(context);
        rbExp7d.setId(ID_EXP_7D);
        rbExp7d.setText("صالح لمدة 7 أيام");
        expiryGroup.addView(rbExp7d);

        RadioButton rbExp30d = new RadioButton(context);
        rbExp30d.setId(ID_EXP_30D);
        rbExp30d.setText("صالح لمدة 30 يومًا");
        expiryGroup.addView(rbExp30d);

        expiryGroup.check(ID_EXP_NONE);
        shieldPanel.addView(expiryGroup);

        enableShieldCheck.setOnCheckedChangeListener((buttonView, isChecked) -> {
            shieldPanel.setVisibility(isChecked ? View.VISIBLE : View.GONE);
        });

        AlertDialog dialog = new MaterialAlertDialogBuilder(context)
                .setTitle(R.string.share_profile)
                .setView(scrollView)
                .setNegativeButton(R.string.cancel, null)
                .create();

        // Helper to build SecurityPolicy from current UI selections
        java.util.function.Supplier<VortexCryptoEngine.SecurityPolicy> buildPolicy = () -> {
            VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
            if (enableShieldCheck.isChecked()) {
                policy.encrypt = true;
                policy.lockConfigReadOnly = lockReadOnlyCheck.isChecked();
                policy.password = passwordInput.getText() != null ? passwordInput.getText().toString() : "";
                policy.targetHwid = hwidInput.getText() != null ? hwidInput.getText().toString().trim() : "";
                int expId = expiryGroup.getCheckedRadioButtonId();
                long now = System.currentTimeMillis();
                if (expId == ID_EXP_24H) {
                    policy.expiresAtMillis = now + 24L * 3600L * 1000L;
                } else if (expId == ID_EXP_7D) {
                    policy.expiresAtMillis = now + 7L * 24L * 3600L * 1000L;
                } else if (expId == ID_EXP_30D) {
                    policy.expiresAtMillis = now + 30L * 24L * 3600L * 1000L;
                }
            }
            return policy;
        };

        // 1. Copy Smart Link
        MaterialButton btnSmartLink = createActionButton(context, context.getString(R.string.share_copy_smart_link));
        btnSmartLink.setOnClickListener(v -> {
            try {
                boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
                VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
                ShareEngine.SmartShareLinkResult res = ShareEngine.exportSmartLink(context, proxy, inc, policy);
                copyToClipboard(context, "Vortex Share Link", res.link);
                Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show();
                dialog.dismiss();
            } catch (ShareException e) {
                Toast.makeText(context, e.getMessage(), Toast.LENGTH_LONG).show();
            }
        });
        container.addView(btnSmartLink);

        // 2. Copy Explicit Vortex Link (if standard is also possible, give explicit choice)
        if (canStandard) {
            MaterialButton btnVortexLink = createActionButton(context, context.getString(R.string.share_copy_vortex_link));
            btnVortexLink.setOnClickListener(v -> {
                try {
                    boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
                    VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
                    String url = ShareEngine.exportVortexLink(context, proxy, inc, policy).url;
                    copyToClipboard(context, "Vortex Share Link", url);
                    Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show();
                    dialog.dismiss();
                } catch (ShareException e) {
                    Toast.makeText(context, e.getMessage(), Toast.LENGTH_LONG).show();
                }
            });
            container.addView(btnVortexLink);
        }

        // 3. Show QR Code
        MaterialButton btnQr = createActionButton(context, context.getString(R.string.share_show_qr_code));
        btnQr.setOnClickListener(v -> {
            try {
                boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
                VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
                ShareEngine.SmartShareLinkResult res = ShareEngine.exportSmartLink(context, proxy, inc, policy);
                if (!res.fitsInQrCode) {
                    dialog.dismiss();
                    new MaterialAlertDialogBuilder(context)
                            .setTitle(R.string.share_show_qr_code)
                            .setMessage(context.getString(R.string.share_qr_too_large, res.encodedLength))
                            .setPositiveButton(R.string.share_export_vtx_file, (d, w) -> {
                                if (vtxExportHandler != null) {
                                    vtxExportHandler.onRequestExportVtxWithPolicy(proxy, inc, policy);
                                }
                            })
                            .setNegativeButton(R.string.cancel, null)
                            .show();
                    return;
                }
                dialog.dismiss();
                showQrCodeDialog(context, proxy.label, res.link);
            } catch (ShareException e) {
                Toast.makeText(context, e.getMessage(), Toast.LENGTH_LONG).show();
            }
        });
        container.addView(btnQr);

        // 4. Share via Android Sharesheet
        MaterialButton btnShareSheet = createActionButton(context, context.getString(R.string.share_via_apps));
        btnShareSheet.setOnClickListener(v -> {
            try {
                boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
                VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
                ShareEngine.SmartShareLinkResult res = ShareEngine.exportSmartLink(context, proxy, inc, policy);
                Intent sendIntent = new Intent(Intent.ACTION_SEND);
                sendIntent.setType("text/plain");
                sendIntent.putExtra(Intent.EXTRA_SUBJECT, proxy.label);
                sendIntent.putExtra(Intent.EXTRA_TEXT, res.link);
                context.startActivity(Intent.createChooser(sendIntent, context.getString(R.string.share_profile)));
                dialog.dismiss();
            } catch (ShareException e) {
                Toast.makeText(context, e.getMessage(), Toast.LENGTH_LONG).show();
            }
        });
        container.addView(btnShareSheet);

        // 5. Export as .vtx File
        if (vtxExportHandler != null) {
            MaterialButton btnExportVtx = createActionButton(context, context.getString(R.string.share_export_vtx_file));
            btnExportVtx.setOnClickListener(v -> {
                boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
                VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
                dialog.dismiss();
                vtxExportHandler.onRequestExportVtxWithPolicy(proxy, inc, policy);
            });
            container.addView(btnExportVtx);
        }

        // 6. Export as .ovpn File (for OpenVPN profiles)
        if ("openvpn".equalsIgnoreCase(proxy.protocol) && ovpnExportHandler != null) {
            MaterialButton btnExportOvpn = createActionButton(context, context.getString(R.string.share_export_ovpn_file));
            btnExportOvpn.setOnClickListener(v -> {
                boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
                dialog.dismiss();
                ovpnExportHandler.onRequestExportOvpn(proxy, inc);
            });
            container.addView(btnExportOvpn);
        }

        dialog.show();
    }

    /**
     * Inspects text (URL / QR / clipboard) and automatically prompts for a password if encrypted with a password.
     */
    public static void inspectAndShowTextImport(
            Context context,
            String inputText,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        inspectAndShowTextImportWithPassword(context, inputText, null, onImportCommitted, onCancelled);
    }

    private static void inspectAndShowTextImportWithPassword(
            Context context,
            String inputText,
            String password,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        try {
            ImportPreview preview = ShareEngine.inspectTextAgainstDatabase(context, inputText, password);
            showImportPreviewDialog(context, preview, onImportCommitted, onCancelled);
        } catch (ShareException e) {
            if (e.getCode() == ShareException.Code.PASSWORD_REQUIRED
                    || (e.getCode() == ShareException.Code.INVALID_PASSWORD && password != null)) {
                showPasswordPromptDialog(
                        context,
                        e.getCode() == ShareException.Code.INVALID_PASSWORD ? e.getMessage() : null,
                        enteredPassword -> inspectAndShowTextImportWithPassword(
                                context, inputText, enteredPassword, onImportCommitted, onCancelled
                        ),
                        onCancelled
                );
            } else {
                new MaterialAlertDialogBuilder(context)
                        .setTitle(R.string.error)
                        .setMessage(e.getMessage())
                        .setPositiveButton(R.string.ok, (d, w) -> {
                            if (onCancelled != null) onCancelled.run();
                        })
                        .setOnCancelListener(d -> {
                            if (onCancelled != null) onCancelled.run();
                        })
                        .show();
            }
        }
    }

    /**
     * Inspects a .vtx or .zip archive byte array and automatically prompts for a password if encrypted.
     */
    public static void inspectAndShowArchiveImport(
            Context context,
            byte[] archiveBytes,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        inspectAndShowArchiveImportWithPassword(context, archiveBytes, null, onImportCommitted, onCancelled);
    }

    private static void inspectAndShowArchiveImportWithPassword(
            Context context,
            byte[] archiveBytes,
            String password,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        try {
            ImportPreview preview = ShareEngine.inspectArchiveStreamAgainstDatabase(
                    context,
                    new ByteArrayInputStream(archiveBytes),
                    password
            );
            showImportPreviewDialog(context, preview, onImportCommitted, onCancelled);
        } catch (ShareException e) {
            if (e.getCode() == ShareException.Code.PASSWORD_REQUIRED
                    || (e.getCode() == ShareException.Code.INVALID_PASSWORD && password != null)) {
                showPasswordPromptDialog(
                        context,
                        e.getCode() == ShareException.Code.INVALID_PASSWORD ? e.getMessage() : null,
                        enteredPassword -> inspectAndShowArchiveImportWithPassword(
                                context, archiveBytes, enteredPassword, onImportCommitted, onCancelled
                        ),
                        onCancelled
                );
            } else {
                new MaterialAlertDialogBuilder(context)
                        .setTitle(R.string.error)
                        .setMessage(e.getMessage())
                        .setPositiveButton(R.string.ok, (d, w) -> {
                            if (onCancelled != null) onCancelled.run();
                        })
                        .setOnCancelListener(d -> {
                            if (onCancelled != null) onCancelled.run();
                        })
                        .show();
            }
        }
    }

    private interface PasswordCallback {
        void onPasswordEntered(String password);
    }

    private static void showPasswordPromptDialog(
            Context context,
            String errorMessage,
            PasswordCallback callback,
            Runnable onCancelled
    ) {
        int pad = dp(context, 16);
        LinearLayout layout = new LinearLayout(context);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(pad, pad, pad, pad);

        TextView msgTv = new TextView(context);
        msgTv.setText(errorMessage != null
                ? errorMessage + "\n\nيرجى إدخال كلمة المرور الصحيحة لفك تشفير Vortex Shield V2:"
                : "هذا الإعداد مشفر ومحمي بكلمة مرور (Vortex Shield V2).\nيرجى إدخال كلمة المرور للمتابعة:");
        msgTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        layout.addView(msgTv);

        final EditText input = new EditText(context);
        input.setHint("كلمة المرور");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        layout.addView(input);

        new MaterialAlertDialogBuilder(context)
                .setTitle("🔐 فك تشفير الإعداد المحمي")
                .setView(layout)
                .setPositiveButton(R.string.ok, (d, w) -> {
                    String pwd = input.getText() != null ? input.getText().toString() : "";
                    callback.onPasswordEntered(pwd);
                })
                .setNegativeButton(R.string.cancel, (d, w) -> {
                    if (onCancelled != null) onCancelled.run();
                })
                .setOnCancelListener(d -> {
                    if (onCancelled != null) onCancelled.run();
                })
                .show();
    }

    public static void showQrCodeDialog(Context context, String title, String shareLink) {
        if (context == null || TextUtils.isEmpty(shareLink)) return;
        try {
            int qrSize = dp(context, 260);
            Bitmap qrBitmap = ShareEngine.generateQrCodeBitmap(shareLink, qrSize);

            LinearLayout layout = new LinearLayout(context);
            layout.setOrientation(LinearLayout.VERTICAL);
            layout.setGravity(Gravity.CENTER_HORIZONTAL);
            int pad = dp(context, 16);
            layout.setPadding(pad, pad, pad, pad);

            ImageView imageView = new ImageView(context);
            imageView.setImageBitmap(qrBitmap);
            LinearLayout.LayoutParams imgLp = new LinearLayout.LayoutParams(qrSize, qrSize);
            imageView.setLayoutParams(imgLp);
            layout.addView(imageView);

            TextView caption = new TextView(context);
            caption.setGravity(Gravity.CENTER);
            caption.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            caption.setText(shareLink.startsWith("vortexvpn://import/v1e/")
                    ? "🛡️ رمز QR مشفر بـ Vortex Shield V2"
                    : (shareLink.startsWith("vortexvpn://")
                    ? "رمز QR بصيغة Vortex الموحّدة (شامل جميع الإعدادات)"
                    : "رمز QR قياسي متوافق"));
            LinearLayout.LayoutParams capLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            capLp.topMargin = dp(context, 8);
            caption.setLayoutParams(capLp);
            layout.addView(caption);

            new MaterialAlertDialogBuilder(context)
                    .setTitle(title != null ? title : context.getString(R.string.share_show_qr_code))
                    .setView(layout)
                    .setPositiveButton(R.string.share_copy_smart_link, (d, w) -> {
                        copyToClipboard(context, "Vortex Share Link", shareLink);
                        Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show();
                    })
                    .setNeutralButton(R.string.share_via_apps, (d, w) -> {
                        Intent sendIntent = new Intent(Intent.ACTION_SEND);
                        sendIntent.setType("text/plain");
                        sendIntent.putExtra(Intent.EXTRA_TEXT, shareLink);
                        context.startActivity(Intent.createChooser(sendIntent, title));
                    })
                    .setNegativeButton(R.string.ok, null)
                    .show();
        } catch (ShareException e) {
            Toast.makeText(context, e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    public static void showImportPreviewDialog(
            Context context,
            ImportPreview preview,
            Runnable onImportCommitted
    ) {
        showImportPreviewDialog(context, preview, onImportCommitted, null);
    }

    public static void showImportPreviewDialog(
            Context context,
            ImportPreview preview,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        if (context == null || preview == null) return;

        int pad = dp(context, 16);
        int smallSpace = dp(context, 8);

        ScrollView scrollView = new ScrollView(context);
        LinearLayout container = new LinearLayout(context);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(pad, pad, pad, pad);
        scrollView.addView(container);

        // Summary header
        StringBuilder summary = new StringBuilder();
        summary.append("صيغة البيانات: ").append(formatDisplayName(preview.detectedFormat)).append("\n");
        summary.append("إجمالي البروفايلات: ").append(preview.getTotalProfileCount())
                .append(" (جديد: ").append(preview.newCount)
                .append(" | مكرر: ").append(preview.identicalDuplicateCount)
                .append(" | متعارض بالاسم: ").append(preview.modifiedConflictCount).append(")");

        if (preview.lockedReadOnly) {
            summary.append("\n🔒 وضع الحماية: إعداد مقفول (Read-Only) محمي بـ Vortex Shield V2");
        }
        if (preview.expiresAtMillis > 0L) {
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault());
            summary.append("\n⏳ صالح حتى: ").append(sdf.format(new Date(preview.expiresAtMillis)));
        }
        if (preview.hasSubscriptions()) {
            summary.append("\nالاشتراكات المرفقة: ").append(preview.subscriptions.size());
        }
        if (preview.hasRules() || preview.hasDns()) {
            summary.append("\nيتضمن: ");
            if (preview.hasRules()) summary.append("[قواعد التوجيه] ");
            if (preview.hasDns()) summary.append("[إعدادات DNS]");
        }
        if (!preview.includesCredentials) {
            summary.append("\n⚠️ تنبيه: تم تصدير هذا الإعداد كقالب بدون كلمات مرور أو مفاتيح سرية.");
        }

        TextView summaryTv = new TextView(context);
        summaryTv.setText(summary.toString());
        summaryTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        summaryTv.setTypeface(summaryTv.getTypeface(), Typeface.BOLD);
        container.addView(summaryTv);

        // Profile list preview (up to 10 items)
        if (!preview.items.isEmpty()) {
            StringBuilder listSb = new StringBuilder();
            int maxShow = Math.min(preview.items.size(), 10);
            for (int i = 0; i < maxShow; i++) {
                ImportPreview.PreviewItem item = preview.items.get(i);
                String proto = item.incomingProxy.protocol != null
                        ? item.incomingProxy.protocol.toUpperCase(Locale.ROOT) : "";
                String statusBadge;
                if (item.conflictStatus == ImportPreview.ConflictStatus.NEW) {
                    statusBadge = "جديد";
                } else if (item.conflictStatus == ImportPreview.ConflictStatus.IDENTICAL_DUPLICATE) {
                    statusBadge = "مكرر مطابق";
                } else {
                    statusBadge = "تعارض بالاسم";
                }
                listSb.append("• ").append(item.incomingProxy.label)
                        .append(preview.lockedReadOnly ? " 🔒" : "")
                        .append(" [").append(proto).append(" - ").append(statusBadge).append("]\n");
            }
            if (preview.items.size() > maxShow) {
                listSb.append("... و ").append(preview.items.size() - maxShow).append(" إعدادات أخرى");
            }

            TextView itemsTv = new TextView(context);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.topMargin = smallSpace;
            itemsTv.setLayoutParams(lp);
            itemsTv.setText(listSb.toString().trim());
            itemsTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
            container.addView(itemsTv);
        }

        // Conflict resolution policy radio group
        final RadioGroup policyGroup = new RadioGroup(context);
        policyGroup.setOrientation(RadioGroup.VERTICAL);
        boolean isBackupKind = SharePayload.KIND_BACKUP.equalsIgnoreCase(preview.kind);

        final int ID_RENAME = 1001;
        final int ID_REPLACE = 1002;
        final int ID_SKIP = 1003;
        final int ID_REPLACE_ALL = 1004;

        if (preview.hasConflictsOrDuplicates() || isBackupKind) {
            TextView policyTitle = new TextView(context);
            LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            titleLp.topMargin = pad;
            policyTitle.setLayoutParams(titleLp);
            policyTitle.setText(R.string.import_conflict_policy_title);
            policyTitle.setTypeface(policyTitle.getTypeface(), Typeface.BOLD);
            container.addView(policyTitle);

            RadioButton rbRename = new RadioButton(context);
            rbRename.setId(ID_RENAME);
            rbRename.setText(R.string.import_policy_rename);
            policyGroup.addView(rbRename);

            RadioButton rbReplace = new RadioButton(context);
            rbReplace.setId(ID_REPLACE);
            rbReplace.setText(R.string.import_policy_replace);
            policyGroup.addView(rbReplace);

            RadioButton rbSkip = new RadioButton(context);
            rbSkip.setId(ID_SKIP);
            rbSkip.setText(R.string.import_policy_skip);
            policyGroup.addView(rbSkip);

            if (isBackupKind) {
                RadioButton rbReplaceAll = new RadioButton(context);
                rbReplaceAll.setId(ID_REPLACE_ALL);
                rbReplaceAll.setText(R.string.import_policy_replace_all);
                policyGroup.addView(rbReplaceAll);
            }

            policyGroup.check(ID_RENAME);
            container.addView(policyGroup);
        }

        // Checkbox for applying rules.json & dns.json if present
        final CheckBox applyRulesDnsCheck = new CheckBox(context);
        applyRulesDnsCheck.setText(R.string.import_apply_rules_dns);
        applyRulesDnsCheck.setChecked(true);
        if (preview.hasRules() || preview.hasDns()) {
            LinearLayout.LayoutParams checkLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            checkLp.topMargin = smallSpace;
            applyRulesDnsCheck.setLayoutParams(checkLp);
            container.addView(applyRulesDnsCheck);
        }

        new MaterialAlertDialogBuilder(context)
                .setTitle(R.string.import_preview_title)
                .setView(scrollView)
                .setPositiveButton(R.string.import_confirm_button, (d, w) -> {
                    ImportPreview.ConflictResolutionPolicy chosenPolicy =
                            ImportPreview.ConflictResolutionPolicy.ADD_AND_RENAME_CONFLICTS;
                    int checkedId = policyGroup.getCheckedRadioButtonId();
                    if (checkedId == ID_REPLACE) {
                        chosenPolicy = ImportPreview.ConflictResolutionPolicy.REPLACE_DUPLICATES;
                    } else if (checkedId == ID_SKIP) {
                        chosenPolicy = ImportPreview.ConflictResolutionPolicy.SKIP_DUPLICATES;
                    } else if (checkedId == ID_REPLACE_ALL) {
                        chosenPolicy = ImportPreview.ConflictResolutionPolicy.FULL_BACKUP_REPLACE_ALL;
                    }

                    boolean applyRulesDns = (preview.hasRules() || preview.hasDns()) && applyRulesDnsCheck.isChecked();
                    try {
                        ImportManager.ImportCommitResult res = ImportManager.commitPreviewToDatabase(
                                context,
                                preview,
                                chosenPolicy,
                                applyRulesDns
                        );
                        String msg = context.getString(
                                R.string.import_success_summary,
                                res.addedCount,
                                res.replacedCount,
                                res.skippedCount
                        );
                        Toast.makeText(context, msg, Toast.LENGTH_SHORT).show();
                        if (onImportCommitted != null) {
                            onImportCommitted.run();
                        }
                    } catch (ShareException e) {
                        new MaterialAlertDialogBuilder(context)
                                .setTitle(R.string.error)
                                .setMessage(e.getMessage())
                                .setPositiveButton(R.string.ok, (d2, w2) -> {
                                    if (onCancelled != null) onCancelled.run();
                                })
                                .show();
                    }
                })
                .setNegativeButton(R.string.cancel, (d, w) -> {
                    if (onCancelled != null) onCancelled.run();
                })
                .setOnCancelListener(d -> {
                    if (onCancelled != null) onCancelled.run();
                })
                .show();
    }

    private static MaterialButton createActionButton(Context context, String text) {
        MaterialButton button = new MaterialButton(context);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(context, 6);
        button.setLayoutParams(lp);
        button.setText(text);
        button.setAllCaps(false);
        return button;
    }

    public static void copyToClipboard(Context context, String label, String text) {
        ClipboardManager clipboard = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText(label, text));
        }
    }

    public static String sanitizeFilename(String rawLabel, String extension) {
        String clean = (rawLabel != null ? rawLabel.trim() : "vortex_profile")
                .replaceAll("[\\\\/:*?\"<>|\\s]+", "_");
        if (clean.isEmpty()) clean = "vortex_profile";
        if (!clean.toLowerCase(Locale.ROOT).endsWith(extension.toLowerCase(Locale.ROOT))) {
            clean += extension;
        }
        return clean;
    }

    private static String formatDisplayName(ShareFormatDetector.FormatType formatType) {
        if (formatType == null) return "Vortex Share";
        switch (formatType) {
            case VORTEX_URL:
                return "رابط Vortex الموحّد (v1 / v1e)";
            case STANDARD_VLESS:
                return "رابط VLESS قياسي";
            case STANDARD_VMESS:
                return "رابط VMess قياسي";
            case STANDARD_TROJAN:
                return "رابط Trojan قياسي";
            case STANDARD_SHADOWSOCKS:
                return "رابط Shadowsocks قياسي";
            case DARKTUNNEL_URL:
                return "رابط متوافق (DarkTunnel)";
            case OVPN_RAW:
                return "ملف إعدادات OpenVPN (.ovpn)";
            case VORTEX_FILE_VTX:
                return "حزمة Vortex (.vtx / .zip)";
            case MULTI_LINE_LINKS:
                return "مجموعة روابط متعددة";
            default:
                return formatType.name();
        }
    }

    private static int dp(Context context, int dp) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP,
                dp,
                context.getResources().getDisplayMetrics()
        ));
    }
}
