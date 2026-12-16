package com.github.vortexvpn.ui;

import android.app.Activity;
import android.app.DatePickerDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.inputmethod.EditorInfo;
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
import com.google.android.material.snackbar.Snackbar;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.Locale;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.service.sharing.ImportManager;
import com.github.vortexvpn.service.sharing.ImportPreview;
import com.github.vortexvpn.service.sharing.LockedProfileVault;
import com.github.vortexvpn.service.sharing.SecureTimeKeeper;
import com.github.vortexvpn.service.sharing.ProfileImportFile;
import com.github.vortexvpn.service.sharing.ProtectedShareFileProvider;
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.ShareFormatDetector;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;

/**
 * Concise, Material 3 unified UI helper for sharing profiles (Link, QR Code, .vtx, .ovpn),
 * configuring profile lock/expiration/device-binding/password options, and confirming imports.
 */
public class ShareUiHelper {

    public interface VtxExportHandler {
        void onRequestExportVtx(Proxy proxy, boolean includeCredentials);

        void onRequestExportVtxWithPolicy(
                Proxy proxy,
                boolean includeCredentials,
                VortexCryptoEngine.SecurityPolicy policy
        );
    }

    public interface OvpnExportHandler {
        void onRequestExportOvpn(Proxy proxy, boolean includeCredentials);
    }

    /**
     * Displays a 1-second (1000ms) red Snackbar informing the user that a locked profile cannot be edited.
     */
    public static void showLockedProfileSnackbar(View anchorView, Context context) {
        if (context == null) return;
        String msg = context.getString(R.string.locked_profile_edit_denied);
        View targetView = anchorView;
        if (targetView == null && context instanceof Activity) {
            targetView = ((Activity) context).findViewById(android.R.id.content);
        }
        if (targetView != null) {
            Snackbar snackbar = Snackbar.make(targetView, msg, 1000);
            snackbar.setBackgroundTint(Color.parseColor("#D32F2F"));
            snackbar.setTextColor(Color.WHITE);
            snackbar.show();
        } else {
            Toast.makeText(context, msg, Toast.LENGTH_SHORT).show();
        }
    }

    public static void showShareProfileDialog(
            Context context,
            Proxy proxy,
            VtxExportHandler vtxExportHandler,
            OvpnExportHandler ovpnExportHandler
    ) {
        if (context == null || proxy == null) return;

        if (LockedProfileVault.isLockedConfig(proxy.config)) {
            showLockedProfileSnackbar(null, context);
            return;
        }

        SecureTimeKeeper.refreshTrustedTimeAsync(context);

        int pad = dp(context, 16);
        int spacing = dp(context, 8);

        ScrollView scrollView = new ScrollView(context);
        LinearLayout container = new LinearLayout(context);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(pad, dp(context, 10), pad, pad);
        scrollView.addView(container);

        TextView subtitle = new TextView(context);
        String protoUpper = proxy.protocol != null ? proxy.protocol.toUpperCase(Locale.ROOT) : "PROXY";
        subtitle.setText(proxy.label + " (" + protoUpper + ")");
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        subtitle.setTypeface(subtitle.getTypeface(), Typeface.BOLD);
        container.addView(subtitle);

        final CheckBox includeCredentialsCheck = new CheckBox(context);
        includeCredentialsCheck.setText(R.string.share_include_credentials);
        includeCredentialsCheck.setChecked(false);
        LinearLayout.LayoutParams checkLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        checkLp.topMargin = spacing;
        includeCredentialsCheck.setLayoutParams(checkLp);
        container.addView(includeCredentialsCheck);

        // Concise Lock Configuration Toggle & Options
        final CheckBox lockConfigCheck = new CheckBox(context);
        LinearLayout.LayoutParams lockCheckLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lockCheckLp.topMargin = dp(context, 4);
        lockConfigCheck.setLayoutParams(lockCheckLp);
        lockConfigCheck.setText(R.string.share_lock_config);
        lockConfigCheck.setTypeface(lockConfigCheck.getTypeface(), Typeface.BOLD);
        container.addView(lockConfigCheck);

        final LinearLayout lockPanel = new LinearLayout(context);
        lockPanel.setOrientation(LinearLayout.VERTICAL);
        lockPanel.setPadding(dp(context, 8), dp(context, 4), dp(context, 8), dp(context, 6));
        lockPanel.setVisibility(View.GONE);
        container.addView(lockPanel);

        final EditText hwidInput = new EditText(context);
        hwidInput.setHint(R.string.share_recipient_hwid_hint);
        hwidInput.setSingleLine(true);
        hwidInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        lockPanel.addView(hwidInput);

        final EditText passwordInput = new EditText(context);
        passwordInput.setHint(R.string.share_password_hint);
        passwordInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        passwordInput.setSaveEnabled(false);
        passwordInput.setImeOptions(passwordInput.getImeOptions() | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        passwordInput.setSingleLine(true);
        passwordInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        lockPanel.addView(passwordInput);

        TextView expiryTitle = new TextView(context);
        expiryTitle.setText(R.string.share_expiry_label);
        expiryTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        expiryTitle.setTypeface(expiryTitle.getTypeface(), Typeface.BOLD);
        expiryTitle.setPadding(0, dp(context, 6), 0, 0);
        lockPanel.addView(expiryTitle);

        final RadioGroup expiryGroup = new RadioGroup(context);
        expiryGroup.setOrientation(RadioGroup.VERTICAL);
        final int ID_EXP_NONE = 2001;
        final int ID_EXP_24H = 2002;
        final int ID_EXP_7D = 2003;
        final int ID_EXP_30D = 2004;
        final int ID_EXP_CUSTOM = 2005;

        RadioButton rbExpNone = new RadioButton(context);
        rbExpNone.setId(ID_EXP_NONE);
        rbExpNone.setText(R.string.share_expiry_none);
        expiryGroup.addView(rbExpNone);

        RadioButton rbExp24h = new RadioButton(context);
        rbExp24h.setId(ID_EXP_24H);
        rbExp24h.setText(R.string.share_expiry_24h);
        expiryGroup.addView(rbExp24h);

        RadioButton rbExp7d = new RadioButton(context);
        rbExp7d.setId(ID_EXP_7D);
        rbExp7d.setText(R.string.share_expiry_7d);
        expiryGroup.addView(rbExp7d);

        RadioButton rbExp30d = new RadioButton(context);
        rbExp30d.setId(ID_EXP_30D);
        rbExp30d.setText(R.string.share_expiry_30d);
        expiryGroup.addView(rbExp30d);

        final RadioButton rbExpCustom = new RadioButton(context);
        rbExpCustom.setId(ID_EXP_CUSTOM);
        rbExpCustom.setText(R.string.share_expiry_custom_date);
        expiryGroup.addView(rbExpCustom);

        final long[] customExpiryMillis = new long[]{0L};
        rbExpCustom.setOnClickListener(v -> {
            long trustedNow = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
            Calendar cal = Calendar.getInstance();
            cal.setTimeInMillis(trustedNow);
            DatePickerDialog dpd = new DatePickerDialog(
                    context,
                    (view, year, month, dayOfMonth) -> {
                        Calendar picked = Calendar.getInstance();
                        picked.set(year, month, dayOfMonth, 23, 59, 59);
                        picked.set(Calendar.MILLISECOND, 999);
                        customExpiryMillis[0] = picked.getTimeInMillis();
                        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd", Locale.getDefault());
                        rbExpCustom.setText(context.getString(R.string.share_expiry_custom_date) + " (" + sdf.format(picked.getTime()) + ")");
                    },
                    cal.get(Calendar.YEAR),
                    cal.get(Calendar.MONTH),
                    cal.get(Calendar.DAY_OF_MONTH)
            );
            dpd.getDatePicker().setMinDate(trustedNow);
            dpd.setOnDismissListener(d -> {
                if (customExpiryMillis[0] <= 0L && expiryGroup.getCheckedRadioButtonId() == ID_EXP_CUSTOM) {
                    expiryGroup.check(ID_EXP_NONE);
                }
            });
            dpd.show();
        });

        expiryGroup.check(ID_EXP_NONE);
        lockPanel.addView(expiryGroup);

        lockConfigCheck.setOnCheckedChangeListener((buttonView, isChecked) -> {
            lockPanel.setVisibility(isChecked ? View.VISIBLE : View.GONE);
        });

        AlertDialog dialog = new MaterialAlertDialogBuilder(context)
                .setTitle(R.string.share_profile)
                .setView(scrollView)
                .setNegativeButton(R.string.cancel, null)
                .create();

        java.util.function.Supplier<VortexCryptoEngine.SecurityPolicy> buildPolicy = () -> {
            VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
            if (lockConfigCheck.isChecked()) {
                policy.encrypt = true;
                policy.lockConfigReadOnly = true;
                policy.password = passwordInput.getText() != null ? passwordInput.getText().toString() : "";
                policy.targetHwid = hwidInput.getText() != null ? hwidInput.getText().toString().trim() : "";
                int expId = expiryGroup.getCheckedRadioButtonId();
                long now = SecureTimeKeeper.getTrustedCurrentTimeMillis(context);
                if (expId == ID_EXP_24H) {
                    policy.presetDurationMillis = 24L * 3600L * 1000L;
                    policy.expiresAtMillis = now + policy.presetDurationMillis;
                } else if (expId == ID_EXP_7D) {
                    policy.presetDurationMillis = 7L * 24L * 3600L * 1000L;
                    policy.expiresAtMillis = now + policy.presetDurationMillis;
                } else if (expId == ID_EXP_30D) {
                    policy.presetDurationMillis = 30L * 24L * 3600L * 1000L;
                    policy.expiresAtMillis = now + policy.presetDurationMillis;
                } else if (expId == ID_EXP_CUSTOM) {
                    if (customExpiryMillis[0] <= now) {
                        Toast.makeText(context, R.string.share_expiry_custom_date, Toast.LENGTH_SHORT).show();
                        return null;
                    }
                    policy.expiresAtMillis = customExpiryMillis[0];
                }
            }
            if (includeCredentialsCheck.isChecked()
                    && (policy.password == null || policy.password.trim().isEmpty())) {
                lockConfigCheck.setChecked(true);
                passwordInput.requestFocus();
                Toast.makeText(context, R.string.share_set_password_for_credentials, Toast.LENGTH_LONG).show();
                return null;
            }
            return policy;
        };

        final MaterialButton btnSmartLink = createActionButton(context, context.getString(R.string.share_copy_smart_link));
        final MaterialButton btnQr = createActionButton(context, context.getString(R.string.share_show_qr_code));
        final MaterialButton btnExportVtx = vtxExportHandler != null
                ? createActionButton(context, context.getString(R.string.share_export_vtx_file))
                : null;
        final MaterialButton btnShareSheet = createActionButton(context, context.getString(R.string.share_vtx_via_apps));

        Runnable disableActions = () -> {
            btnSmartLink.setEnabled(false);
            btnQr.setEnabled(false);
            btnShareSheet.setEnabled(false);
            if (btnExportVtx != null) btnExportVtx.setEnabled(false);
        };
        Runnable enableActions = () -> {
            btnSmartLink.setEnabled(true);
            btnQr.setEnabled(true);
            btnShareSheet.setEnabled(true);
            if (btnExportVtx != null) btnExportVtx.setEnabled(true);
        };

        // 1. Copy Link
        btnSmartLink.setOnClickListener(v -> {
            VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
            if (policy == null) {
                return;
            }
            boolean inc = includeCredentialsCheck.isChecked();
            disableActions.run();
            runSmartExportAsync(context, dialog, enableActions, proxy, inc, policy, res -> {
                copyToClipboard(context, "Vortex Share Link", res.link);
                Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show();
                dialog.dismiss();
            });
        });
        container.addView(btnSmartLink);

        // 2. Show QR Code
        btnQr.setOnClickListener(v -> {
            VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
            if (policy == null) {
                return;
            }
            boolean inc = includeCredentialsCheck.isChecked();
            disableActions.run();
            runSmartExportAsync(context, dialog, enableActions, proxy, inc, policy, res -> {
                if (!res.fitsInQrCode) {
                    dialog.dismiss();
                    new MaterialAlertDialogBuilder(context)
                            .setTitle(R.string.share_show_qr_code)
                            .setMessage(context.getString(R.string.share_qr_too_large, res.encodedLength))
                            .setPositiveButton(R.string.share_export_vtx_file, (d, w) -> {
                                if (vtxExportHandler != null) {
                                    policy.encrypt = true;
                                    requestVtxExportAsync(context, null, null, vtxExportHandler, proxy, inc, policy);
                                }
                            })
                            .setNegativeButton(R.string.cancel, null)
                            .show();
                    return;
                }
                dialog.dismiss();
                showQrCodeDialog(context, proxy.label, res.link);
            });
        });
        container.addView(btnQr);

        // 3. Export as .vtx File
        if (btnExportVtx != null) {
            btnExportVtx.setOnClickListener(v -> {
                VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
                if (policy == null) {
                    return;
                }
                boolean inc = includeCredentialsCheck.isChecked();
                policy.encrypt = true;
                disableActions.run();
                requestVtxExportAsync(context, dialog, enableActions, vtxExportHandler, proxy, inc, policy);
            });
            container.addView(btnExportVtx);
        }

        // 4. Reuse Android share entry for a protected attachment (no password or label in intent).
        btnShareSheet.setOnClickListener(v -> {
            VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
            if (policy == null) {
                return;
            }
            boolean inc = includeCredentialsCheck.isChecked();
            disableActions.run();
            shareProtectedArchiveAsync(context, dialog, enableActions, proxy, inc, policy);
        });
        container.addView(btnShareSheet);

        // 5. Export as .ovpn File (for OpenVPN profiles)
        if ("openvpn".equalsIgnoreCase(proxy.protocol) && ovpnExportHandler != null) {
            MaterialButton btnExportOvpn = createActionButton(context, context.getString(R.string.share_export_ovpn_file));
            btnExportOvpn.setOnClickListener(v -> {
                if (lockConfigCheck.isChecked() || includeCredentialsCheck.isChecked()) {
                    Toast.makeText(context, R.string.share_use_vtx_for_protection, Toast.LENGTH_LONG).show();
                    return;
                }
                dialog.dismiss();
                ovpnExportHandler.onRequestExportOvpn(proxy, false);
            });
            container.addView(btnExportOvpn);
        }

        dialog.show();
    }

    private static void requestVtxExportAsync(
            Context context, AlertDialog dialog, Runnable enableActions, VtxExportHandler handler, Proxy proxy,
            boolean includeCredentials, VortexCryptoEngine.SecurityPolicy policy) {
        Context app = context.getApplicationContext();
        Handler main = new Handler(Looper.getMainLooper());
        AppDatabase.getIoExecutor().execute(() -> {
            try {
                VortexCryptoEngine.requireShareIntegrity(app);
                main.post(() -> {
                    if (!isUiContextAlive(context) || (dialog != null && !dialog.isShowing())) {
                        policy.password = "";
                        return;
                    }
                    if (dialog != null) dialog.dismiss();
                    handler.onRequestExportVtxWithPolicy(proxy, includeCredentials, policy);
                });
            } catch (ShareException failure) {
                policy.password = "";
                main.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    if (enableActions != null) enableActions.run();
                    Toast.makeText(context, shareErrorMessage(context, failure), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private static void shareProtectedArchiveAsync(
            Context context, AlertDialog dialog, Runnable enableActions, Proxy proxy,
            boolean includeCredentials, VortexCryptoEngine.SecurityPolicy policy) {
        Context app = context.getApplicationContext();
        Handler main = new Handler(Looper.getMainLooper());
        AppDatabase.getIoExecutor().execute(() -> {
            byte[] archive = null;
            try {
                if (policy.expiresAtMillis > 0L || policy.presetDurationMillis > 0L) {
                    SecureTimeKeeper.syncTrustedTimeBlocking(app, false);
                }
                archive = ShareEngine.exportProtectedVtxBytes(app, Collections.singletonList(proxy),
                        includeCredentials, policy);
                Intent send = ProtectedShareFileProvider.createSendIntent(app, archive);
                main.post(() -> {
                    if (!isUiContextAlive(context) || !dialog.isShowing()) return;
                    enableActions.run();
                    try {
                        context.startActivity(Intent.createChooser(send, context.getString(R.string.share_vtx_via_apps)));
                        dialog.dismiss();
                    } catch (RuntimeException failure) {
                        Toast.makeText(context, R.string.share_file_export_failed, Toast.LENGTH_LONG).show();
                    }
                });
            } catch (Exception failure) {
                main.post(() -> {
                    if (!isUiContextAlive(context) || !dialog.isShowing()) return;
                    enableActions.run();
                    Toast.makeText(context, shareExportFailureMessage(context, failure), Toast.LENGTH_LONG).show();
                });
            } finally {
                VortexCryptoEngine.zeroize(archive);
                policy.password = "";
            }
        });
    }

    /** Called off the main thread. Encryption completes before opening the destination stream. */
    public static void writeProtectedVtx(Context context, Uri destination, Proxy proxy,
                                         boolean includeCredentials, VortexCryptoEngine.SecurityPolicy policy)
            throws ShareException, IOException {
        byte[] archive = null;
        try {
            if (policy != null && (policy.expiresAtMillis > 0L || policy.presetDurationMillis > 0L)) {
                SecureTimeKeeper.syncTrustedTimeBlocking(context, false);
            }
            archive = ShareEngine.exportProtectedVtxBytes(context, Collections.singletonList(proxy),
                    includeCredentials, policy);
            try (OutputStream out = context.getContentResolver().openOutputStream(destination)) {
                if (out == null) throw new IOException("Destination unavailable");
                out.write(archive);
            }
        } finally {
            VortexCryptoEngine.zeroize(archive);
            if (policy != null) policy.password = "";
        }
    }

    public static CharSequence shareExportFailureMessage(Context context, Exception failure) {
        if (failure instanceof ShareException) {
            ShareException.Code code = ((ShareException) failure).getCode();
            if (code == ShareException.Code.INTEGRITY_CHECK_FAILED) {
                return context.getText(R.string.share_file_integrity_failed);
            }
            if (code == ShareException.Code.PASSWORD_REQUIRED) {
                return context.getText(R.string.share_set_password_for_credentials);
            }
        }
        return context.getText(R.string.share_file_export_failed);
    }

    private static CharSequence shareErrorMessage(Context context, ShareException failure) {
        if (failure.getCode() == ShareException.Code.INTEGRITY_CHECK_FAILED) {
            return context.getText(R.string.share_file_integrity_failed);
        }
        if (failure.getCode() == ShareException.Code.PROTECTED_FILE_REQUIRED) {
            return context.getText(R.string.share_file_protected_required);
        }
        if (failure.getCode() == ShareException.Code.PROFILE_EXPIRED
                || failure.getCode() == ShareException.Code.HWID_MISMATCH
                || failure.getCode() == ShareException.Code.INVALID_PASSWORD) {
            return failure.getMessage();
        }
        return context.getText(R.string.share_file_import_failed);
    }

    private interface SmartExportCallback {
        void onExported(ShareEngine.SmartShareLinkResult result);
    }

    private static void runSmartExportAsync(
            Context context,
            AlertDialog dialog,
            Runnable reEnableButtons,
            Proxy proxy,
            boolean includeCredentials,
            VortexCryptoEngine.SecurityPolicy policy,
            SmartExportCallback callback
    ) {
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        Handler mainHandler = new Handler(Looper.getMainLooper());
        AppDatabase.getIoExecutor().execute(() -> {
            try {
                if (policy != null && policy.isEncryptionRequired()
                        && (policy.expiresAtMillis > 0L || policy.presetDurationMillis > 0L)) {
                    SecureTimeKeeper.syncTrustedTimeBlocking(appCtx, false);
                }
                ShareEngine.SmartShareLinkResult res = ShareEngine.exportSmartLink(
                        appCtx, proxy, includeCredentials, policy
                );
                mainHandler.post(() -> {
                    if (!isUiContextAlive(context) || !dialog.isShowing()) return;
                    reEnableButtons.run();
                    callback.onExported(res);
                });
            } catch (ShareException e) {
                mainHandler.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    if (dialog.isShowing()) {
                        reEnableButtons.run();
                    }
                    Toast.makeText(context, shareExportFailureMessage(context, e), Toast.LENGTH_LONG).show();
                });
            } catch (Throwable t) {
                mainHandler.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    if (dialog.isShowing()) {
                        reEnableButtons.run();
                    }
                    Toast.makeText(context, R.string.share_file_export_failed, Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private static boolean isUiContextAlive(Context context) {
        if (context == null) return false;
        if (context instanceof Activity) {
            Activity act = (Activity) context;
            return !act.isFinishing() && !act.isDestroyed();
        }
        return true;
    }

    public static void inspectAndShowTextImport(
            Context context,
            String inputText,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        URI remote = ProfileImportFile.httpsUrl(inputText);
        if (remote != null && isUiContextAlive(context)) {
            new MaterialAlertDialogBuilder(context)
                    .setMessage(context.getString(R.string.download_profile_from_host, remote.getHost()))
                    .setPositiveButton(R.string.download, (dialog, which) ->
                            downloadProfile(context, remote, onImportCommitted, onCancelled))
                    .setNegativeButton(R.string.cancel, (dialog, which) -> {
                        if (onCancelled != null) onCancelled.run();
                    })
                    .setOnCancelListener(dialog -> { if (onCancelled != null) onCancelled.run(); })
                    .show();
            return;
        }
        inspectAndShowTextImportWithPassword(context, inputText, null, onImportCommitted, onCancelled);
    }

    private static void downloadProfile(Context context, URI url, Runnable onImported, Runnable onCancelled) {
        Handler main = new Handler(Looper.getMainLooper());
        AppDatabase.getIoExecutor().execute(() -> {
            try {
                byte[] bytes = ProfileImportFile.download(url);
                main.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    inspectAndShowFileImport(context, bytes, onImported, onCancelled);
                });
            } catch (java.io.IOException | IllegalArgumentException e) {
                main.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    Toast.makeText(context, R.string.downloading_error, Toast.LENGTH_LONG).show();
                    if (onCancelled != null) onCancelled.run();
                });
            }
        });
    }

    public static void inspectAndShowFileImport(Context context, byte[] bytes, Runnable onImported, Runnable onCancelled) {
        if (bytes.length >= 4 && bytes[0] == 0x50 && bytes[1] == 0x4b) {
            inspectAndShowArchiveImport(context, bytes, onImported, onCancelled);
        } else {
            inspectAndShowTextImportWithPassword(context, new String(bytes, StandardCharsets.UTF_8), null, onImported, onCancelled);
        }
    }

    private static void inspectAndShowTextImportWithPassword(
            Context context,
            String inputText,
            String password,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        if (!isUiContextAlive(context)) return;
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        Handler mainHandler = new Handler(Looper.getMainLooper());
        AppDatabase.getIoExecutor().execute(() -> {
            try {
                SecureTimeKeeper.syncTrustedTimeBlocking(appCtx, false);
                ImportPreview preview = ShareEngine.inspectTextAgainstDatabase(appCtx, inputText, password);
                mainHandler.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    showImportPreviewDialog(context, preview, onImportCommitted, onCancelled);
                });
            } catch (ShareException e) {
                mainHandler.post(() -> {
                    if (!isUiContextAlive(context)) return;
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
                                .setMessage(shareErrorMessage(context, e))
                                .setPositiveButton(R.string.ok, (d, w) -> {
                                    if (onCancelled != null) onCancelled.run();
                                })
                                .setOnCancelListener(d -> {
                                    if (onCancelled != null) onCancelled.run();
                                })
                                .show();
                    }
                });
            }
        });
    }

    public static void inspectAndShowArchiveImport(
            Context context,
            byte[] archiveBytes,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        inspectAndShowArchiveImportWithPassword(context, archiveBytes, null, false, onImportCommitted, onCancelled);
    }

    public static void inspectAndShowProtectedFileImport(Context context, byte[] archiveBytes) {
        inspectAndShowArchiveImportWithPassword(context, archiveBytes, null, true, null, null);
    }

    private static void inspectAndShowArchiveImportWithPassword(
            Context context,
            byte[] archiveBytes,
            String password,
            boolean protectedOnly,
            Runnable onImportCommitted,
            Runnable onCancelled
    ) {
        if (!isUiContextAlive(context)) return;
        Context appCtx = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        Handler mainHandler = new Handler(Looper.getMainLooper());
        AppDatabase.getIoExecutor().execute(() -> {
            try {
                SecureTimeKeeper.syncTrustedTimeBlocking(appCtx, false);
                ImportPreview preview = ShareEngine.inspectArchiveStreamAgainstDatabase(
                        appCtx,
                        new ByteArrayInputStream(archiveBytes),
                        password,
                        protectedOnly
                );
                mainHandler.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    showImportPreviewDialog(context, preview, onImportCommitted, onCancelled);
                });
            } catch (ShareException e) {
                mainHandler.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    if (e.getCode() == ShareException.Code.PASSWORD_REQUIRED
                            || (e.getCode() == ShareException.Code.INVALID_PASSWORD && password != null)) {
                        showPasswordPromptDialog(
                                context,
                                e.getCode() == ShareException.Code.INVALID_PASSWORD ? e.getMessage() : null,
                                enteredPassword -> inspectAndShowArchiveImportWithPassword(
                                        context, archiveBytes, enteredPassword, protectedOnly, onImportCommitted, onCancelled
                                ),
                                onCancelled
                        );
                    } else {
                        new MaterialAlertDialogBuilder(context)
                                .setTitle(R.string.error)
                                .setMessage(shareErrorMessage(context, e))
                                .setPositiveButton(R.string.ok, (d, w) -> {
                                    if (onCancelled != null) onCancelled.run();
                                })
                                .setOnCancelListener(d -> {
                                    if (onCancelled != null) onCancelled.run();
                                })
                                .show();
                    }
                });
            }
        });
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
        showPasswordPromptDialog(context, R.string.unlock_protected_profile_title,
                R.string.unlock_protected_profile_message, errorMessage, callback, onCancelled);
    }

    public static void promptForBackupPassword(Context context, java.util.function.Consumer<String> callback) {
        showPasswordPromptDialog(context, R.string.backup_password_title, R.string.backup_password_message,
                null, password -> {
                    if (password.trim().isEmpty()) {
                        Toast.makeText(context, R.string.backup_password_message, Toast.LENGTH_LONG).show();
                        return;
                    }
                    callback.accept(password);
                }, null);
    }

    private static void showPasswordPromptDialog(
            Context context, int title, int message, String errorMessage,
            PasswordCallback callback, Runnable onCancelled) {
        int pad = dp(context, 16);
        LinearLayout layout = new LinearLayout(context);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(pad, pad, pad, pad);

        TextView msgTv = new TextView(context);
        msgTv.setText(errorMessage != null
                ? errorMessage + "\n\n" + context.getString(message)
                : context.getString(message));
        msgTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        layout.addView(msgTv);

        final EditText input = new EditText(context);
        input.setHint(R.string.password_label);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setSaveEnabled(false);
        input.setImeOptions(input.getImeOptions() | EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        layout.addView(input);

        new MaterialAlertDialogBuilder(context)
                .setTitle(title)
                .setView(layout)
                .setPositiveButton(R.string.ok, (d, w) -> {
                    String pwd = input.getText() != null ? input.getText().toString() : "";
                    if (input.getText() != null) input.getText().clear();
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

        StringBuilder summary = new StringBuilder();
        summary.append(context.getString(R.string.import_summary_format, formatDisplayName(preview.detectedFormat))).append("\n");
        summary.append(context.getString(
                R.string.import_summary_counts,
                preview.getTotalProfileCount(),
                preview.newCount,
                preview.identicalDuplicateCount,
                preview.modifiedConflictCount
        ));

        if (preview.detectedFormat == ShareFormatDetector.FormatType.WIREGUARD_CONFIG) {
            summary.append("\n").append(context.getString(R.string.wireguard_interface_import_notice));
        }
        if (preview.lockedReadOnly) {
            summary.append("\n").append(context.getString(R.string.import_summary_locked));
        }
        if (preview.expiresAtMillis > 0L) {
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault());
            summary.append("\n").append(context.getString(R.string.import_summary_expires, sdf.format(new Date(preview.expiresAtMillis))));
        }

        TextView summaryTv = new TextView(context);
        summaryTv.setText(summary.toString());
        summaryTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        summaryTv.setTypeface(summaryTv.getTypeface(), Typeface.BOLD);
        container.addView(summaryTv);

        if (!preview.items.isEmpty()) {
            StringBuilder listSb = new StringBuilder();
            int maxShow = Math.min(preview.items.size(), 10);
            for (int i = 0; i < maxShow; i++) {
                ImportPreview.PreviewItem item = preview.items.get(i);
                String proto = item.incomingProxy.protocol != null
                        ? item.incomingProxy.protocol.toUpperCase(Locale.ROOT) : "";
                String statusBadge;
                if (item.conflictStatus == ImportPreview.ConflictStatus.NEW) {
                    statusBadge = context.getString(R.string.import_status_new);
                } else if (item.conflictStatus == ImportPreview.ConflictStatus.IDENTICAL_DUPLICATE) {
                    statusBadge = context.getString(R.string.import_status_duplicate);
                } else {
                    statusBadge = context.getString(R.string.import_status_conflict);
                }
                listSb.append("• ").append(item.incomingProxy.label)
                        .append(preview.lockedReadOnly ? " (" + context.getString(R.string.profile_locked_badge) + ")" : "")
                        .append(" [").append(proto).append(" - ").append(statusBadge).append("]\n");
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
                                .setMessage(shareErrorMessage(context, e))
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
        if (formatType == null) return "Vortex";
        switch (formatType) {
            case VORTEX_URL:
                return "Vortex URL";
            case STANDARD_HYSTERIA2:
                return "Hysteria 2";
            case STANDARD_WIREGUARD:
                return "WireGuard";
            case WIREGUARD_CONFIG:
                return "WireGuard (.conf)";
            case STANDARD_VLESS:
                return "VLESS";
            case STANDARD_VMESS:
                return "VMess";
            case STANDARD_TROJAN:
                return "Trojan";
            case STANDARD_SHADOWSOCKS:
                return "Shadowsocks";
            case DARKTUNNEL_URL:
                return "DarkTunnel";
            case OVPN_RAW:
                return "OpenVPN (.ovpn)";
            case VORTEX_FILE_VTX:
                return "Vortex (.vtx)";
            case MULTI_LINE_LINKS:
                return "Multi-Link";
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
