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
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.WindowManager;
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
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Calendar;
import java.util.function.Consumer;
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
import com.github.vortexvpn.service.sharing.ShareEngine;
import com.github.vortexvpn.service.sharing.ShareException;
import com.github.vortexvpn.service.sharing.ShareFormatDetector;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.service.sharing.VortexCryptoEngine;
import com.github.vortexvpn.service.sharing.VortexLinkCodec;

/**
 * Concise, Material 3 unified UI helper for sharing profiles (Link, QR Code, .vtx, .ovpn),
 * configuring profile lock/expiration/device-binding/password options, and confirming imports.
 */
public class ShareUiHelper {

    public interface VtxExportHandler {
        void onRequestExportVtx(Proxy proxy, boolean includeCredentials);

        void onRequestExportVtxWithPolicy(Proxy proxy, boolean includeCredentials,
                                          VortexCryptoEngine.SecurityPolicy policy);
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

        boolean hasNote = proxy.note != null && !proxy.note.trim().isEmpty();
        if (hasNote) {
            TextView guidance = new TextView(context);
            guidance.setText(R.string.profile_note_export);
            guidance.setPadding(0, spacing, 0, 0);
            container.addView(guidance);
        }
        final CheckBox includeCredentialsCheck = new CheckBox(context);
        includeCredentialsCheck.setText(hasNote ? R.string.profile_backup_credentials : R.string.share_include_credentials);
        includeCredentialsCheck.setChecked(true);

        boolean hasSecrets = hasNote || SharePayload.hasSensitiveCredentials(proxy);
        if (hasSecrets) {
            LinearLayout.LayoutParams checkLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            checkLp.topMargin = spacing;
            includeCredentialsCheck.setLayoutParams(checkLp);
            container.addView(includeCredentialsCheck);
        }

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

        TextView explanation = new TextView(context);
        explanation.setText(R.string.share_lock_help);
        lockPanel.addView(explanation);
        final EditText hwidInput = new EditText(context);
        hwidInput.setSaveEnabled(false);
        hwidInput.setHint(R.string.share_recipient_hwid_hint);
        hwidInput.setSingleLine(true);
        hwidInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        lockPanel.addView(hwidInput);

        final EditText passwordInput = passwordField(context, R.string.share_password_hint);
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

        final MaterialButton btnExportOvpn = "openvpn".equalsIgnoreCase(proxy.protocol) && ovpnExportHandler != null
                ? createActionButton(context, context.getString(R.string.share_export_ovpn_file)) : null;
        lockConfigCheck.setOnCheckedChangeListener((buttonView, checked) -> {
            lockPanel.setVisibility(checked ? View.VISIBLE : View.GONE);
            if (btnExportOvpn != null) btnExportOvpn.setVisibility(checked ? View.GONE : View.VISIBLE);
            if (!checked) passwordInput.getText().clear();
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
                policy.targetHwid = hwidInput.getText() != null ? hwidInput.getText().toString().trim() : "";
                if (!policy.targetHwid.isEmpty() && !VortexCryptoEngine.validDeviceId(policy.targetHwid)) {
                    hwidInput.setError(context.getString(R.string.share_invalid_device_id));
                    hwidInput.requestFocus();
                    return null;
                }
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
                policy.takePassword(readPassword(passwordInput));
            }
            return policy;
        };

        final MaterialButton btnSmartLink = createActionButton(context, context.getString(R.string.share_copy_smart_link));
        final MaterialButton btnQr = createActionButton(context, context.getString(R.string.share_show_qr_code));
        final MaterialButton btnExportVtx = vtxExportHandler != null
                ? createActionButton(context, context.getString(R.string.share_export_vtx_file))
                : null;
        final MaterialButton btnShareSheet = createActionButton(context, context.getString(R.string.share_via_apps));

        TextView progress = new TextView(context);
        progress.setText(R.string.share_working);
        progress.setVisibility(View.GONE);
        container.addView(progress);
        Runnable disableActions = () -> {
            setInputsEnabled(container, false);
            progress.setVisibility(View.VISIBLE);
        };
        Runnable enableActions = () -> {
            setInputsEnabled(container, true);
            progress.setVisibility(View.GONE);
        };

        btnSmartLink.setOnClickListener(v -> {
            VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
            if (policy == null) return;
            boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
            disableActions.run();
            runSmartExportAsync(context, dialog, enableActions, proxy, inc, policy, vtxExportHandler, false, res -> {
                copyToClipboard(context, "Vortex Share Link", res.link);
                Toast.makeText(context, R.string.copied_to_clipboard, Toast.LENGTH_SHORT).show();
                dialog.dismiss();
            });
        });
        container.addView(btnSmartLink);

        // 2. Show QR Code
        btnQr.setOnClickListener(v -> {
            VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
            if (policy == null) return;
            boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
            disableActions.run();
            runSmartExportAsync(context, dialog, enableActions, proxy, inc, policy, vtxExportHandler, true, res -> {
                dialog.dismiss();
                showQrCodeDialog(context, proxy.label, res.link);
            });
        });
        container.addView(btnQr);

        // 3. Export as .vtx File
        if (btnExportVtx != null) {
            btnExportVtx.setOnClickListener(v -> {
                VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
                if (policy == null) return;
                boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
                dialog.dismiss();
                vtxExportHandler.onRequestExportVtxWithPolicy(proxy, inc, policy);
            });
            container.addView(btnExportVtx);
        }

        // 4. Share Link via Apps
        btnShareSheet.setOnClickListener(v -> {
            VortexCryptoEngine.SecurityPolicy policy = buildPolicy.get();
            if (policy == null) return;
            boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
            disableActions.run();
            runSmartExportAsync(context, dialog, enableActions, proxy, inc, policy, vtxExportHandler, false, res -> {
                Intent sendIntent = new Intent(Intent.ACTION_SEND);
                sendIntent.setType("text/plain");
                if (!VortexLinkCodec.isEncryptedLink(res.link)) sendIntent.putExtra(Intent.EXTRA_SUBJECT, proxy.label);
                sendIntent.putExtra(Intent.EXTRA_TEXT, res.link);
                context.startActivity(Intent.createChooser(sendIntent, context.getString(R.string.share_profile)));
                dialog.dismiss();
            });
        });
        container.addView(btnShareSheet);

        // 5. Export as .ovpn File (for OpenVPN profiles)
        if (btnExportOvpn != null) {
            btnExportOvpn.setOnClickListener(v -> {
                if (lockConfigCheck.isChecked()) return;
                boolean inc = !hasSecrets || includeCredentialsCheck.isChecked();
                dialog.dismiss();
                ovpnExportHandler.onRequestExportOvpn(proxy, inc);
            });
            container.addView(btnExportOvpn);
        }
        dialog.setOnDismissListener(d -> passwordInput.getText().clear());
        showSecure(dialog);
    }

    private static void setInputsEnabled(View view, boolean enabled) {
        view.setEnabled(enabled);
        if (view instanceof ViewGroup group) {
            for (int i = 0; i < group.getChildCount(); ++i) setInputsEnabled(group.getChildAt(i), enabled);
        }
    }

    private static void showSecure(AlertDialog dialog) {
        if (dialog.getWindow() != null) dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
    }

    private static EditText passwordField(Context context, int label) {
        EditText field = new EditText(context);
        field.setSingleLine(true);
        field.setHint(label);
        field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setSaveEnabled(false);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        field.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        return field;
    }

    private static char[] readPassword(EditText field) {
        var input = field.getText();
        char[] chars = new char[input.length()];
        input.getChars(0, chars.length, chars, 0);
        return chars;
    }

    static void requestBackupPassword(Context context, Consumer<VortexCryptoEngine.SecurityPolicy> accept) {
        LinearLayout form = new LinearLayout(context);
        form.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(context, 22);
        form.setPadding(pad, dp(context, 8), pad, pad);
        TextView hint = new TextView(context);
        hint.setText(R.string.backup_protection_hint);
        form.addView(hint);
        EditText entry = passwordField(context, R.string.password_label);
        EditText repeat = passwordField(context, R.string.backup_password_again);
        form.addView(entry);
        form.addView(repeat);
        ScrollView scroll = new ScrollView(context);
        scroll.addView(form);
        AlertDialog dialog = new MaterialAlertDialogBuilder(context)
                .setTitle(R.string.backup_use_password)
                .setView(scroll)
                .setPositiveButton(R.string.save, null)
                .setNegativeButton(R.string.cancel, null)
                .create();
        dialog.setOnDismissListener(d -> {
            entry.getText().clear();
            repeat.getText().clear();
        });
        showSecure(dialog);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (entry.length() == 0) {
                entry.setError(context.getString(R.string.backup_password_empty));
                entry.requestFocus();
                return;
            }
            char[] password = readPassword(entry);
            char[] confirm = readPassword(repeat);
            boolean match = Arrays.equals(password, confirm);
            VortexCryptoEngine.zeroize(confirm);
            if (!match) {
                VortexCryptoEngine.zeroize(password);
                repeat.setError(context.getString(R.string.backup_password_mismatch));
                repeat.requestFocus();
                return;
            }
            VortexCryptoEngine.SecurityPolicy policy = new VortexCryptoEngine.SecurityPolicy();
            policy.takePassword(password);
            dialog.dismiss();
            accept.accept(policy);
        });
    }

    public static int failureMessage(Exception error, int fallback) {
        if (!(error instanceof ShareException e)) return fallback;
        return switch (e.getCode()) {
            case PROTECTED_BUILD_UNAVAILABLE -> R.string.share_protection_unavailable;
            case PROTECTED_FORMAT_UNSUPPORTED -> R.string.share_legacy_protected;
            case DEVICE_KEY_UNAVAILABLE -> R.string.share_device_key_error;
            case INVALID_PASSWORD -> R.string.share_bad_password;
            case PROFILE_EXPIRED -> R.string.protected_profile_expired;
            case PROFILE_LOCKED -> R.string.locked_profile_edit_denied;
            case HWID_MISMATCH -> R.string.share_wrong_recipient;
            case SIZE_LIMIT_EXCEEDED, ZIP_BOMB_DETECTED -> fallback == R.string.profile_backup_failed
                    ? R.string.profile_backup_split : R.string.share_too_large;
            default -> fallback;
        };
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
            VtxExportHandler handler, boolean qr,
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
                    if (!isUiContextAlive(context) || !dialog.isShowing()) {
                        policy.close();
                        return;
                    }
                    reEnableButtons.run();
                    if ((qr && !res.fitsInQrCode) || !res.fitsInPracticalUrl) {
                        offerFile(context, dialog, proxy, includeCredentials, policy, handler,
                                qr ? context.getString(R.string.share_qr_too_large, res.encodedLength)
                                        : longLinkMessage(context, policy));
                        return;
                    }
                    policy.close();
                    callback.onExported(res);
                });
            } catch (Exception error) {
                mainHandler.post(() -> {
                    if (!isUiContextAlive(context) || !dialog.isShowing()) {
                        policy.close();
                        return;
                    }
                    reEnableButtons.run();
                    if (error instanceof ShareException ex && ex.getCode() == ShareException.Code.SIZE_LIMIT_EXCEEDED) {
                        offerFile(context, dialog, proxy, includeCredentials, policy, handler,
                                longLinkMessage(context, policy));
                        return;
                    }
                    policy.close();
                    Toast.makeText(context, failureMessage(error, R.string.profile_backup_failed), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private static String longLinkMessage(Context context, VortexCryptoEngine.SecurityPolicy policy) {
        return context.getString(policy.isEncryptionRequired()
                ? R.string.share_encrypted_long_link : R.string.share_long_link);
    }

    private static void offerFile(Context context, AlertDialog source, Proxy proxy, boolean credentials,
                                  VortexCryptoEngine.SecurityPolicy policy, VtxExportHandler handler, String message) {
        boolean encrypted = policy.isEncryptionRequired();
        if (handler == null && !encrypted) {
            policy.close();
            Toast.makeText(context, message, Toast.LENGTH_LONG).show();
            return;
        }
        boolean[] transferred = { false };
        var builder = new MaterialAlertDialogBuilder(context)
                .setMessage(message)
                .setNegativeButton(R.string.cancel, null);
        if (handler != null) {
            builder.setPositiveButton(R.string.share_export_vtx_file, (d, w) -> {
                if (!source.isShowing() || !isUiContextAlive(context)) return;
                source.dismiss();
                transferred[0] = true;
                handler.onRequestExportVtxWithPolicy(proxy, credentials, policy);
            });
        }
        if (encrypted) {
            builder.setNeutralButton(R.string.share_vtx_attachment, (d, w) -> {
                if (!source.isShowing() || !isUiContextAlive(context)) return;
                source.dismiss();
                transferred[0] = true;
                shareAttachment(context, proxy, credentials, policy);
            });
        }
        AlertDialog ask = builder.create();
        ask.setOnDismissListener(d -> { if (!transferred[0]) policy.close(); });
        showSecure(ask);
    }

    private static void shareAttachment(Context context, Proxy proxy, boolean credentials,
                                        VortexCryptoEngine.SecurityPolicy policy) {
        Context app = context.getApplicationContext();
        Handler main = new Handler(Looper.getMainLooper());
        AppDatabase.getIoExecutor().execute(() -> {
            try (policy) {
                Intent send = ProtectedShareProvider.prepare(app, proxy, credentials, policy);
                main.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    try {
                        context.startActivity(Intent.createChooser(send, context.getString(R.string.share_profile)));
                    } catch (android.content.ActivityNotFoundException | SecurityException unavailable) {
                        Toast.makeText(context, R.string.profile_backup_failed, Toast.LENGTH_LONG).show();
                    }
                });
            } catch (Exception error) {
                int message = failureMessage(error, R.string.profile_backup_failed);
                main.post(() -> {
                    if (isUiContextAlive(context)) Toast.makeText(context, message, Toast.LENGTH_LONG).show();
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
        inspect(context, inputText, null, null, onImportCommitted, onCancelled);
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
            inspect(context, new String(bytes, StandardCharsets.UTF_8), null, null, onImported, onCancelled);
        }
    }

    public static void inspectAndShowArchiveImport(Context context, byte[] archiveBytes,
                                                    Runnable onImported, Runnable onCancelled) {
        inspect(context, null, archiveBytes, null, onImported, onCancelled);
    }

    private static void inspect(Context context, String input, byte[] archive, char[] password,
                                Runnable onImported, Runnable onCancelled) {
        if (!isUiContextAlive(context)) {
            VortexCryptoEngine.zeroize(password);
            return;
        }
        Context app = context.getApplicationContext();
        Handler main = new Handler(Looper.getMainLooper());
        AppDatabase.getIoExecutor().execute(() -> {
            try {
                ImportPreview preview = ShareEngine.inspectWithPassword(app, input,
                        archive == null ? null : new ByteArrayInputStream(archive), password);
                if (preview.expiresAtMillis > 0) {
                    SecureTimeKeeper.syncTrustedTimeBlocking(app, false);
                    if (SecureTimeKeeper.isExpiredReadOnly(app, preview.expiresAtMillis, 0)) {
                        throw new ShareException(ShareException.Code.PROFILE_EXPIRED, "Profile expired.");
                    }
                }
                main.post(() -> {
                    if (isUiContextAlive(context)) showImportPreviewDialog(context, preview, onImported, onCancelled);
                });
            } catch (Exception error) {
                main.post(() -> {
                    if (!isUiContextAlive(context)) return;
                    if (error instanceof ShareException e && (e.getCode() == ShareException.Code.PASSWORD_REQUIRED
                            || e.getCode() == ShareException.Code.INVALID_PASSWORD)) {
                        showPasswordPromptDialog(context, e.getCode() == ShareException.Code.INVALID_PASSWORD,
                                entered -> inspect(context, input, archive, entered, onImported, onCancelled), onCancelled);
                    } else {
                        showImportError(context, error, onCancelled);
                    }
                });
            } finally {
                VortexCryptoEngine.zeroize(password);
            }
        });
    }

    private static void showImportError(Context context, Exception error, Runnable onCancelled) {
        if (!isUiContextAlive(context)) return;
        new MaterialAlertDialogBuilder(context)
                .setTitle(R.string.error)
                .setMessage(failureMessage(error, R.string.share_open_failed))
                .setPositiveButton(R.string.ok, (d, w) -> { if (onCancelled != null) onCancelled.run(); })
                .setOnCancelListener(d -> { if (onCancelled != null) onCancelled.run(); })
                .show();
    }

    private static void showPasswordPromptDialog(Context context, boolean retry, Consumer<char[]> callback,
                                                  Runnable onCancelled) {
        int pad = dp(context, 20);
        LinearLayout layout = new LinearLayout(context);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(pad, pad, pad, pad);
        TextView message = new TextView(context);
        message.setText(retry ? R.string.share_bad_password : R.string.unlock_protected_profile_message);
        layout.addView(message);
        EditText input = passwordField(context, R.string.password_label);
        layout.addView(input);
        AlertDialog dialog = new MaterialAlertDialogBuilder(context)
                .setTitle(R.string.unlock_protected_profile_title)
                .setView(layout)
                .setPositiveButton(R.string.ok, null)
                .setNegativeButton(R.string.cancel, (d, w) -> { if (onCancelled != null) onCancelled.run(); })
                .setOnCancelListener(d -> { if (onCancelled != null) onCancelled.run(); })
                .create();
        dialog.setOnDismissListener(d -> input.getText().clear());
        showSecure(dialog);
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            if (input.length() == 0) {
                input.setError(context.getString(R.string.backup_password_empty));
                return;
            }
            char[] chars = readPassword(input);
            dialog.dismiss();
            callback.accept(chars);
        });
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
                        String chooserTitle = VortexLinkCodec.isEncryptedLink(shareLink)
                                ? context.getString(R.string.share_profile) : title;
                        context.startActivity(Intent.createChooser(sendIntent, chooserTitle));
                    })
                    .setNegativeButton(R.string.ok, null)
                    .show();
        } catch (ShareException e) {
            Toast.makeText(context, failureMessage(e, R.string.profile_backup_failed), Toast.LENGTH_LONG).show();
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
                    var selected = chosenPolicy;
                    Context app = context.getApplicationContext();
                    Handler main = new Handler(Looper.getMainLooper());
                    AppDatabase.getIoExecutor().execute(() -> {
                        try {
                            var result = ImportManager.commitPreviewToDatabase(app, preview, selected, applyRulesDns);
                            main.post(() -> {
                                if (!isUiContextAlive(context)) return;
                                String msg = context.getString(R.string.import_success_summary,
                                        result.addedCount, result.replacedCount, result.skippedCount);
                                Toast.makeText(context, msg, Toast.LENGTH_SHORT).show();
                                if (onImportCommitted != null) onImportCommitted.run();
                            });
                        } catch (Exception error) {
                            main.post(() -> showImportError(context, error, onCancelled));
                        }
                    });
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
            ClipData clip = ClipData.newPlainText(label, text);
            android.os.PersistableBundle extras = new android.os.PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
            clipboard.setPrimaryClip(clip);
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
