package com.github.vortexvpn.ui.proxy;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AutoCompleteTextView;

import androidx.annotation.NonNull;
import androidx.appcompat.widget.AppCompatTextView;
import androidx.recyclerview.widget.RecyclerView;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.function.BiConsumer;

import com.github.vortexvpn.R;
import com.github.vortexvpn.ui.NonFilterableArrayAdapter;

public class ProxyEditTextAdapter extends RecyclerView.Adapter<RecyclerView.ViewHolder> implements IProxyEditor {

    private final static String TAG = "ProxyEditTextAdapter";

    static final List<String> TLS_ALPN_PRESETS = List.of(
            "h3", "h2", "http/1.1", "h3,h2,http/1.1", "h3,h2", "h2,http/1.1");

    private final ArrayList<Input> inputs;
    private final HashMap<String, List<Input>> networkDrafts = new HashMap<>();
    private String visibleNetwork = "tcp";
    private BiConsumer<String, String> onInputChanged;

    public ProxyEditTextAdapter() {
        inputs = new ArrayList<>();
    }

    @Override
    public void setOnInputChangedListener(BiConsumer<String, String> onInputChanged) {
        this.onInputChanged = onInputChanged;
    }

    @Override
    public int getItemViewType(int position) {
        if (inputs.get(position) instanceof ButtonInput) return 2;
        if (inputs.get(position) instanceof SelectInput) return 0;
        if (inputs.get(position) instanceof TextInputGen) return 4;
        if (inputs.get(position) instanceof TextInput) return 1;
        if (inputs.get(position) instanceof TitleInput) return 3;
        if (inputs.get(position) instanceof TextAreaInput) return 5;
        throw new IllegalArgumentException("unexpected view type at position " + position);
    }

    @Override
    public void addInput(Input input) {
        boolean found = false;
        for (int i = 0; i < inputs.size(); i++) {
            if (inputs.get(i).key.equals(input.key)) {
                found = true;
                break;
            }
        }
        if (!found) {
            int size = this.inputs.size();
            inputs.add(input);
            this.notifyItemInserted(size);
        }
        if (onInputChanged != null) {
            if (input instanceof SelectInput) {
                onInputChanged.accept(input.key, ((SelectInput) input).value);
            }
        }
    }

    @Override
    public void addInputAfter(String key, Input input) {
        for (int i = 0; i < inputs.size(); i++) {
            if (inputs.get(i).key.equals(key)) {
                inputs.add(i + 1, input);
                this.notifyItemInserted(i + 1);

                if (onInputChanged != null) {
                    if (input instanceof SelectInput) {
                        onInputChanged.accept(input.key, ((SelectInput) input).value);
                    }
                }
                break;
            }
            if (inputs.get(i).key.equals(input.key)) {
                break;
            }
        }
    }

    @Override
    public void addInput(String key, String label) {
        this.addInput(new TextInput(key, label, ""));
    }

    public void addTextAreaInput(String key, String label, String helperText) {
        this.addInput(new TextAreaInput(key, label, ""));
    }

    @Override
    public void addGroupTitle(String key, String label) {
        this.addInput(new TitleInput(key, label));
    }

    @Override
    public void addGroupTitleAfter(String after, String key, String label) {
        this.addInputAfter(after, new TitleInput(key, label));
    }

    @Override
    public void addInput(String key, String label, String defaultValue) {
        this.addInput(new TextInput(key, label, "", defaultValue));
    }

    @Override
    public void addInput(String key, String label, String defaultValue, String helperText) {
        this.addInput(new TextInput(key, label, "", defaultValue));
    }

    @Override
    public void addInput(String key, String label, List<String> selections) {
        this.addInput(new SelectInput(key, label, "", selections));
    }

    @Override
    public void addInputAfter(String after, String key, String label) {
        this.addInputAfter(after, new TextInput(key, label, ""));
    }

    @Override
    public void addInputAfter(String after, String key, String label, Runnable onClick) {
        this.addInputAfter(after, new ButtonInput(key, label, "", onClick));
    }

    @Override
    public void addInputAfter(String after, String key, String label, String defaultValue) {
        this.addInputAfter(after, new TextInput(key, label, "", defaultValue));
    }

    @Override
    public void addInputAfter(String after, String key, String label, String defaultValue, String helperText) {
        this.addInputAfter(after, new TextInput(key, label, "", defaultValue));
    }

    @Override
    public void addInputAfter(String after, String key, String label, List<String> selections) {
        this.addInputAfter(after, new SelectInput(key, label, "", selections));
    }

    @Override
    public void addTextAreaInputAfter(String after, String key, String label, String helperText) {
        this.addInputAfter(after, new TextAreaInput(key, label, ""));
    }

    @Override
    public void removeInput(String key) {
        for (int i = 0; i < inputs.size(); i++) {
            if (inputs.get(i).key.equals(key)) {
                inputs.remove(i);
                this.notifyItemRemoved(i);
                break;
            }
        }
    }

    // Keep an editor-local copy of the complete row group, including nested
    // XHTTP download fields. Restoring it without firing selection callbacks
    // avoids rebuilding children with default values over the user's draft.
    boolean switchNetworkFields(String network) {
        if (network.equals(visibleNetwork)) return true;
        List<Input> rows = new ArrayList<>();
        for (Input item : inputs) {
            if (item.key.startsWith("NETWORK_")) rows.add(item);
        }
        networkDrafts.put(visibleNetwork, rows);
        removeInputByPrefix("NETWORK_");
        visibleNetwork = network;
        List<Input> stored = networkDrafts.remove(network);
        if (stored == null || stored.isEmpty()) return false;
        for (int i = 0; i < inputs.size(); i++) {
            if (inputs.get(i).key.equals("NETWORK")) {
                inputs.addAll(i + 1, stored);
                notifyItemRangeInserted(i + 1, stored.size());
                return true;
            }
        }
        return false;
    }

    @Override
    public void removeInputByPrefix(String prefix) {
        Iterator<Input> iterator = inputs.iterator();
        int i = 0;
        int removed = 0;
        while (iterator.hasNext()) {
            Input next = iterator.next();
            if (next.key.startsWith(prefix)) {
                iterator.remove();
                Log.d(TAG, "notifyItemRemoved " + (i - removed));
                this.notifyItemRemoved(i - removed);
                removed++;
            }
            i++;
        }
    }

    @NonNull
    @Override
    public RecyclerView.ViewHolder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
        if (viewType == 0) {
            View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_dropdown, parent, false);
            return new DropdownViewHolder(view);
        } else if (viewType == 1) {
            View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_edittext, parent, false);
            return new EditTextViewHolder(view);
        } else if (viewType == 2) {
            View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_button, parent, false);
            return new ButtonViewHolder(view);
        } else if (viewType == 3) {
            View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_title, parent, false);
            return new TitleViewHolder(view);
        } else if (viewType == 4) {
            View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_edittext_gen, parent, false);
            return new EditTextViewHolder(view);
        } else if (viewType == 5) {
            View view = LayoutInflater.from(parent.getContext()).inflate(R.layout.item_edittext_multiline, parent, false);
            return new EditTextMultilineViewHolder(view);
        } else {
            throw new IllegalArgumentException("view type " + viewType);
        }
    }

    @Override
    public void onBindViewHolder(@NonNull RecyclerView.ViewHolder h, int position) {
        if (h instanceof EditTextViewHolder) {
            TextInput input = ((TextInput) inputs.get(position));
            EditTextViewHolder holder = (EditTextViewHolder) h;

            holder.onTextChanged = null;
            holder.editText.setText(input.value);
            holder.layout.setHint(title(holder.itemView.getContext(), input));
            holder.layout.setHelperText(null); // Clean interface: no helper text
            if (input.validated) {
                holder.layout.setError(null);
            } else {
                holder.layout.setError(holder.itemView.getContext().getString(R.string.editor_input_invalid));
            }

            if (input.readonly) {
                holder.editText.setInputType(InputType.TYPE_NULL);
                holder.editText.setFocusable(false);
                holder.editText.setOnClickListener((view) -> {
                    ClipboardManager clipman = (ClipboardManager) view.getContext().getSystemService(Context.CLIPBOARD_SERVICE);
                    ClipData clip = ClipData.newPlainText("", input.value);
                    clipman.setPrimaryClip(clip);
                });
            } else if (holder.editText.getInputType() == InputType.TYPE_NULL) {
                // A read-only row may have used this same holder.
                holder.editText.setOnClickListener(null);
                holder.editText.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
                holder.editText.setFocusableInTouchMode(true);
                holder.editText.setFocusable(true);
            }

            holder.onTextChanged = () -> {
                String newValue = Objects.requireNonNull(holder.editText.getText()).toString();
                if (!Objects.equals(input.value, newValue)) {
                    input.value = newValue;
                    if (onInputChanged != null) {
                        onInputChanged.accept(input.key, input.value);
                    }
                    if (input instanceof TextInputGen) {
                        ((TextInputGen) input).onTextChanged.run();
                    }
                }
            };

            boolean password = "PASSWORD".equals(input.key) || "PASS".equals(input.key)
                    || "PEER_PRE_SHARED_KEY".equals(input.key);
            if (!(input instanceof TextInputGen) && !input.readonly) {
                holder.layout.setEndIconMode(TextInputLayout.END_ICON_NONE);
                holder.editText.setInputType(InputType.TYPE_CLASS_TEXT | (password
                        ? InputType.TYPE_TEXT_VARIATION_PASSWORD : InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS));
                if (!password) holder.editText.setTransformationMethod(null);
                holder.editText.setTextDirection(View.TEXT_DIRECTION_LTR);
            }
            if (input instanceof TextInputGen) {
                holder.layout.setEndIconContentDescription(R.string.editor_generate);
                holder.layout.setEndIconOnClickListener(((TextInputGen) input).onClickListener);
            } else if (password) {
                holder.layout.setEndIconMode(TextInputLayout.END_ICON_PASSWORD_TOGGLE);
            } else if ("SECURITY_TLS_ALPN".equals(input.key)) {
                holder.layout.setEndIconMode(TextInputLayout.END_ICON_CUSTOM);
                holder.layout.setEndIconDrawable(R.drawable.baseline_keyboard_arrow_down_24);
                holder.layout.setEndIconCheckable(false);
                holder.layout.setEndIconContentDescription(R.string.choose_tls_alpn);
                holder.layout.setEndIconOnClickListener(v -> showAlpnPresets(v.getContext(), input));
            } else if (holder.layout.getEndIconMode() == TextInputLayout.END_ICON_CUSTOM) {
                // A regular text field can reuse the former ALPN row.
                holder.layout.setEndIconOnClickListener(null);
                holder.layout.setEndIconContentDescription(null);
                holder.layout.setEndIconMode(TextInputLayout.END_ICON_NONE);
            }
        }

        if (h instanceof EditTextMultilineViewHolder) {
            TextAreaInput input = ((TextAreaInput) inputs.get(position));
            EditTextMultilineViewHolder holder = (EditTextMultilineViewHolder) h;

            holder.onTextChanged = null;
            holder.editText.setText(input.value);
            holder.layout.setHint(title(holder.itemView.getContext(), input));
            holder.layout.setHelperText(null); // Clean interface: no helper text
            if (input.validated) {
                holder.layout.setError(null);
            } else {
                holder.layout.setError(holder.itemView.getContext().getString(R.string.editor_input_invalid));
            }

            holder.onTextChanged = () -> {
                String newValue = Objects.requireNonNull(holder.editText.getText()).toString();
                if (!Objects.equals(input.value, newValue)) {
                    input.value = newValue;
                    if (onInputChanged != null) {
                        onInputChanged.accept(input.key, input.value);
                    }
                }
            };
        }

        if (h instanceof DropdownViewHolder) {
            SelectInput input = ((SelectInput) inputs.get(position));
            DropdownViewHolder holder = (DropdownViewHolder) h;

            holder.onTextChanged = null;
            holder.editText.setAdapter(new NonFilterableArrayAdapter(holder.editText.getContext(), R.layout.list_item, input.selections));
            holder.editText.setText(input.value, false);
            holder.layout.setHint(title(holder.itemView.getContext(), input));
            holder.layout.setHelperText(null); // Clean interface: no helper text
            holder.layout.setContentDescription(null);

            holder.onTextChanged = () -> {
                String newValue = holder.editText.getText() != null ? holder.editText.getText().toString() : "";
                if (!Objects.equals(input.value, newValue)) {
                    input.value = newValue;
                    if (onInputChanged != null) {
                        onInputChanged.accept(input.key, input.value);
                    }
                }
            };
        }

        if (h instanceof ButtonViewHolder) {
            ButtonInput input = ((ButtonInput) inputs.get(position));
            ButtonViewHolder holder = (ButtonViewHolder) h;
            holder.btn.setOnClickListener(v -> {
                input.runnable.run();
            });
            holder.btn.setText(input.title);
            holder.btn.setError(null);
            if (!input.validated) {
                holder.btn.setError(holder.itemView.getContext().getString(R.string.editor_input_invalid));
            }
        }

        if (h instanceof TitleViewHolder) {
            ((TitleViewHolder) h).textView.setText(title(h.itemView.getContext(), inputs.get(position)));
        }
    }

    // Display labels are localized independently of the exact tokens serialized by Xray.
    private static String title(Context context, Input input) {
        return switch (input.key) {
            case "ADDRESS", "NETWORK_XHTTP_EXTRA_DOWNLOAD_ADDRESS" -> context.getString(R.string.address);
            case "PORT", "NETWORK_XHTTP_EXTRA_DOWNLOAD_PORT" -> context.getString(R.string.port);
            case "NETWORK" -> context.getString(R.string.editor_network);
            case "SECURITY" -> context.getString(R.string.editor_security_title);
            case "USER" -> context.getString(R.string.ovpn_username);
            case "PASSWORD", "PASS" -> context.getString(R.string.password_label);
            case "HTTP_AUTH", "SOCKS5_AUTH" -> context.getString(R.string.editor_auth);
            case "METHOD" -> context.getString(R.string.editor_method);
            case "VLESS_ENCRYPTION" -> context.getString(R.string.editor_encryption);
            case "SECURITY_TLS_SNI" -> context.getString(R.string.editor_tls_server);
            case "SECURITY_TLS_ALLOW_INSECURE" -> context.getString(R.string.editor_tls_opt_out);
            case "SECURITY_TLS_FINGERPRINT" -> context.getString(R.string.editor_tls_fingerprint);
            case "SECURITY_TLS_PINNED_PEER_CERT_SHA256" -> context.getString(R.string.editor_tls_pin);
            case "SECURITY_TLS_VERIFY_PEER_CERT_BY_NAME" -> context.getString(R.string.editor_tls_verify);
            case "NETWORK_WS_HOST" -> context.getString(R.string.editor_host, "WebSocket");
            case "NETWORK_WS_PATH" -> context.getString(R.string.editor_path, "WebSocket");
            case "NETWORK_XHTTP_HOST" -> context.getString(R.string.editor_host, "XHTTP");
            case "NETWORK_XHTTP_PATH" -> context.getString(R.string.editor_path, "XHTTP");
            case "NETWORK_HTTPUPGRADE_HOST" -> context.getString(R.string.editor_host, "HTTP Upgrade");
            case "NETWORK_HTTPUPGRADE_PATH" -> context.getString(R.string.editor_path, "HTTP Upgrade");
            case "NETWORK_GRPC_AUTHORITY" -> context.getString(R.string.editor_grpc_authority);
            case "NETWORK_GRPC_MODE" -> context.getString(R.string.editor_grpc_mode);
            case "NETWORK_GRPC_SERVICE_NAME" -> context.getString(R.string.editor_grpc_service);
            case "NETWORK_TCP_HEADER" -> context.getString(R.string.editor_header);
            case "PRIVATE_KEY" -> context.getString(R.string.editor_private_key);
            case "SECURITY_REALITY_PUBLIC_KEY", "PEER_PUBLIC_KEY" -> context.getString(R.string.editor_server_key);
            case "PEER_PRE_SHARED_KEY" -> context.getString(R.string.editor_preshared_key);
            case "PEER_ENDPOINT" -> context.getString(R.string.editor_endpoint);
            case "PEER_ALLOWED_IPS" -> context.getString(R.string.editor_peer_ips);
            case "NETWORK_XHTTP_TITLE_EXTRA", "NETWORK_XHTTP_EXTRA" -> context.getString(R.string.editor_extra);
            case "NETWORK_XHTTP_EXTRA_SEPARATE_DOWNLOAD" -> context.getString(R.string.editor_download);
            default -> input.title;
        };
    }

    private void showAlpnPresets(Context context, TextInput input) {
        int selected = TLS_ALPN_PRESETS.indexOf(input.value);
        new MaterialAlertDialogBuilder(context)
                .setTitle(R.string.choose_tls_alpn)
                .setSingleChoiceItems(TLS_ALPN_PRESETS.toArray(new String[0]), selected, (dialog, position) -> {
                    if (inputs.contains(input)) setValue(input.key, TLS_ALPN_PRESETS.get(position));
                    dialog.dismiss();
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    @Override
    public String getValue(String key) {
        for (int i = 0; i < inputs.size(); i++) {
            if (inputs.get(i).key.equals(key)) {
                if (inputs.get(i) instanceof TextInput) {
                    return ((TextInput) inputs.get(i)).value;
                } else if (inputs.get(i) instanceof SelectInput) {
                    return ((SelectInput) inputs.get(i)).value;
                } else if (inputs.get(i) instanceof TextAreaInput) {
                    return ((TextAreaInput) inputs.get(i)).value;
                }
                return "";
            }
        }
        return "";
    }

    @Override
    public boolean exists(String key) {
        for (int i = 0; i < inputs.size(); i++) {
            if (inputs.get(i).key.equals(key)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public void setValue(String key, String value) {
        String safeValue = value != null ? value : "";
        for (int i = 0; i < inputs.size(); i++) {
            Input item = inputs.get(i);
            if (item.key.equals(key)) {
                if (item instanceof TextInput) {
                    ((TextInput) item).value = safeValue;
                    if (item instanceof TextInputGen) {
                        ((TextInputGen) item).onTextChanged.run();
                    }
                } else if (item instanceof SelectInput) {
                    ((SelectInput) item).value = safeValue;
                } else if (item instanceof TextAreaInput) {
                    ((TextAreaInput) item).value = safeValue;
                }
                this.notifyItemChanged(i);
                if (onInputChanged != null) {
                    onInputChanged.accept(key, safeValue);
                }
                break;
            }
        }
    }

    @Override
    public void notifyValueChanged(String key) {
        for (int i = 0; i < inputs.size(); i++) {
            if (inputs.get(i).key.equals(key)) {
                this.notifyItemChanged(i);
            }
        }
    }

    @Override
    public int getItemCount() {
        return inputs.size();
    }

    @Override
    public ArrayList<Input> getInputs() {
        return inputs;
    }

    public static class DropdownViewHolder extends RecyclerView.ViewHolder implements TextWatcher {
        private final TextInputLayout layout;
        private final AutoCompleteTextView editText;
        private Runnable onTextChanged;

        public DropdownViewHolder(@NonNull View itemView) {
            super(itemView);
            layout = itemView.findViewById(R.id.layout);
            editText = itemView.findViewById(R.id.edittext);
            editText.addTextChangedListener(this);
        }

        @Override
        public void beforeTextChanged(CharSequence s, int start, int count, int after) {
        }

        @Override
        public void onTextChanged(CharSequence s, int start, int before, int count) {
        }

        @Override
        public void afterTextChanged(Editable s) {
            if (onTextChanged != null) {
                onTextChanged.run();
            }
        }
    }

    public static class ButtonViewHolder extends RecyclerView.ViewHolder {
        private final MaterialButton btn;

        public ButtonViewHolder(@NonNull View itemView) {
            super(itemView);
            btn = itemView.findViewById(R.id.btn);
        }
    }

    public static class TitleViewHolder extends RecyclerView.ViewHolder {
        private final AppCompatTextView textView;

        public TitleViewHolder(@NonNull View itemView) {
            super(itemView);
            textView = itemView.findViewById(R.id.textview);
        }
    }

    public static class EditTextViewHolder extends RecyclerView.ViewHolder implements TextWatcher {
        private final TextInputLayout layout;
        private final TextInputEditText editText;
        private Runnable onTextChanged;

        public EditTextViewHolder(@NonNull View itemView) {
            super(itemView);
            layout = itemView.findViewById(R.id.layout);
            editText = itemView.findViewById(R.id.edittext);
            editText.addTextChangedListener(this);
        }

        @Override
        public void beforeTextChanged(CharSequence s, int start, int count, int after) {
        }

        @Override
        public void onTextChanged(CharSequence s, int start, int before, int count) {
        }

        @Override
        public void afterTextChanged(Editable s) {
            if (onTextChanged != null) {
                onTextChanged.run();
            }
        }
    }

    public static class EditTextMultilineViewHolder extends RecyclerView.ViewHolder implements TextWatcher {
        private final TextInputLayout layout;
        private final TextInputEditText editText;
        private Runnable onTextChanged;

        public EditTextMultilineViewHolder(@NonNull View itemView) {
            super(itemView);
            layout = itemView.findViewById(R.id.layout);
            editText = itemView.findViewById(R.id.edittext);
            editText.addTextChangedListener(this);
        }

        @Override
        public void beforeTextChanged(CharSequence s, int start, int count, int after) {
        }

        @Override
        public void onTextChanged(CharSequence s, int start, int before, int count) {
        }

        @Override
        public void afterTextChanged(Editable s) {
            if (onTextChanged != null) {
                onTextChanged.run();
            }
        }
    }

    public static class Input {
        protected final String key;
        protected final String title;
        protected final String helperText;
        protected boolean validated = true;

        public Input(String key, String title, String helperText) {
            this.key = key;
            this.title = title;
            this.helperText = helperText;
        }
    }

    public static class TitleInput extends Input {
        public TitleInput(String key, String title) {
            super(key, title, "");
        }
    }

    public static class TextInput extends Input {
        protected String value = "";
        protected boolean readonly = false;

        public TextInput(String key, String title, String helperText) {
            super(key, title, helperText);
        }

        public TextInput(String key, String title, String helperText, String defaultValue) {
            super(key, title, helperText);
            this.value = defaultValue;
        }

        public TextInput(String key, String title, String helperText, boolean readonly) {
            super(key, title, helperText);
            this.readonly = readonly;
        }
    }

    public static class TextAreaInput extends Input {
        protected String value = "";

        public TextAreaInput(String key, String title, String helperText) {
            super(key, title, helperText);
        }
    }

    public static class TextInputGen extends TextInput {
        protected View.OnClickListener onClickListener;
        protected Runnable onTextChanged;

        public TextInputGen(String key, String title, String helperText, View.OnClickListener onClickListener, Runnable onTextChanged) {
            super(key, title, helperText);
            this.onClickListener = onClickListener;
            this.onTextChanged = onTextChanged;
        }
    }

    public static class ButtonInput extends Input {
        private final Runnable runnable;

        public ButtonInput(String key, String title, String helperText, Runnable runnable) {
            super(key, title, helperText);
            if (runnable == null) {
                throw new NullPointerException("ButtonInput null runnable");
            }
            this.runnable = runnable;
        }
    }

    public static class SelectInput extends Input {
        protected final List<String> selections;
        protected String value;

        public SelectInput(String key, String title, String helperText, List<String> selections) {
            super(key, title, helperText);
            this.selections = selections;
            if (!selections.isEmpty()) value = selections.get(0);
        }
    }
}
