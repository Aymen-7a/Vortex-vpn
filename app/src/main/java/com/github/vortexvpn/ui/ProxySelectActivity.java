package com.github.vortexvpn.ui;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.github.vortexvpn.MyApplication;
import com.github.vortexvpn.R;
import com.github.vortexvpn.database.AppDatabase;
import com.github.vortexvpn.database.Proxy;
import com.github.vortexvpn.database.Subscription;
import com.github.vortexvpn.service.sharing.SharePayload;
import com.github.vortexvpn.xrayconfig.LabelSubscription;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.color.MaterialColors;
import com.google.android.material.tabs.TabLayout;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class ProxySelectActivity extends AppCompatActivity {
    public static final String EXTRA_MULTI = "multi";
    public static final String EXTRA_EXCLUDE_PROTOCOLS = "EXCLUDE_PROTOCOLS";
    public static final String RESULT_LABEL = "SELECTED_LABEL";
    public static final String RESULT_SUBSCRIPTION = "SELECTED_SUBSCRIPTION";
    public static final String RESULT_LABELS = "SELECTED_LABELS";
    public static final String RESULT_SUBSCRIPTIONS = "SELECTED_SUBSCRIPTIONS";

    private final List<Proxy> currentTabProxies = new ArrayList<>();
    private final Set<LabelSubscription> selected = new LinkedHashSet<>();
    private final ProxySelectAdapter adapter = new ProxySelectAdapter();
    private final Set<String> excluded = new HashSet<>();
    private boolean multi;
    private LabelSubscription active;
    private LinearLayoutManager layout;
    private String currentTab;
    private int loadGeneration;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_proxy_select);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets bars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return insets;
        });
        if (getSupportActionBar() != null) {
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
            getSupportActionBar().setTitle(R.string.select_proxy);
        }

        multi = getIntent().getBooleanExtra(EXTRA_MULTI, false);
        List<String> exclusions = getIntent().getStringArrayListExtra(EXTRA_EXCLUDE_PROTOCOLS);
        if (exclusions != null) excluded.addAll(exclusions);
        SharedPreferences prefs = MyApplication.getSecureSharedPreferences(this);
        active = new LabelSubscription(prefs.getString(RESULT_LABEL, ""), prefs.getString(RESULT_SUBSCRIPTION, "none"));
        currentTab = state == null ? active.subscription : state.getString("tab", active.subscription);
        if (state != null && multi) {
            List<String> labels = state.getStringArrayList(RESULT_LABELS);
            List<String> subs = state.getStringArrayList(RESULT_SUBSCRIPTIONS);
            if (labels != null && subs != null && labels.size() == subs.size()) {
                for (int i = 0; i < labels.size(); i++) selected.add(new LabelSubscription(labels.get(i), subs.get(i)));
            }
        }
        MaterialButton selectAll = findViewById(R.id.btn_select_all);
        if (multi) {
            selectAll.setVisibility(View.VISIBLE);
            selectAll.setOnClickListener(v -> {
                for (int i = 0; i < currentTabProxies.size(); i++) {
                    Proxy p = currentTabProxies.get(i);
                    if (selected.add(new LabelSubscription(p.label, p.subscription))) adapter.notifyItemChanged(i);
                }
            });
        }
        RecyclerView list = findViewById(R.id.recycler_view);
        layout = new LinearLayoutManager(this);
        list.setLayoutManager(layout);
        adapter.setStateRestorationPolicy(RecyclerView.Adapter.StateRestorationPolicy.PREVENT_WHEN_EMPTY);
        list.setAdapter(adapter);

        TabLayout tabs = findViewById(R.id.tab_layout);
        AppDatabase.getIoExecutor().execute(() -> {
            List<Subscription> subscriptions = AppDatabase.getInstance().subscriptionDao().findAll();
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) return;
                TabLayout.Tab start = tabs.newTab().setText(R.string.none_subscription).setTag("none");
                tabs.addTab(start, false);
                for (Subscription sub : subscriptions) {
                    if (sub.label == null) continue;
                    TabLayout.Tab tab = tabs.newTab().setText(sub.label).setTag(sub.label);
                    tabs.addTab(tab, false);
                    if (sub.label.equals(currentTab)) start = tab;
                }
                tabs.addOnTabSelectedListener(new TabLayout.OnTabSelectedListener() {
                    @Override public void onTabSelected(TabLayout.Tab tab) { load((String) tab.getTag()); }
                    @Override public void onTabUnselected(TabLayout.Tab tab) {}
                    @Override public void onTabReselected(TabLayout.Tab tab) {}
                });
                start.select();
            });
        });
    }

    private Bundle selectionState() {
        ArrayList<String> labels = new ArrayList<>();
        ArrayList<String> subs = new ArrayList<>();
        for (LabelSubscription profile : selected) {
            labels.add(profile.label);
            subs.add(profile.subscription);
        }
        Bundle result = new Bundle();
        result.putStringArrayList(RESULT_LABELS, labels);
        result.putStringArrayList(RESULT_SUBSCRIPTIONS, subs);
        return result;
    }

    @Override protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putString("tab", currentTab);
        if (multi) outState.putAll(selectionState());
    }

    @Override public boolean onCreateOptionsMenu(Menu menu) {
        if (multi) getMenuInflater().inflate(R.menu.proxy_select_activity, menu);
        return super.onCreateOptionsMenu(menu);
    }

    @Override public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        if (item.getItemId() == R.id.done) {
            setResult(RESULT_OK, new Intent().putExtras(selectionState()));
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void load(String subscription) {
        currentTab = subscription;
        int generation = ++loadGeneration;
        int size = currentTabProxies.size();
        currentTabProxies.clear();
        adapter.notifyItemRangeRemoved(0, size);
        AppDatabase.getIoExecutor().execute(() -> {
            List<Proxy> rows = new ArrayList<>();
            for (Proxy p : AppDatabase.getInstance().proxyDao().findBySubscription(subscription)) {
                if (!SharePayload.isInternalOutbound(p) && !excluded.contains(p.protocol)) rows.add(p);
            }
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed() || generation != loadGeneration) return;
                // Put the current choice first even when it is the final saved row.
                for (int i = 0; i < rows.size(); i++) {
                    Proxy p = rows.get(i);
                    if (active.equals(new LabelSubscription(p.label, p.subscription))) {
                        if (i > 0) rows.add(0, rows.remove(i));
                        break;
                    }
                }
                currentTabProxies.addAll(rows);
                adapter.notifyItemRangeInserted(0, rows.size());
                layout.scrollToPositionWithOffset(0, 0);
            });
        });
    }

    private class ProxySelectAdapter extends RecyclerView.Adapter<ProxySelectAdapter.Holder> {
        @NonNull @Override public Holder onCreateViewHolder(@NonNull ViewGroup parent, int type) {
            return new Holder(LayoutInflater.from(parent.getContext()).inflate(R.layout.item_proxy_select, parent, false));
        }

        @Override public void onBindViewHolder(@NonNull Holder holder, int position) {
            Proxy p = currentTabProxies.get(position);
            LabelSubscription key = new LabelSubscription(p.label, p.subscription);
            boolean checked = multi ? selected.contains(key) : active.equals(key);
            holder.card.setChecked(checked);
            holder.card.setStrokeColor(MaterialColors.getColor(holder.card,
                    checked ? com.google.android.material.R.attr.colorPrimary : com.google.android.material.R.attr.colorOutlineVariant));
            holder.check.setVisibility(checked ? View.VISIBLE : View.GONE);
            holder.label.setText(p.label);
            holder.protocol.setText(p.protocol == null ? "" : p.protocol.toUpperCase(Locale.ROOT));
            boolean hasNote = p.note != null && !p.note.trim().isEmpty();
            holder.note.setAlpha(hasNote ? 1f : 0.6f);
            holder.note.setContentDescription(getString(R.string.profile_note_for, p.label));
            holder.note.setOnClickListener(v -> SafeRichText.show(ProxySelectActivity.this, p.label,
                    hasNote ? p.note : getString(R.string.profile_empty_note)));
            holder.card.setOnClickListener(v -> {
                int index = holder.getBindingAdapterPosition();
                if (index == RecyclerView.NO_POSITION) return;
                if (multi) {
                    if (!selected.add(key)) selected.remove(key);
                    notifyItemChanged(index);
                } else {
                    setResult(RESULT_OK, new Intent().putExtra(RESULT_LABEL, key.label)
                            .putExtra(RESULT_SUBSCRIPTION, key.subscription));
                    finish();
                }
            });
        }

        @Override public int getItemCount() { return currentTabProxies.size(); }

        class Holder extends RecyclerView.ViewHolder {
            final MaterialCardView card;
            final TextView label, protocol;
            final View check, note;

            Holder(@NonNull View itemView) {
                super(itemView);
                card = itemView.findViewById(R.id.card);
                label = itemView.findViewById(R.id.label);
                protocol = itemView.findViewById(R.id.protocol);
                check = itemView.findViewById(R.id.profile_check);
                note = itemView.findViewById(R.id.profile_note);
            }
        }
    }
}
