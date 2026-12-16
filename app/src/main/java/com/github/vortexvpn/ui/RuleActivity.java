package com.github.vortexvpn.ui;

import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.view.Menu;
import android.view.MenuItem;
import android.widget.AutoCompleteTextView;

import androidx.activity.EdgeToEdge;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.Rules;
import com.github.vortexvpn.service.VortexVpnService;
import com.github.vortexvpn.xrayconfig.RoutingRule;

public class RuleActivity extends AppCompatActivity {

    private RoutingRule rule;
    private TextInputEditText label;
    private TextInputEditText inbound;
    private TextInputEditText domains;
    private TextInputEditText ips;
    private TextInputEditText port;
    private TextInputEditText protocols;
    private AutoCompleteTextView network;
    private AutoCompleteTextView outbound;
    private AutoCompleteTextView apps;

    private int index = 0;

    private ActivityResultLauncher<Intent> appSelectLauncher;
    private ActivityResultLauncher<Intent> proxySelectLauncher;

    private void updateAppsButtonText() {
        if (rule.process != null && !rule.process.isEmpty()) {
            apps.setText(getString(R.string.applications) + " (" + rule.process.size() + ")");
        } else {
            apps.setText(R.string.applications);
        }
    }

    private void updateOutboundButtonText() {
        if (rule.outboundSubscription.equals("none")) {
            outbound.setText(rule.outboundLabel);
        } else {
            outbound.setText(rule.outboundSubscription + " | " + rule.outboundLabel);
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        BlackBackground.apply(this);

        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_rule);
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        // register app select launcher
        appSelectLauncher = registerForActivityResult(
                new ActivityResultContracts.StartActivityForResult(),
                result -> {
                    if (result.getResultCode() == RESULT_OK && result.getData() != null) {
                        ArrayList<String> selectedApps = result.getData().getStringArrayListExtra("SELECTED_APPS");
                        rule.process = Objects.requireNonNullElseGet(selectedApps, ArrayList::new);
                        updateAppsButtonText();
                    }
                }
        );

        // register proxy select launcher (single mode)
        proxySelectLauncher = registerForActivityResult(
                new ActivityResultContracts.StartActivityForResult(),
                result -> {
                    if (result.getResultCode() == RESULT_OK && result.getData() != null) {
                        String selectedLabel = result.getData().getStringExtra(ProxySelectActivity.RESULT_LABEL);
                        String selectedSubscription = result.getData().getStringExtra(ProxySelectActivity.RESULT_SUBSCRIPTION);
                        if (selectedLabel != null && selectedSubscription != null) {
                            rule.outboundLabel = selectedLabel;
                            rule.outboundSubscription = selectedSubscription;
                            updateOutboundButtonText();
                        }
                    }
                }
        );

        // bind views
        label = findViewById(R.id.edit_label);
        inbound = findViewById(R.id.edit_inbound);
        domains = findViewById(R.id.edit_domains);
        ips = findViewById(R.id.edit_ips);
        port = findViewById(R.id.edit_port);
        protocols = findViewById(R.id.edit_protocols);
        network = findViewById(R.id.edit_network);
        outbound = findViewById(R.id.edit_out);
        apps = findViewById(R.id.edit_apps);

        // app select button
        apps.setOnClickListener(v -> {
            Intent intent = new Intent(this, AppSelectActivity.class);
            if (rule.process != null) {
                intent.putStringArrayListExtra("SELECTED_APPS", new ArrayList<>(rule.process));
            }
            appSelectLauncher.launch(intent);
        });

        // outbound select button
        outbound.setOnClickListener(v -> {
            Intent intent = new Intent(this, ProxySelectActivity.class);
            intent.putStringArrayListExtra(ProxySelectActivity.EXTRA_EXCLUDE_PROTOCOLS, new ArrayList<>(List.of("xray-json")));
            proxySelectLauncher.launch(intent);
        });

        // load rule
        index = getIntent().getIntExtra("INDEX", -1);

        try {
            if (index < 0) {
                // add new rule
                rule = new RoutingRule();
                rule.label = "New Rule";
                rule.outboundSubscription = "none";
                rule.outboundLabel = "No Proxy (Bypass Mode)";
                rule.domain = new ArrayList<>();
                rule.ip = new ArrayList<>();
                rule.port = "";
                rule.network = "tcp,udp";
                rule.protocol = new ArrayList<>();
                rule.outboundTag = "";
                rule.inboundTag = new ArrayList<>();
                rule.process = new ArrayList<>();
                getSupportActionBar().setTitle(R.string.new_rule);
            } else {
                // edit existing rule
                rule = Rules.readRules(getFilesDir()).get(index);
                getSupportActionBar().setTitle(R.string.edit_rule);
            }

            Log.d("RuleActivity", "rule " + rule.label);

            label.setText(rule.label);
            domains.setText(String.join("\n", rule.domain));
            ips.setText(String.join("\n", rule.ip));
            port.setText(rule.port);
            protocols.setText(String.join("\n", rule.protocol));
            inbound.setText((rule.inboundTag == null || rule.inboundTag.isEmpty()) ? "" : rule.inboundTag.get(0));

            updateAppsButtonText();
            updateOutboundButtonText();

            network.setAdapter(new NonFilterableArrayAdapter(this, R.layout.list_item, List.of("tcp", "udp", "tcp,udp")));
            network.setText(rule.network);

        } catch (IOException e) {
            Log.wtf("RuleActivity", "read rules", e);
        }


    }

    @Override
    protected void onResume() {
        super.onResume();
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.proxy_activity, menu);
        menu.removeItem(R.id.share_profile); // Routing rules are not shareable profiles.
        return super.onCreateOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
        } else if (item.getItemId() == R.id.save) {

            rule.label = label.getText().toString();
            rule.domain = Arrays.asList(domains.getText().toString().split("\n"));
            if (domains.getText().toString().isEmpty()) rule.domain = List.of();
            rule.ip = Arrays.asList(ips.getText().toString().split("\n"));
            if (ips.getText().toString().isEmpty()) rule.ip = List.of();
            rule.port = port.getText().toString();
            rule.network = network.getText().toString();
            rule.protocol = Arrays.asList(protocols.getText().toString().split("\n"));
            if (protocols.getText().toString().isEmpty()) rule.protocol = List.of();
            rule.outboundTag = "";
            if (Objects.requireNonNull(inbound.getText()).toString().isBlank()) {
                rule.inboundTag = null;
            } else {
                rule.inboundTag = List.of(inbound.getText().toString());
            }
            // rule.outboundLabel / rule.outboundSubscription already updated by proxySelectLauncher
            // rule.process is already set by the appSelectLauncher

            try {
                List<RoutingRule> rules = Rules.readRules(getFilesDir());
                if (index < 0) {
                    rules.add(rule);
                } else {
                    rules.set(index, rule);
                }
                Rules.writeRules(getFilesDir(), rules);

                VortexVpnService.markConfigStale(this);
            } catch (IOException e) {
                Log.wtf("RuleActivity", "save", e);
            }

            finish();
        }
        return super.onOptionsItemSelected(item);
    }
}
