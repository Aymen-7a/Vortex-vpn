package com.github.vortexvpn.ui;

import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.annotation.NonNull;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;

import com.google.android.material.button.MaterialButton;

import com.github.vortexvpn.R;
import com.github.vortexvpn.database.DnsSettingsManager;
import com.github.vortexvpn.database.DnsSettingsManager.DnsMode;
import com.github.vortexvpn.service.VortexVpnService;

public class DNSActivity extends AppCompatActivity {

    private RadioButton rbDefault;
    private RadioButton rbGoogle;
    private RadioButton rbCloudflare;
    private RadioButton rbAlibaba;
    private RadioButton rbCustom;

    private LinearLayout layoutCustomOctets;
    private EditText[] dns1Octets;
    private EditText[] dns2Octets;

    private DnsMode selectedMode = DnsMode.DEFAULT;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        BlackBackground.apply(this);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_dnsactivity);

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main), (v, insets) -> {
            Insets systemBars = insets.getInsets(WindowInsetsCompat.Type.systemBars());
            v.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return insets;
        });

        if (getSupportActionBar() != null) {
            getSupportActionBar().setTitle(R.string.set_dns_title);
            getSupportActionBar().setDisplayHomeAsUpEnabled(true);
        }

        rbDefault = findViewById(R.id.rb_dns_default);
        rbGoogle = findViewById(R.id.rb_dns_google);
        rbCloudflare = findViewById(R.id.rb_dns_cloudflare);
        rbAlibaba = findViewById(R.id.rb_dns_alibaba);
        rbCustom = findViewById(R.id.rb_dns_custom);

        layoutCustomOctets = findViewById(R.id.layout_custom_dns_octets);

        dns1Octets = new EditText[]{
                findViewById(R.id.dns1_oct1),
                findViewById(R.id.dns1_oct2),
                findViewById(R.id.dns1_oct3),
                findViewById(R.id.dns1_oct4)
        };
        dns2Octets = new EditText[]{
                findViewById(R.id.dns2_oct1),
                findViewById(R.id.dns2_oct2),
                findViewById(R.id.dns2_oct3),
                findViewById(R.id.dns2_oct4)
        };

        setupOctetAutoAdvance(dns1Octets);
        setupOctetAutoAdvance(dns2Octets);

        findViewById(R.id.row_dns_default).setOnClickListener(v -> selectMode(DnsMode.DEFAULT));
        findViewById(R.id.row_dns_google).setOnClickListener(v -> selectMode(DnsMode.GOOGLE));
        findViewById(R.id.row_dns_cloudflare).setOnClickListener(v -> selectMode(DnsMode.CLOUDFLARE));
        findViewById(R.id.row_dns_alibaba).setOnClickListener(v -> selectMode(DnsMode.ALIBABA));
        findViewById(R.id.row_dns_custom).setOnClickListener(v -> selectMode(DnsMode.CUSTOM));

        MaterialButton btnSave = findViewById(R.id.btn_save_dns);
        if (btnSave != null) {
            btnSave.setOnClickListener(v -> saveAndFinish());
        }

        loadCurrentSettings();
    }

    private void setupOctetAutoAdvance(EditText[] octets) {
        for (int i = 0; i < octets.length; i++) {
            final int idx = i;
            octets[i].addTextChangedListener(new TextWatcher() {
                @Override
                public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

                @Override
                public void onTextChanged(CharSequence s, int start, int before, int count) {}

                @Override
                public void afterTextChanged(Editable s) {
                    if (s != null && s.length() == 3 && idx < octets.length - 1) {
                        octets[idx + 1].requestFocus();
                    }
                }
            });
        }
    }

    private void loadCurrentSettings() {
        String[] d1 = DnsSettingsManager.splitIpv4ToOctets(DnsSettingsManager.getCustomDns1(this));
        String[] d2 = DnsSettingsManager.splitIpv4ToOctets(DnsSettingsManager.getCustomDns2(this));
        for (int i = 0; i < 4; i++) {
            dns1Octets[i].setText(d1[i]);
            dns2Octets[i].setText(d2[i]);
        }
        selectMode(DnsSettingsManager.getCurrentMode(this));
    }

    private void selectMode(DnsMode mode) {
        selectedMode = mode != null ? mode : DnsMode.DEFAULT;
        rbDefault.setChecked(selectedMode == DnsMode.DEFAULT);
        rbGoogle.setChecked(selectedMode == DnsMode.GOOGLE);
        rbCloudflare.setChecked(selectedMode == DnsMode.CLOUDFLARE);
        rbAlibaba.setChecked(selectedMode == DnsMode.ALIBABA);
        rbCustom.setChecked(selectedMode == DnsMode.CUSTOM);
        if (selectedMode == DnsMode.CUSTOM) {
            if (layoutCustomOctets.getVisibility() != View.VISIBLE) {
                layoutCustomOctets.setAlpha(0f);
                layoutCustomOctets.setTranslationY(-16f);
                layoutCustomOctets.setVisibility(View.VISIBLE);
                layoutCustomOctets.animate()
                        .alpha(1f)
                        .translationY(0f)
                        .setDuration(220)
                        .start();
            }
        } else {
            layoutCustomOctets.setVisibility(View.GONE);
        }
    }

    private void saveAndFinish() {
        String custom1 = DnsSettingsManager.getCustomDns1(this);
        String custom2 = DnsSettingsManager.getCustomDns2(this);

        if (selectedMode == DnsMode.CUSTOM) {
            String joined1 = DnsSettingsManager.validateAndJoinOctets(
                    getText(dns1Octets[0]),
                    getText(dns1Octets[1]),
                    getText(dns1Octets[2]),
                    getText(dns1Octets[3])
            );
            if (joined1 == null) {
                Toast.makeText(this, R.string.dns_invalid_custom_ip, Toast.LENGTH_SHORT).show();
                return;
            }
            custom1 = joined1;

            boolean anyDns2Typed = !getText(dns2Octets[0]).isEmpty()
                    || !getText(dns2Octets[1]).isEmpty()
                    || !getText(dns2Octets[2]).isEmpty()
                    || !getText(dns2Octets[3]).isEmpty();
            if (anyDns2Typed) {
                String joined2 = DnsSettingsManager.validateAndJoinOctets(
                        getText(dns2Octets[0]),
                        getText(dns2Octets[1]),
                        getText(dns2Octets[2]),
                        getText(dns2Octets[3])
                );
                if (joined2 == null) {
                    Toast.makeText(this, R.string.dns_invalid_custom_ip, Toast.LENGTH_SHORT).show();
                    return;
                }
                custom2 = joined2;
            } else {
                custom2 = "";
            }
        }

        DnsSettingsManager.saveDnsConfiguration(this, selectedMode, custom1, custom2);
        VortexVpnService.markConfigStale(this);
        Toast.makeText(this, R.string.dns_saved_success, Toast.LENGTH_SHORT).show();
        finish();
    }

    private static String getText(EditText et) {
        return et != null && et.getText() != null ? et.getText().toString().trim() : "";
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.dns_activity, menu);
        return super.onCreateOptionsMenu(menu);
    }

    @Override
    public boolean onOptionsItemSelected(@NonNull MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        if (item.getItemId() == R.id.help) {
            new AlertDialog.Builder(this)
                    .setTitle(R.string.help)
                    .setMessage(R.string.dns_help)
                    .setPositiveButton(R.string.ok, null)
                    .show();
            return true;
        }
        if (item.getItemId() == R.id.save) {
            saveAndFinish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }
}
