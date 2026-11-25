package com.github.vortexvpn.ui.proxy;

import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.widget.Toast;

import androidx.annotation.Nullable;

import com.google.common.reflect.TypeToken;
import com.wireguard.crypto.Key;
import com.wireguard.crypto.KeyFormatException;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.regex.Pattern;

import com.github.vortexvpn.R;
import com.github.vortexvpn.service.sharelink.BadShareLinkException;
import com.github.vortexvpn.service.sharelink.WireguardConfigParser;
import com.github.vortexvpn.xrayconfig.Outbound;
import com.github.vortexvpn.xrayconfig.WireguardPeer;
import com.github.vortexvpn.xrayconfig.WireguardSettings;

public class WireguardActivity extends ProxyActivity<WireguardSettings> {

    private WireguardSettings loadedSettings = new WireguardSettings();
    private static final Pattern RESERVED_PATTERN = Pattern.compile("^\\d{1,3},\\d{1,3},\\d{1,3}$");


    @Override
    protected boolean validateField(String key, String value) {
        switch (key) {
            case "PRIVATE_KEY":
            case "PEER_ENDPOINT":
            case "PEER_PUBLIC_KEY":
            case "ADDRESS1":
                return !value.isEmpty();
            case "RESERVED_PATTERN":
                return RESERVED_PATTERN.matcher(value).find();
        }
        return super.validateField(key, value);
    }

    @Override
    protected Type getType() {
        return new TypeToken<Outbound<WireguardSettings>>() {
        }.getType();
    }

    @Override
    protected WireguardSettings buildProtocolSettings(IProxyEditor adapter) {
        WireguardSettings wireguardSettings = new WireguardSettings();

        String address1 = adapter.getValue("ADDRESS1");
        String address2 = adapter.getValue("ADDRESS2");
        if (!address1.isEmpty()) wireguardSettings.address.add(address1);
        if (!address2.isEmpty()) wireguardSettings.address.add(address2);

        if (loadedSettings.address.size() > 2) {
            wireguardSettings.address.addAll(loadedSettings.address.subList(2, loadedSettings.address.size()));
        }
        wireguardSettings.mtu = loadedSettings.mtu;
        wireguardSettings.workers = loadedSettings.workers;
        wireguardSettings.kernelMode = loadedSettings.kernelMode;
        wireguardSettings.secretKey = adapter.getValue("PRIVATE_KEY");
        String[] splits = adapter.getValue("RESERVED").split(",");
        wireguardSettings.reserved[0] = Integer.parseInt(splits[0]);
        wireguardSettings.reserved[1] = Integer.parseInt(splits[1]);
        wireguardSettings.reserved[2] = Integer.parseInt(splits[2]);

        WireguardPeer peer = new WireguardPeer();
        peer.endpoint = adapter.getValue("PEER_ENDPOINT");
        peer.publicKey = adapter.getValue("PEER_PUBLIC_KEY");
        peer.preSharedKey = adapter.getValue("PEER_PRE_SHARED_KEY");
        String allowed = adapter.getValue("PEER_ALLOWED_IPS").trim();
        peer.allowedIPs = allowed.isEmpty() ? new String[0] : allowed.split("\\s*,\\s*");
        if (!loadedSettings.peers.isEmpty()) peer.keepAlive = loadedSettings.peers.get(0).keepAlive;
        wireguardSettings.peers.add(peer);
        if (loadedSettings.peers.size() > 1) {
            wireguardSettings.peers.addAll(loadedSettings.peers.subList(1, loadedSettings.peers.size()));
        }

        return wireguardSettings;
    }

    @Override
    protected LinkedHashMap<String, String> decodeOutboundConfig(Outbound<WireguardSettings> outbound) {
        loadedSettings = outbound.settings;
        // wireguard does not support stream settings
        // so we are not calling super.decodeOutboundConfig
        LinkedHashMap<String, String> hashMap = new LinkedHashMap<>();

        if (!outbound.settings.address.isEmpty()) {
            hashMap.put("ADDRESS1", outbound.settings.address.get(0));
        }
        hashMap.put("ADDRESS2", "");
        if (outbound.settings.address.size() >= 2) {
            hashMap.put("ADDRESS2", outbound.settings.address.get(1));
        }
        hashMap.put("PRIVATE_KEY", outbound.settings.secretKey);
        hashMap.put("RESERVED", outbound.settings.reserved[0] + "," + outbound.settings.reserved[1] + "," + outbound.settings.reserved[2]);
        hashMap.put("PEER_ENDPOINT", outbound.settings.peers.get(0).endpoint);
        hashMap.put("PEER_PUBLIC_KEY", outbound.settings.peers.get(0).publicKey);
        hashMap.put("PEER_PRE_SHARED_KEY", java.util.Objects.toString(outbound.settings.peers.get(0).preSharedKey, ""));
        hashMap.put("PEER_ALLOWED_IPS", String.join(",", outbound.settings.peers.get(0).allowedIPs));

        return hashMap;
    }

    @Override
    protected String getProtocolName() {
        return "wireguard";
    }

    @Override
    protected void initializeInputs(IProxyEditor adapter) {
        adapter.addInput("ADDRESS1", "Address 1", "", "Local Address (IPv4 CIDR)");
        adapter.addInput("ADDRESS2", "Address 2", "", "Local Address (IPv6 CIDR)");
        adapter.addInput(new ProxyEditTextAdapter.TextInputGen("PRIVATE_KEY", "Private Key", "", (view) -> {
            Key privateKey = Key.generatePrivateKey();
            adapter.setValue("PRIVATE_KEY", privateKey.toBase64());
            adapter.notifyValueChanged("PRIVATE_KEY");
        }, () -> {
            String privateKey = adapter.getValue("PRIVATE_KEY");
            try {
                adapter.setValue("PUBLIC_KEY", Key.generatePublicKey(Key.fromBase64(privateKey)).toBase64());
                adapter.notifyValueChanged("PUBLIC_KEY");
            } catch (KeyFormatException ignored) {
            }
        }));
        adapter.addInput(new ProxyEditTextAdapter.TextInput("PUBLIC_KEY", "Public Key", "", true));
        adapter.addInput("RESERVED", "Reserved", "0,0,0", "Format: 0,0,0");
        adapter.addInput("PEER_ENDPOINT", "Peer Endpoint", "", "Example: engage.cloudflareclient.com:2408");
        adapter.addInput("PEER_PUBLIC_KEY", "Peer Public Key");
        adapter.addInput("PEER_PRE_SHARED_KEY", "Peer Pre Shared Key");
        adapter.addInput("PEER_ALLOWED_IPS", "Allowed IPs", "0.0.0.0/0,::/0");
        adapter.addInput(new ProxyEditTextAdapter.ButtonInput("IMPORT_CONFIG", "Import Config File", "", () -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");

            startActivityForResult(intent, 1);
        }));
    }

    /**
     * Wireguard does not support stream settings
     */
    @Override
    protected boolean hasStreamSettings() {
        return false;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, @Nullable Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        Uri uri;
        if (data == null || (uri = data.getData()) == null) {
            return;
        }

        if (requestCode == 1 && resultCode == RESULT_OK) {
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                if (in == null) throw new IOException();
                Outbound<WireguardSettings> outbound = new Outbound<>();
                outbound.settings = WireguardConfigParser.readSettings(
                        new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)));
                decodeOutboundConfig(outbound).forEach((key, value) -> {
                    adapter.setValue(key, value);
                    adapter.notifyValueChanged(key);
                });
                Toast.makeText(this, R.string.wireguard_interface_import_notice, Toast.LENGTH_LONG).show();
            } catch (IOException | BadShareLinkException e) {
                new AlertDialog.Builder(this)
                        .setTitle(R.string.error)
                        .setMessage(e instanceof BadShareLinkException ? e.getMessage() : getString(R.string.import_config_error))
                        .setPositiveButton(R.string.ok, null).show();
            }
        }
    }
}
