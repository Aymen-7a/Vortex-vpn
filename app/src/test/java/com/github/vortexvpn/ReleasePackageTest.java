package com.github.vortexvpn;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import vortex.verification.ReleasePackage;

import static org.junit.Assert.*;

public class ReleasePackageTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();

    private final String pin = input();
    private final String material = input();

    private static String input() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    private static byte[] markers(String... names) {
        var bytes = new ByteArrayOutputStream();
        for (String name : names) {
            bytes.write(name.length());
            bytes.writeBytes(name.getBytes(StandardCharsets.US_ASCII));
            bytes.write(0);
        }
        return bytes.toByteArray();
    }

    private static void entry(ZipOutputStream zip, String path, byte[] data) throws Exception {
        zip.putNextEntry(new ZipEntry(path));
        zip.write(data);
        zip.closeEntry();
    }

    private File fixture(String extra, byte[] data) throws Exception {
        File apk = temp.newFile();
        try (var zip = new ZipOutputStream(new FileOutputStream(apk))) {
            entry(zip, "classes.dex", markers(pin, "vortex-shield-v6", "vortex.local.profiles.6"));
            entry(zip, "classes2.dex", markers("checksumSha256", "outboundConfig", "requiresPassword"));
            entry(zip, extra, data);
        }
        return apk;
    }

    private void rejects(String name, byte[] data) throws Exception {
        File apk = fixture(name, data);
        var failure = assertThrows(IllegalStateException.class, () -> ReleasePackage.verify(apk, pin, material));
        assertFalse(failure.getMessage().contains(material));
        assertFalse(failure.getMessage().contains(name));
    }

    @Test public void metadataCanSpanMultipleDexFiles() throws Exception {
        File apk = fixture("assets/help.html", new byte[0]);
        assertEquals(2, ReleasePackage.verify(apk, pin, material));
        assertThrows(IllegalStateException.class, () -> ReleasePackage.verify(apk, input(), material));
    }

    @Test public void blocksBuildDiagnosticsAndTestProvidersInSecondaryDex() throws Exception {
        rejects("classes3.dex", markers("VORTEX_BUILD_SECRET_HEX is missing."));
        rejects("classes4.dex", markers("Ltest/ShadowInstalledSigner;"));
        rejects("classes5.dex", markers("Lcom/github/vortexvpn/service/sharing/VortexCryptoEngine;"));
    }

    @Test public void blocksRawAndTextInputsInLibrariesAndResources() throws Exception {
        rejects("lib/arm64-v8a/libexample.so", HexFormat.of().parseHex(material));
        rejects("resources.arsc", material.toUpperCase(Locale.ROOT).getBytes(StandardCharsets.UTF_16LE));
        rejects("assets/test", material.getBytes(StandardCharsets.US_ASCII));
        rejects("AndroidManifest.xml", "VORTEX_STORE_PASSWORD".getBytes(StandardCharsets.UTF_16LE));
    }

    @Test public void packagedSigningAndDebuggingFilesAreRejected() throws Exception {
        for (String name : new String[]{"res/raw/upload.jks", "assets/mapping.txt", "assets/build.hex"}) {
            rejects(name, new byte[0]);
        }
    }
}
