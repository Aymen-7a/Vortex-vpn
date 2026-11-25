package com.github.vortexvpn.service.sharing;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.concurrent.TimeUnit;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;

public final class ProfileImportFile {
    private static final OkHttpClient CLIENT = new OkHttpClient.Builder()
            .followSslRedirects(false)
            .callTimeout(20, TimeUnit.SECONDS)
            .build();

    private ProfileImportFile() {}

    public static URI httpsUrl(String input) {
        if (input == null || !input.trim().regionMatches(true, 0, "https://", 0, 8)) return null;
        try {
            URI url = new URI(input.trim());
            return url.getHost() != null && url.getRawUserInfo() == null ? url : null;
        } catch (URISyntaxException e) {
            return null;
        }
    }

    public static byte[] download(URI url) throws IOException {
        Request request = new Request.Builder().url(url.toString()).build();
        try (Response response = CLIENT.newCall(request).execute()) {
            ResponseBody body = response.body();
            if (!response.isSuccessful() || body == null
                    || body.contentLength() > VortexFileCodec.MAX_ARCHIVE_FILE_SIZE_BYTES) {
                throw new IOException("Could not download profile");
            }
            return read(body.byteStream());
        }
    }

    public static byte[] read(InputStream in) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        while ((count = in.read(buffer)) != -1) {
            if ((long) bytes.size() + count > VortexFileCodec.MAX_ARCHIVE_FILE_SIZE_BYTES) {
                throw new IOException("Profile file exceeds the import size limit");
            }
            bytes.write(buffer, 0, count);
        }
        return bytes.toByteArray();
    }
}
