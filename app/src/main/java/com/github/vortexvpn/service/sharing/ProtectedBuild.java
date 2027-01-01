package com.github.vortexvpn.service.sharing;

import android.content.Context;

import com.github.vortexvpn.service.sharing.identity.InstalledSigner;

/** Entry point for protected operations only. Never gate application startup or plain sharing. */
public final class ProtectedBuild {
    private ProtectedBuild() {}

    public static void requireTrusted(Context context) throws ShareException {
        signerDigest(context);
    }

    /** Returns a new byte array owned by the caller. No fallback identity is allowed. */
    public static byte[] signerDigest(Context context) throws ShareException {
        try {
            byte[] digest = InstalledSigner.verifiedDigest(VortexCryptoEngine.resolveContext(context));
            if (digest != null && digest.length == 32) return digest.clone();
        } catch (Exception | LinkageError unavailable) {
            // Avoid exposing package paths and provider details in user-visible errors.
        }
        throw new ShareException(ShareException.Code.PROTECTED_BUILD_UNAVAILABLE,
                "Protected operations require a verified app signature");
    }
}
