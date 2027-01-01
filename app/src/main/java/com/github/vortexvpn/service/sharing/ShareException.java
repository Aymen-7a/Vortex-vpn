package com.github.vortexvpn.service.sharing;

public class ShareException extends Exception {

    public enum Code {
        UNSUPPORTED_VERSION,
        UNSUPPORTED_FORMAT,
        CORRUPT_PAYLOAD,
        CHECKSUM_MISMATCH,
        SIZE_LIMIT_EXCEEDED,
        ZIP_BOMB_DETECTED,
        PATH_TRAVERSAL_DETECTED,
        UNEXPECTED_ARCHIVE_ENTRY,
        SCHEMA_VALIDATION_FAILED,
        QR_PAYLOAD_TOO_LARGE,
        PASSWORD_REQUIRED,
        INVALID_PASSWORD,
        PROFILE_EXPIRED,
        HWID_MISMATCH,
        PROFILE_LOCKED,
        PROTECTED_BUILD_UNAVAILABLE,
        PROTECTED_FORMAT_UNSUPPORTED,
        DEVICE_KEY_UNAVAILABLE
    }

    private final Code code;

    public ShareException(Code code, String message) {
        super(message);
        this.code = code;
    }

    public ShareException(Code code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    public Code getCode() {
        return code;
    }
}
