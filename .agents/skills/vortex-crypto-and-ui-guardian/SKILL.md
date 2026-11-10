---
name: vortex-crypto-and-ui-guardian
description: Cryptographic and UI/UX guardian standards for Vortex VPN — maintaining the C++17 Vortex Shield V5 native cryptography engine (vortex_shield_jni.cpp, 4-way split-key white-box masking, ChaCha20+S-Box+AES-256-GCM cascade, VX5E stealth envelope cloaking, memory zeroization) and unified Material 3 RTL/LTR UI discipline.
---

# Vortex Crypto & UI Guardian (`com.github.vortexvpn`)

## 1. Native C++17 Cryptographic Architecture (`Vortex Shield V5`)
- **Zero `javax.crypto` Exposure for Core AEAD**:
  - All share links (`vortexvpn://import/v1e/...`), encrypted `.vtx` archives, and `LockedProfileVault` storage must execute cryptographic primitives through `VortexNativeBridge` and `app/src/main/cpp/vortex_shield_jni.cpp` (`libvortex_shield.so`), with bit-identical pure-register fallback for host JVM unit tests.
- **Build-Time Polymorphic Primitives (`generatePolymorphicShield`)**:
  - Maintain deterministic build-time generation of `vortex_generated_polymorphic.h` and `VortexPolymorphicGenerated.java` derived from `VORTEX_BUILD_SECRET_HEX` and `VORTEX_BUILD_TIMESTAMP_MS`:
    - Bijective 256-byte `POLYMORPHIC_SBOX` and `POLYMORPHIC_INV_SBOX`.
    - Non-linear Mixed Boolean-Arithmetic (`vortex_mba_combine`) and White-Box ARX tables (`VORTEX_POLYMORPHIC_ARX_A/B`).
- **4-Way Non-Linear Split-Key White-Box Memory Masking**:
  - Never hold a raw 32-byte symmetric key contiguously in heap memory across operations.
  - Always wrap active 32-byte keys in `VortexNativeBridge.SplitKeySession` (`nativeSplitKey4WayAndWipe` / `nativeReconstructKey4Way`), which splits the key into 4 non-linear 32-byte shares (`128 bytes` total) using `ChaCha20` keystream whitening + `Polymorphic S-Box` + bit rotation, and immediately wipes the caller's 32-byte array in-place.
- **Triple-Layer Dual-Cipher Cascade AEAD (`CIPHER_SUITE_V5`)**:
  - **Layer 1**: `ChaCha20` (RFC 8439, 20 rounds) + `Polymorphic S-Box` + position-dependent rotation.
  - **Layer 2**: `AES-256-GCM` (NIST SP 800-38D, 14 rounds) with constant-time 128-bit `GHASH` authentication binding all security policy fields (`AAD`: `lockedReadOnly`, `targetHwid`, `expiresAtMillis`, `minBuildTimestampMs`).
  - **Layer 3**: Stealth Ciphertext & 128-bit GMAC Tag Cloaking (`ChaCha20` + `Polymorphic S-Box`) to eliminate any statistical or structural fingerprint of AES-GCM.
- **Native Stealth Envelope Cloaking (`VX5E`)**:
  - Cloak serialized `EncryptedEnvelope` metadata via `VortexNativeBridge.cloakStealthEnvelopeBytes` (`nativeCloakStealthEnvelope`) with the `"VX5E"` binary header, 12-byte random nonce, `ChaCha20 + Polymorphic S-Box` stream transform, and 128-bit `HMAC-SHA256` tag so zero JSON field names (`cipherSuite`, `saltB64`, `ivOuterB64`, `ciphertextB64`) appear on the wire or on disk.
- **Silent Runtime Integrity Entanglement & Zeroization**:
  - Entangle `/proc/self/status` (`TracerPid`), `/proc/self/maps` (Frida/Xposed/Zygisk scan), `.text` prologue verification, and Dual-Path APK Signing Block V2/V3 certificate SHA-256 directly into the derived key without branchable `if (isHooked)` checks.
  - Zeroize all temporary buffers, `char[]` passwords, `WipeableUtf8Reader` character arrays, and ephemeral `config.json` files (`secureWipeAndDeleteFile`) immediately after use.

## 2. Unified Material 3 & RTL/LTR UI Standards
- **Unified Material 3 Design System**:
  - Use clean, consistent Material 3 components (`MaterialCardView`, `MaterialButton`, `TextInputLayout`, `Chip`, `BottomSheetDialog`) with cohesive spacing, elevation, and color tokens.
  - **Zero UI Duplication**: Never duplicate action buttons, toolbars, settings toggles, or status cards across fragments or dialogs. Each user action must have a single, unambiguous entry point.
- **Locked Profile Protection in UI**:
  - When a profile has `lockedReadOnly == true`, strictly mask or hide all server addresses, ports, UUIDs, passwords, custom payloads, SNI hosts, and `.ovpn` contents in edit/view screens and block plain re-export unless unlocked or authorized.
- **Bidi-Safe Arabic (`RTL`) & English (`LTR`) Localization**:
  - Provide natural, accurate Arabic translations in `values-ar/strings.xml` synchronized with `values/strings.xml`.
  - Keep technical networking and protocol identifiers in standard English (`VLESS`, `VMess`, `Trojan`, `Shadowsocks`, `SSH`, `OpenVPN`, `SNI`, `DNS`, `DoH`, `DoT`, `MTU`, `SOCKS5`, `UUID`, `HWID`, `Payload`, `TLS`, `WebSocket`, `gRPC`).
  - Enforce `android:textDirection="ltr"` and `android:layoutDirection="ltr"` on IP addresses, ports, URLs, share links, UUIDs, HWIDs, and log consoles so bidirectional text rendering never scrambles technical strings inside Arabic (`RTL`) layouts.
