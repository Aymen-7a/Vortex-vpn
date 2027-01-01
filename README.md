<p align="center">
  <img src=".github/vortex.svg" alt="Vortex VPN" width="100%">
</p>

<p align="center">Save VPN profiles on Android and switch between servers.</p>
<p align="center">
  <a href="https://github.com/Aymen-7a/Vortex-vpn/releases/latest/download/Vortex-VPN.apk"><strong>Download APK</strong></a> ·
  <a href="https://github.com/Aymen-7a/Vortex-vpn/releases/latest">Release notes</a> ·
  <a href="README.ar.md" lang="ar">العربية</a>
</p>

## First connection

Install the APK on **Android 9 or later**. In **Profiles**, add your server or import a profile from a trusted source. Select it, tap the power button on **Home** and approve Android’s VPN request.

## Features

- **Choose a protocol** such as SSH, OpenVPN (TCP or UDP), WireGuard, VLESS, VMess, Trojan or Shadowsocks.
- **Configure Xray** with WebSocket, HTTP Upgrade, XHTTP or gRPC. Add TLS and custom payloads where supported.
- **Search your profiles**, add formatted notes and select several profiles for a single backup.
- **Reconnect automatically** after a temporary interruption. Vortex checks that traffic flows through the tunnel before reporting a connection.
- **Read the SSH server greeting** in the connection log, even on a locked profile. For locked profiles, the greeting stays on screen and is excluded from copied logs.

## Protected files in 1.4

Choose encryption when sharing a profile or creating a backup. Add a strong password for sensitive data and send it separately. Keep the original file until you have tested a restore. Plain exports can contain credentials. Locked profiles are excluded from backups.

Protected files require the same publisher, build secret and any password you set. Version 1.4 uses a new format and cannot open older encrypted files. Ordinary profiles still work. [How protection works](gradle/PROTECTION.md)

## Build your own APK

Use Linux x86-64, JDK 21, Android SDK 36.1 and NDK 27.0.12077973. With your own signing key and random build secret, run `bash gradlew :app:assembleRelease` or choose **Actions → Build your own APK** in your repository. The [build guide](gradle/BUILD.md) covers Android Studio, the four GitHub secrets and the source dependencies.

[VortexCore](native/core/) · [GPL-3.0-or-later](LICENSE) · [Third-party notices](NOTICE)

Vortex VPN is based on [XiVPN](https://github.com/Exclude0122/xivpn).
