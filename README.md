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

> **Keep backups private.** They can contain unencrypted credentials. Locked profiles are excluded.

[Build guide](gradle/BUILD.md) · [VortexCore](native/core/) · [GPL-3.0-or-later](LICENSE) · [Third-party notices](NOTICE)

Vortex VPN is based on [XiVPN](https://github.com/Exclude0122/xivpn).
