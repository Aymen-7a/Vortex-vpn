# AGENT.md — Master Engineering Blueprint for "Vortex VPN" (Based on XiVPN)

## 1. STRICT MANDATES & ZERO-TOLERANCE RULES (READ CAREFULLY)
1. **First-Time Perfection:** The project owner is NOT a programmer and will compile your output directly via GitHub Actions / Gradle. Your code MUST compile and run with **ZERO errors on the very first attempt**.
2. **NO Dummy UI & NO Fake Logic:** You are strictly forbidden from building UI elements that are not wired to working backend logic. Every single button, chip, input box, and toggle MUST actively control the underlying `LocalTunnelEngine` and Xray JSON generator.
3. **100% Clean, Minimalist UI (NO Hints, NO Clutter, NO Test Artifacts):**
   - **NEVER** put instructional paragraphs, helper hints, or example texts under input fields (e.g., do NOT add texts like *"Use host:port, e.g. v2ray.example.com:443"* or *"Add user:pass@host:port"*).
   - **NEVER** put test buttons, debug labels, developer notes, or placeholder strings anywhere in the UI.
   - Keep the interface ultra-clean: only Material cards, toggle chips, clean text fields with floating labels (`TextInputLayout`), dropdowns, and switches.
4. **No Truncated Code:** Never write `// TODO`, `// ... existing code ...`, or partial files. Output every created or modified file in its entirety with the exact `FILE PATH:` header above it.
5. **Preserve Native Layer (`libxivpn.so`):** Do NOT touch the Go/C++ native folder (`libxivpn/`). Keep the Java/Kotlin package namespace strictly as **`cn.gov.xivpn2`** so JNI bindings and Gradle build work out of the box.

---

## 2. APP REBRANDING TO "VORTEX VPN"
- Change the visible application name in `app/src/main/res/values/strings.xml` (and any localized `strings.xml`) from `XiVPN` to **`Vortex VPN`**.
- Update any UI title bar or About text referencing `XiVPN` to **`Vortex VPN`**.

---

## 3. EXACT UI DESIGN & DYNAMIC BEHAVIOR (DARKTUNNEL-STYLE CLEAN UI)

When adding or editing a V2Ray/Xray proxy profile (VMess, VLESS, Trojan, Shadowsocks), structure the configuration screen cleanly with the following interactive behavior:

### 3.1. "الطريقة" (Tunnel Method) Card — Multi-Select Toggle Chips
At the top of the proxy editor screen, place a clean card titled **"الطريقة" (Method)** containing two independent, checkable Material Chip buttons (`checkable="true"`) side-by-side:
1. **`Payload`** (Chip 1)
2. **`TLS`** (Chip 2)

*Crucial Interaction Rule:* These two chips are **NOT** mutually exclusive radio buttons! The user can select:
- Neither (Standard V2Ray mode)
- **`Payload` only**
- **`TLS` only**
- **Both `Payload` AND `TLS` simultaneously!**

### 3.2. Dynamic Card & Field Visibility (Clean Fields Without Helper Subtexts)
Depending on which chips are active, dynamically show/hide the tunnel fields inside a clean card immediately below the "الطريقة" card:

1. **When `Payload` Chip is ACTIVE (checked):**
   Show the following fields cleanly (NO helper/instructional text below them):
   - **`Payload مخصص` (Custom Payload):** Multi-line `TextInputEditText` inside a `TextInputLayout` (allows writing full HTTP payloads like `GET / HTTP/1.1[crlf]...`).
   - **`وكيل بعيد` (Remote Proxy):** Single-line `TextInputEditText` inside a `TextInputLayout`. Accepts empty (direct connection), `host:port`, `[ipv6]:port`, or `user:pass@host:port`.

2. **When `TLS` Chip is ACTIVE (checked) — whether alone or together with `Payload`:**
   Show the following TLS fields cleanly (either in the same Tunnel card below `وكيل بعيد` when `Payload` is also active, or in its own card if only `TLS` is active):
   - **`SNI (Server Name Indication)`:** Single-line `TextInputEditText` inside a `TextInputLayout`.
   - **`إصدار SNI` (TLS Version):** Dropdown / Spinner with options: `Default`, `TLSv1.2`, `TLSv1.3`.
   - **`السماح بغير الآمن` (Allow Insecure):** Clean `SwitchMaterial` / `SwitchCompat` (Default: **`true` / Checked**).

3. **Server & Account Cards (الخادم والحساب والناقل):**
   - Keep the server configuration clean: supports entering `host:port` (or separate host and port fields cleanly) and password/UUID.
   - Include a clean **Mux (`تفعيل Mux`)** switch (defaulting to `true` when `Payload` is active) and a collapsible/clean **Fragment (`إعدادات التجزئة`)** section (`Packets`, `Length`, `Interval`, plus `Payload Fragmentation`).

---

## 4. THE BACKEND ENGINE (`LocalTunnelEngine.java`) — FULL PROTOCOL MATRIX

You must create `app/src/main/java/cn/gov/xivpn2/tunnel/LocalTunnelEngine.java` and wire it into the VPN service lifecycle before Xray-core starts.

### 4.1. How Xray-Core Connects to `LocalTunnelEngine`
When a proxy profile has **`Payload` enabled** OR **`TLS` enabled** (or a Remote Proxy configured):
1. `LocalTunnelEngine` starts a local `ServerSocket` on `127.0.0.1` (port `0` -> auto-assigned ephemeral port `localPort`).
2. In the generated Xray JSON outbound for that proxy:
   - Set Xray's outbound server address to `"127.0.0.1"` and port to `localPort`.
   - Because `LocalTunnelEngine` performs the outer transport handshake (HTTP Payload injection, Proxy tunneling, and/or TLS+SNI wrapping) and strips the HTTP upgrade headers, Xray must communicate over the resulting raw stream: set Xray's `streamSettings.network = "tcp"` and `streamSettings.security = "none"`.
   - If `mux` is enabled, include `"mux": { "enabled": true, "concurrency": 8 }` on the Xray outbound so Xray multiplexes all connections over the single injected tunnel!

### 4.2. The 4 Execution Modes Inside `LocalTunnelEngine`
For every incoming socket from Xray on `127.0.0.1:localPort`, `LocalTunnelEngine` executes the exact network state machine based on the active chips (`usePayload`, `useTls`) and whether `remoteProxy` (`وكيل بعيد`) is filled:

#### Parse `remoteProxy` (`وكيل بعيد`) First:
- If `remoteProxy` is non-empty, parse it safely:
  - Support `host:port`, `[ipv6]:port`, and `user:pass@host:port`.
  - If `user:pass@` is present, extract `proxyUser` and `proxyPass` and generate the header `Proxy-Authorization: Basic <Base64(user:pass)>`.
- Determine **Initial TCP Target (`connectHost`, `connectPort`)**:
  - If `remoteProxy` is provided -> connect TCP socket to `proxyHost:proxyPort`.
  - If `remoteProxy` is empty -> connect TCP socket directly to `serverHost:serverPort`.

#### State Machine After TCP Connect:
- **MODE A: `Payload = ON`, `TLS = OFF`**
  1. Connect plain TCP to Initial TCP Target (`proxyHost:proxyPort` or `serverHost:serverPort`).
  2. Format and send the `Custom Payload` (injecting `Proxy-Authorization` if proxy credentials exist and aren't already in the payload).
  3. Run the **Smart HTTP Response Eater**: read response headers byte-by-byte until the final `101 Switching Protocols` (or `200 Connection established` / `200 OK`) header ends (`\r\n\r\n`), properly skipping intermediate pipelined responses (such as the first response of a double `[crlf][crlf]` payload!).
  4. Immediately pipe raw bidirectional bytes between Xray's local socket and the remote socket.

- **MODE B: `Payload = OFF`, `TLS = ON`**
  1. Connect plain TCP to Initial TCP Target.
  2. If `remoteProxy` is provided and `Custom Payload` is off, send a standard `CONNECT [serverHost]:[serverPort] HTTP/1.1\r\nHost: [serverHost]:[serverPort]\r\n\r\n` and consume the `200` response (unless `proxyPort == 443` or direct TLS proxy, in which case try direct TLS handshake, with fallback).
  3. Wrap the socket in `SSLSocket` using custom `SNI` (`sniHost`), selected TLS protocol version (`Default` -> `TLSv1.2, TLSv1.3`, or specific `TLSv1.2` / `TLSv1.3`), and permissive `X509TrustManager` if `allowInsecure == true`.
  4. Pipe bidirectional bytes between Xray and `SSLSocket`.

- **MODE C: `Payload = ON` AND `TLS = ON` (Both Active Together)**
  This supports both **SSL+Payload** (TLS handshake first, then HTTP Payload inside TLS) AND **Proxy -> SSL -> Payload**:
  1. **Sub-mode C1 (`remoteProxy` is EMPTY, or `remoteProxy` port is 443, or payload does NOT start with `CONNECT` / `[proxy_first]`):**
     - Connect TCP to target (`proxyHost:proxyPort` if set, else `serverHost:serverPort`).
     - Wrap TCP socket immediately into `SSLSocket` with custom `SNI`, `TLS Version`, and `allowInsecure`.
     - Send the formatted `Custom Payload` **inside** the encrypted `SSLSocket` stream!
     - Consume HTTP response header(s) inside the `SSLSocket` until `101`/`200` (`\r\n\r\n`).
     - Pipe bidirectional bytes between Xray and `SSLSocket`.
  2. **Sub-mode C2 (`remoteProxy` is SET on a non-443 port AND payload contains `[ssl_split]` or starts with `CONNECT`):**
     - Split payload at `[ssl_split]` (if present): send Stage-1 payload over plain TCP to the proxy, consume proxy's `200`/`101` response, then wrap the socket in `SSLSocket` with custom `SNI`, then send Stage-2 payload over TLS and consume `101` response!
     - *Smart Fallback:* If in Sub-mode C1 the initial direct TLS handshake on a non-443 `remoteProxy` fails with an `SSLException`, automatically retry the connection by sending the `Custom Payload` over plain TCP first, consuming the `101`/`200` HTTP response, and then wrapping the upgraded socket in `SSLSocket` with `SNI`! This guarantees 100% compatibility with every ISP proxy setup in the world.

---

## 5. PAYLOAD ENGINE MACROS & BYTE-PERFECT RESPONSE CONSUMPTION

### 5.1. Supported Payload Placeholders
Inside `LocalTunnelEngine.sendPayload()`, replace the following placeholders (case-insensitive):
- `[host]` -> `serverHost` (the V2Ray server host)
- `[port]` -> `String.valueOf(serverPort)`
- `[host_port]` -> `serverHost + ":" + serverPort`
- `[sni]` -> configured `sni` (or `serverHost` if empty)
- `[protocol]` -> `"HTTP/1.1"`
- `[ua]` or `[user-agent]` -> `"Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"`
- `[crlf]` -> `"\r\n"`
- `[lf]` -> `"\n"`
- `[cr]` -> `"\r"`
- `[split]` or `[delay_split]` -> Flush current bytes to socket, `Thread.sleep(150)`, then send next segment.
- `[instant_split]` -> Flush current bytes to socket immediately, then send next segment.
- **Custom HTTP Verbs:** Never restrict or validate the HTTP verb! Payloads starting with `CF-RAY /path/ HTTP/1.1`, `ACL`, `MOVE`, `PATCH`, `GET`, `POST`, `CONNECT`, etc. must be transmitted verbatim as raw UTF-8 bytes.
- **Auto-Append `\r\n\r\n` Safety:** If the user's processed payload does not end with `\r\n\r\n` (e.g., they forgot the trailing `[crlf][crlf]`), append `\r\n\r\n` automatically so the socket never hangs waiting for end-of-headers.

### 5.2. Byte-By-Byte Pipelined Response Eater (CRITICAL)
When a payload contains two pipelined HTTP requests separated by `\r\n\r\n` (for example:
`GET / HTTP/1.1[crlf]Host: smarty.uk[crlf][crlf]CF-RAY /14021/ HTTP/1.1[crlf]Host: [host][crlf]Upgrade: websocket[crlf][crlf]`),
the proxy server sends **two HTTP responses back-to-back**:
- Response 1: e.g., `HTTP/1.1 200 OK` or `301` or `400` (from `smarty.uk`), possibly with a `Content-Length` body.
- Response 2: `HTTP/1.1 101 Switching Protocols` (from the V2Ray server).

Your `consumeHttpHandshakeResponses(InputStream in, String rawPayload)` method MUST:
1. Read header bytes **one byte at a time** until `\r\n\r\n` is matched (NEVER read a large `byte[4096]` chunk directly from `InputStream`, because that would swallow the first bytes of the V2Ray/Trojan binary stream that immediately follow `\r\n\r\n`!).
2. Check the status line of the header just read:
   - If it contains `" 101 "` or `"101 Switching"` or `"200 Connection established"`, STOP reading immediately and return! The stream is now aligned at byte 0 of the V2Ray protocol.
   - If the payload has multiple requests (detected by multiple HTTP request headers in `rawPayload`) and the first response is NOT `101`:
     - Parse `Content-Length` (if present and `< 131072`) and skip exactly those body bytes.
     - Loop to read the next HTTP response header until `" 101 "` is reached (up to 4 headers max).
   - If the payload is a single request and returns `" 200 "`, return immediately.

---

## 6. `darktunnel://` & SHARE LINK IMPORT SUPPORT
Update the clipboard/URI import logic so pasting a `darktunnel://...` link automatically decodes the Base64 payload (handling both standard Base64 and URL-safe Base64, with or without padding) and imports the server into Vortex VPN:
- Parse `type` (`TROJAN`, `VMESS`, `VLESS`) and `name`.
- Extract `v2rayConfig` (`host`, `port`, `uuid`, `tls`, `mux`).
- Extract `injectConfig` (`enabled`, `mode`, `serverNameIndication`, `proxyHost`, `proxyPort`, `payload`).
- Automatically set:
  - `usePayload = injectConfig.enabled && payload != null && !payload.isEmpty()`
  - `useTls = v2rayConfig.tls || (injectConfig.mode != null && injectConfig.mode.contains("SSL"))`
  - `remoteProxy = (proxyHost != null && !proxyHost.isEmpty()) ? (proxyHost + ":" + proxyPort) : ""`
  - `sni = injectConfig.serverNameIndication`
  - `customPayload = injectConfig.payload`
  - `allowInsecure = true`
  - `muxEnabled = v2rayConfig.mux`

---

## 7. SELF-VERIFICATION & SILENT PRE-OUTPUT VALIDATION PROTOCOL
Before you output a single line of code, you MUST mentally compile and verify your changes against the entire provided `xivpn_codebase.txt`:
1. **Database / Storage Compatibility:** Check how XiVPN stores proxies (Room Database / JSON / SharedPreferences). If Room `@Entity` is used, either add the new columns with a proper migration / `fallbackToDestructiveMigration()` OR serialize the new tunnel fields cleanly inside the existing config JSON/map column so the app NEVER crashes on upgrade or launch!
2. **Resource ID Verification:** Every `@id/...`, `@layout/...`, and `@string/...` referenced in your Java/Kotlin files MUST exist in the XML files you output.
3. **Thread Safety:** Never open a `Socket` or `ServerSocket` on the Android Main UI Thread.
4. **VPN Loop Prevention:** Ensure sockets opened by `LocalTunnelEngine` bypass the VPN TUN interface (verify that XiVPN's `VpnService` calls `builder.addDisallowedApplication(getPackageName())`; if it doesn't, ensure `addDisallowedApplication(getPackageName())` is added to the `VpnService.Builder`).
5. **No UI Artifacts:** Double-check all XML layouts and `strings.xml` to confirm there are NO helper descriptions under inputs, NO test buttons, and the app name is **`Vortex VPN`**.