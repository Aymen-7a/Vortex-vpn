import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const PORT = 3000;
const ROOT_DIR = '/app/applet';

function getBuildVersionInfo() {
  try {
    const gradleFile = fs.readFileSync(path.join(ROOT_DIR, 'app/build.gradle.kts'), 'utf8');
    const versionNameMatch = gradleFile.match(/versionName\s*=\s*"([^"]+)"/);
    const versionCodeMatch = gradleFile.match(/versionCode\s*=.*?:\s*(\d+)/);
    return {
      versionName: versionNameMatch ? versionNameMatch[1] : '2.0.8',
      versionCode: versionCodeMatch ? versionCodeMatch[1] : '58',
    };
  } catch {
    return { versionName: '2.0.8', versionCode: '58' };
  }
}

function getApkStats() {
  const candidates = [
    path.join(ROOT_DIR, '.build-outputs/app-debug.apk'),
    path.join(ROOT_DIR, 'app/build/outputs/apk/debug/app-debug.apk'),
  ];
  for (const filePath of candidates) {
    try {
      const stat = fs.statSync(filePath);
      if (stat.isFile()) {
        return {
          exists: true,
          path: filePath,
          sizeMb: (stat.size / (1024 * 1024)).toFixed(2),
          updatedAt: stat.mtime.toISOString(),
        };
      }
    } catch {
      // ignore
    }
  }
  return { exists: false, path: null, sizeMb: '0.00', updatedAt: null };
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

  if (url.pathname === '/health' || url.pathname === '/api/status') {
    const version = getBuildVersionInfo();
    const apk = getApkStats();
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(
      JSON.stringify({
        status: 'ok',
        applicationId: 'com.github.vortexvpn',
        ...version,
        apkReady: apk.exists,
        apkSizeMb: apk.sizeMb,
        apkUpdatedAt: apk.updatedAt,
      })
    );
    return;
  }

  if (url.pathname === '/download/app-debug.apk') {
    const apk = getApkStats();
    if (!apk.exists || !apk.path) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('APK build artifact not found.');
      return;
    }
    const stat = fs.statSync(apk.path);
    res.writeHead(200, {
      'Content-Type': 'application/vnd.android.package-archive',
      'Content-Disposition': 'attachment; filename="VortexVPN-debug.apk"',
      'Content-Length': stat.size,
    });
    fs.createReadStream(apk.path).pipe(res);
    return;
  }

  const version = getBuildVersionInfo();
  const apk = getApkStats();

  const html = `<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Vortex VPN v${version.versionName} (Build ${version.versionCode}) — V8 Engine</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #080b12;
      --card: #101624;
      --border: #1e293b;
      --accent: #10b981;
      --accent-cyan: #06b6d4;
      --text: #f8fafc;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top, #0f172a 0%, var(--bg) 70%);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .panel {
      max-width: 720px;
      width: 100%;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 18px;
      padding: 28px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.55);
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 18px;
      margin-bottom: 20px;
    }
    .title {
      font-size: 1.5rem;
      font-weight: 700;
      margin: 0;
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .badge {
      background: rgba(16, 185, 129, 0.14);
      color: var(--accent);
      border: 1px solid rgba(16, 185, 129, 0.35);
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.85rem;
      font-weight: 600;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 14px;
      margin-bottom: 22px;
    }
    .stat {
      background: rgba(15, 23, 42, 0.7);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
    }
    .stat-label {
      color: var(--muted);
      font-size: 0.8rem;
      margin-bottom: 6px;
    }
    .stat-value {
      font-size: 1.05rem;
      font-weight: 600;
      direction: ltr;
      text-align: right;
    }
    .features {
      background: rgba(15, 23, 42, 0.55);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 20px;
      margin-bottom: 22px;
    }
    .features h2 {
      font-size: 1rem;
      margin: 0 0 10px 0;
      color: var(--accent-cyan);
    }
    .features ul {
      margin: 0;
      padding-right: 18px;
      color: #cbd5e1;
      font-size: 0.92rem;
      line-height: 1.7;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
      justify-content: space-between;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      background: linear-gradient(135deg, var(--accent), var(--accent-cyan));
      color: #04131a;
      font-weight: 700;
      text-decoration: none;
      padding: 12px 22px;
      border-radius: 10px;
      font-size: 0.95rem;
    }
    .meta {
      color: var(--muted);
      font-size: 0.82rem;
      direction: ltr;
    }
  </style>
</head>
<body>
  <div class="panel">
    <div class="header">
      <h1 class="title">⚡ Vortex VPN — V8 Engine</h1>
      <span class="badge">v${version.versionName} (Build ${version.versionCode}) جاهز</span>
    </div>

    <div class="grid">
      <div class="stat">
        <div class="stat-label">معرف الحزمة (Package ID)</div>
        <div class="stat-value">com.github.vortexvpn</div>
      </div>
      <div class="stat">
        <div class="stat-label">النواة الأصلية (Native Core)</div>
        <div class="stat-value">libvortexcore.so + libhev-socks5-tunnel.so</div>
      </div>
      <div class="stat">
        <div class="stat-label">حجم حزمة APK المترجمة</div>
        <div class="stat-value">${apk.exists ? apk.sizeMb + ' MB' : 'Building...'}</div>
      </div>
    </div>

    <div class="features">
      <h2>حالة النواة والتحديثات المفعّلة في الإصدار ${version.versionName}:</h2>
      <ul>
        <li>ترحيل كامل لحقل <code>allowInsecure=1</code> إلى <code>pinnedPeerCertSha256</code> (pcs) و <code>verifyPeerCertByName</code> (vcn) في إعدادات <code>streamSettings.tlsSettings</code> لبروتوكولات VLESS و Trojan و VMess.</li>
        <li>معالجة فورية لنطاقات Bug Host و <code>sslip.io</code> و <code>nip.io</code> من أول محاولة اتصال مع الحفاظ على ترويسة SNI و Host/Authority.</li>
        <li>دعم كامل لنواقل gRPC و XHTTP و WebSocket و HTTPUpgrade و REALITY وبروتوكول Shadowsocks (2022/AEAD/Legacy).</li>
      </ul>
    </div>

    <div class="actions">
      ${
        apk.exists
          ? `<a class="btn" href="/download/app-debug.apk">تحميل حزمة APK (v${version.versionName})</a>`
          : `<span class="meta">APK build in progress...</span>`
      }
      <span class="meta">${apk.updatedAt ? 'Last build: ' + apk.updatedAt : ''}</span>
    </div>
  </div>
</body>
</html>`;

  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Vortex VPN dev preview server listening on http://0.0.0.0:${PORT}`);
});
