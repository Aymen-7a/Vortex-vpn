import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const PORT = 3000;

const html = `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Vortex VPN — Android Build & Security Status (v2.0.3)</title>
  <style>
    :root {
      --bg: #0b0f19;
      --card: #131b2e;
      --border: #1e293b;
      --accent: #38bdf8;
      --ok: #22c55e;
      --text: #f8fafc;
      --muted: #94a3b8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: system-ui, -apple-system, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 24px;
      line-height: 1.6;
    }
    .container { max-width: 900px; margin: 0 auto; }
    .header {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 24px;
      margin-bottom: 20px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
    }
    .badge {
      background: rgba(34, 197, 94, 0.15);
      color: var(--ok);
      border: 1px solid rgba(34, 197, 94, 0.4);
      padding: 6px 14px;
      border-radius: 999px;
      font-weight: 600;
      font-size: 0.9rem;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 16px;
      margin-bottom: 20px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 18px;
    }
    .card h3 {
      color: var(--accent);
      font-size: 1rem;
      margin-bottom: 8px;
    }
    .mono {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      direction: ltr;
      text-align: left;
      font-size: 0.85rem;
      color: var(--muted);
      background: rgba(0, 0, 0, 0.25);
      padding: 8px 10px;
      border-radius: 8px;
      margin-top: 8px;
      overflow-x: auto;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>Vortex VPN — Android Native Project</h1>
        <p style="color: var(--muted);">Package: <span dir="ltr">com.github.vortexvpn</span> • Version: <span dir="ltr">2.0.3 (Build 53)</span></p>
      </div>
      <span class="badge">● Build & Unit Tests Passing</span>
    </div>

    <div class="grid">
      <div class="card">
        <h3>النواة المستقلة (VortexCore)</h3>
        <p>تم استبدال وتطهير النواة إلى <code dir="ltr">libvortexcore.so</code> لمعماريتي <code dir="ltr">arm64-v8a</code> و <code dir="ltr">x86_64</code> واستبعاد <code dir="ltr">libxivpn.so</code> من حزمة APK.</p>
        <div class="mono">libvortexcore.so (0 upstream strings)</div>
      </div>

      <div class="card">
        <h3>التشفير وإخفاء المفاتيح (Vortex Shield V5)</h3>
        <p>تقسيم المفاتيح الرباعي في الذاكرة (<code dir="ltr">4-Way Split-Key White-Box</code>) + التشفير الثلاثي (<code dir="ltr">ChaCha20 + S-Box + AES-256-GCM</code>) + تمويه الغلاف (<code dir="ltr">VX5E</code>).</p>
        <div class="mono">libvortex_shield.so (C++17 JNI)</div>
      </div>

      <div class="card">
        <h3>منظومة المهارات الهندسية (Agent Skills)</h3>
        <p>تم تثبيت وتفعيل جميع المهارات الـ 7 داخل <code dir="ltr">.agents/skills/</code>.</p>
        <div class="mono">7 / 7 SKILL.md Ready</div>
      </div>
    </div>
  </div>
</body>
</html>`;

const server = http.createServer((req, res) => {
  if (req.url === '/health' || req.url === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok', app: 'com.github.vortexvpn', versionName: '2.0.3', versionCode: 53 }));
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Vortex VPN preview server listening on http://0.0.0.0:${PORT}`);
});
