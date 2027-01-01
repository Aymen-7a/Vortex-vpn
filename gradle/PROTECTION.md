# Protected profiles in 1.4

<div dir="rtl">

## ماذا تحمي هذه النسخة؟

- **الملفات والروابط** تستخدم صيغة V6. لاستعادة نسخة احتياطية على هاتف آخر، استخدم تطبيقًا من الناشر نفسه له سرّ البناء نفسه وأدخل كلمة المرور إن حدّدتها. إذا ربط المنشئ الملف بجهاز معيّن يبقى هذا القيد ساريًا.
- **القفل** يتيح استخدام الإعداد ويمنع إعادة تصديره. يحمي Android Keystore مفتاح كل إعداد مقفل محليًا. تبقى الملاحظات المخصّصة للمستخدم مرئية. لا تنقل قاعدة البيانات يدويًا ولا تعتمد على بقاء مفتاح الجهاز بعد إزالة التطبيق.
- **التوافق** لا تُفتح البيانات المحمية القديمة من الإصدار 1.3 أو ما قبله. احتفظ بنسخة عادية آمنة من إعداداتك الأصلية إذا احتجت إليها. لا يحوّل التطبيق فشل التحقق إلى تصدير عادي.
- **حدود الحماية** إذا تعذّر التحقق من توقيع التطبيق تتوقف العمليات المحمية وتبقى الملفات العادية متاحة. تعمل النسخة المستقلة بمفاتيحها الخاصة. لا يمكن ضمان منع التعديل على جهاز يسيطر عليه طرف آخر. لكلمات المرور القوية قيمة خاصة لأنها لا تُضمَّن في التطبيق. لا يمكن استعادة كلمة مرور مفقودة من التطبيق.

</div>

## Which data travels?

| Data | Result |
| --- | --- |
| Standard link or plain backup | May include credentials. No publisher verification is required. |
| V6 file or link | Requires the same application ID, signing certificate and build secret. A password, expiry or device restriction also applies when configured. |
| Password-protected personal backup | Protects the exported file. Restoring it does not automatically make editable profiles read-only. |
| Locked profile on a device | Its local key is tied to that installation. Locked profiles cannot be re-exported. Keep the original protected file for an allowed re-import. |
| Pre-1.4 protected data | Unsupported. The reader does not treat an older protected format as plain data. |

## Implementation

[The build](../app/build.gradle.kts) reads a random secret represented in hexadecimal and pins the public certificate of the selected signing key. [The identity check](../app/src/main/java/com/github/vortexvpn/service/sharing/identity/InstalledSigner.java) compares the current single signer, installed package, version and base APK. Missing or conflicting evidence blocks protected operations. This is separate from application startup and ordinary imports.

[V6](../app/src/main/java/com/github/vortexvpn/service/sharing/VortexCryptoEngine.java) uses AES-256-GCM with a fresh 96-bit nonce and 128-bit tag. HKDF-SHA-256 derives separate keys for files and links with a fresh 32-byte salt and publisher identity. A supplied password contributes an additional PBKDF2-HMAC-SHA-256 input with 600,000 iterations. The authenticated header includes the format, purpose, policy, timestamps, salt and nonce. The [archive](../app/src/main/java/com/github/vortexvpn/service/sharing/VortexFileCodec.java) carries a small manifest and an encrypted envelope. Archive checksums alone do not authenticate data.

[Local storage](../app/src/main/java/com/github/vortexvpn/service/sharing/LockedProfileVault.java) uses a fresh random key per locked profile. An AES-GCM key held by [Android Keystore](../app/src/main/java/com/github/vortexvpn/service/sharing/DeviceVaultKey.java) wraps that record key. Hardware backing depends on the device. Public notes, labels and the SSH server greeting are intended for the user. Do not put credentials in them.

## Limits

The format and algorithms are public. An offline client must process configuration data to establish a connection. Local checks cannot guarantee protection against a party controlling the running device. A build secret embedded in derived form is insufficient by itself for that guarantee. For sensitive exports, use a unique high-entropy password sent separately. The app has no password recovery service. A policy that requires external authorization would also need a trusted service holding key material outside the client.
