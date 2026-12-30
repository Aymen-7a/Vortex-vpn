<p align="center">
  <img src=".github/vortex.svg" alt="Vortex VPN" width="100%">
</p>

<div dir="rtl">

<p align="center">احفظ إعدادات اتصالك على أندرويد وبدّل بين الخوادم بسهولة.</p>
<p align="center">
  <a href="https://github.com/Aymen-7a/Vortex-vpn/releases/latest/download/Vortex-VPN.apk"><strong>تنزيل APK</strong></a> ·
  <a href="https://github.com/Aymen-7a/Vortex-vpn/releases/latest">ملاحظات الإصدار</a> ·
  <a href="README.md" lang="en">English</a>
</p>

## أول اتصال

ثبّت التطبيق على **أندرويد 9 أو أحدث**. من **الملفات**، أضف خادمك أو استورد ملف إعداد من مصدر موثوق. اختر الملف واضغط زر الاتصال في **الرئيسية**، ثم وافق على طلب أندرويد لإنشاء اتصال VPN.

## المزايا

- **اختر بروتوكول الاتصال** من بين SSH وOpenVPN عبر TCP أو UDP وWireGuard وVLESS وVMess وTrojan وShadowsocks.
- **اختر طريقة النقل في Xray** من بين WebSocket وHTTP Upgrade وXHTTP وgRPC، مع إمكانية استخدام TLS وPayload مخصّص حسب دعم الخادم.
- **ابحث في ملفاتك** وأضف ملاحظات منسّقة، وحدّد عدة ملفات لنسخها احتياطيًا.
- **يُعيد التطبيق الاتصال تلقائيًا** بعد الانقطاع المؤقت، ويتحقق من مرور البيانات عبر النفق قبل إعلان نجاح الاتصال.
- **اقرأ رسالة خادم SSH** في سجل الاتصال حتى مع الملفات المقفلة. تظهر الرسالة في هذه الملفات على الشاشة فقط، وتُستبعد عند نسخ السجل.

> **احفظ النسخ الاحتياطية في مكان خاص.** قد تحتوي على بيانات دخول غير مشفّرة. الملفات المقفلة مستثناة من النسخ.

[دليل البناء](gradle/BUILD.md) · [المحرك](native/core/) · [الترخيص](LICENSE) · [حقوق المكوّنات](NOTICE)

تطبيق Vortex VPN مبني على [XiVPN](https://github.com/Exclude0122/xivpn).

</div>
