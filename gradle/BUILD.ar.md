<div dir="rtl">

# بناء نسختك من Vortex VPN

[English](BUILD.md) · [كيف تعمل الحماية](PROTECTION.md)

استخدم مفتاح توقيع وسرّ بناء خاصّين بمشروعك. احتفظ بنسخة آمنة منهما خارج المستودع. يحتاج أندرويد إلى التوقيع نفسه لتثبيت التحديث، وتحتاج الملفات المحمية إلى التوقيع وسرّ البناء نفسيهما. لا يمكن لنسختك استبدال نسخة بتوقيع مختلف تحمل معرّف التطبيق نفسه.

## المتطلبات

استخدم Linux بمعمارية x86-64 وJDK 21 وأدوات سطر الأوامر في Android SDK. ثبّت Git وBash وGCC وG++ وmake وPerl وpatch وcurl وtar وOpenSSL، واضبط `ANDROID_HOME`. نفّذ الأوامر التالية من المجلد الرئيسي للمشروع.

</div>

```bash
git submodule update --init --recursive
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --install \
  "platforms;android-36.1" "build-tools;36.0.0" "ndk;27.0.12077973" platform-tools
```

<div dir="rtl">

يتطلّب البناء الأول اتصالًا بالإنترنت. يجهّز [سكربت البناء](../native/core/prepare-go.sh) إصدار Go 1.26.4 ويتحقّق منه تلقائيًا. شيفرة التطبيق والتشفير والتعديلات على المحرّكات موجودة في هذا المستودع. تُجلب المكتبات من Google وMaven Central، وتعتمد المحرّكات على [وحدات Go](../native/core/go.sum) و[HEV](../native/core/hev/sources.lock) و[OpenVPN](../native/core/openvpn/build.sh). لا تحتاج إلى مستودع خاص أو مفاتيح الناشر الأصلي.

## إنشاء المفاتيح مرة واحدة

اختر مجلدًا خاصًا جديدًا خارج المشروع، وكلمة مرور طويلة وفريدة. يستخدم ملف PKCS12 في هذا المثال كلمة المرور نفسها للمخزن والمفتاح. لا ترفع الملفات الناتجة إلى Git ولا تضع قيمها في السجلات أو المحادثات.

</div>

```bash
umask 077
keys="$HOME/.config/vortex-publisher"
mkdir -p "$keys"
test -e "$keys/build.hex" || openssl rand -hex 32 > "$keys/build.hex"
keytool -genkeypair -storetype PKCS12 -keystore "$keys/upload.p12" -alias upload \
  -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=My Android Publisher"
```

<div dir="rtl">

## البناء محليًا أو عبر Android Studio

نفّذ الأوامر التالية في كل جلسة بناء. يتكوّن سرّ البناء من 32 إلى 128 بايت عشوائيًا، تُكتب بصيغة HEX بطول زوجي من 64 إلى 256 خانة من دون البادئة `0x`.

</div>

```bash
keys="$HOME/.config/vortex-publisher"
export KEYSTORE_PATH="$keys/upload.p12"
export VORTEX_BUILD_SECRET_HEX="$(cat "$keys/build.hex")"
read -rs -p "Keystore password " VORTEX_STORE_PASSWORD && echo
export VORTEX_STORE_PASSWORD VORTEX_KEY_PASSWORD="$VORTEX_STORE_PASSWORD"
bash gradlew --no-daemon :app:assembleRelease
```

<div dir="rtl">

تجد الملف في `app/build/outputs/apk/release/app-release.apk`. لاستخدام Android Studio شغّله من الطرفية نفسها، وافتح مجلد المشروع واختر JDK 21 لتشغيل Gradle، ثم نفّذ `:app:assembleRelease`. يقرأ البناء شهادة توقيعك تلقائيًا، وإعادة التوقيع بعد البناء تغيّر هوية النسخة.

تُشغّل مهمة `:app:assembleRelease` أداة R8 ثم [تفحص حزمة التطبيق](../buildSrc/src/main/java/vortex/verification/ReleasePackage.java) بحثًا عن بيانات البناء وأدوات الاختبار التي قد تُضمَّن بالخطأ. احتفظ بملف مطابقة الأسماء في `app/build/outputs/mapping/release/` لديك لتحليل تقارير الأعطال. انشر ملف APK وحده.

## البناء على GitHub

1. ضع الشيفرة التي راجعتها في الفرع الافتراضي لمستودعك وفعّل Actions. احصر صلاحية الكتابة في الأشخاص الموثوقين.
2. افتح **Settings → Secrets and variables → Actions** وأضف القيم الأربع ضمن **Repository secrets**.

| الاسم | القيمة |
| --- | --- |
| `VORTEX_BUILD_SECRET_HEX` | محتوى ملف `build.hex` |
| `VORTEX_KEYSTORE_BASE64` | محتوى ملف `upload.b64` بعد إنشائه محليًا بالأمر `base64 -w0 "$keys/upload.p12" > "$keys/upload.b64"` |
| `VORTEX_STORE_PASSWORD` | كلمة مرور مخزن المفاتيح |
| `VORTEX_KEY_PASSWORD` | كلمة مرور المفتاح المسمّى `upload` |

3. شغّل **Actions → Build your own APK → Run workflow** على الفرع الافتراضي. نزّل `signed-apk` خلال سبعة أيام للحصول على التطبيق الموقّع وملف `SHA256SUMS`.

يستخدم [مسار بناء النسخ المستقلة](../.github/workflows/independent.yml) مفتاحًا مؤقتًا لتحضير الاعتماديات، ثم يتحقّق [سكربت التوقيع](ci-sign.sh) من تطابق شهادة المخزن وبصمة التطبيق وتوقيع الملف النهائي. يملك المسار صلاحية قراءة المستودع فقط ولا ينشر إصدارًا عامًا.

## الاختبارات والتحديثات

- للتطوير استخدم سرّ اختبار مستقلًا وملف `debug.keystore` قياسيًا في مجلد المشروع، باسم مفتاح `androiddebugkey`. شغّل `bash gradlew :app:assembleDebug`.
- شغّل اختبارات الوحدة بالأمر `bash gradlew :app:testDebugUnitTest`، واختبارات الجهاز على محاكي Android 35 بالأمر `bash gradlew :app:connectedDebugAndroidTest`. راجع [اختبارات المحرّكات](../native/core/README.md#testing-the-tunnels) لفحص البروتوكولات.
- يستخدم [فحص نسخة Release](../.github/scripts/verify-release.sh) مفاتيح مؤقتة على محاكي Android 35 معزول. تفتح [أداة اختبار منفصلة](../app/src/releaseTest/java/com/github/vortexvpn/verify/ReleaseSharingSmoke.java) المحرّر وتختبر استيراد الرابط المختصر والمرفق المشفّر عبر واجهة التطبيق، وتحتفظ بطلب المشاركة داخل الاختبار.
- يحدّد `vortexVersion` في [gradle.properties](../gradle.properties) رقم النسخة التجريبية. رقم 1.5 الداخلي هو 10005، يليه 1.6 برقم 10006. تحمل الإصدارات المستقرة أرقامًا صحيحة. يحذف إلغاء التثبيت الملفات المحلية ومفتاح الجهاز.

</div>
