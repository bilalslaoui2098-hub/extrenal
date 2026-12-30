# VESPER

هذا هو المشروع الكامل لتطبيق VESPER: مشروع Xcode، واجهة التطبيق، خادم الترخيص المستقل، خادم المحتوى VesperDash، وSDK مستقل.

## البنية

- `ThreeOneOSFive/views`: واجهات التطبيق ونظام التصميم.
- `ThreeOneOSFive/helpers`: خدمات الملفات والمشاريع والتفعيل والأمان.
- `ThreeOneOSFive/Assets.xcassets`: الأيقونات والصور والخلفيات.
- `ThreeOneOSFive/Patches`: حزم patch المحلية.
- `ThreeOneOSFive/exploit` و`ThreeOneOSFive/kexploit`: ملفات الدعم الأصلية للمشروع.
- `ThreeOneOSFive.xcodeproj`: مشروع Xcode.
- `license-api/`: خادم ترخيص مستقل (Flask + SQLite + توقيع Ed25519) مع لوحة إدارة وشرح النشر في `license-api/DEPLOY.md`.
- `sdk/`: نسخة مستقلة من SDK مع شرح الدمج في `sdk/README.md`.
- `vesperdash/`: خادم المحتوى (catalog + patch sessions) الذي يستعمله التطبيق.
- `build_unsigned.sh`: بناء IPA غير موقّع على macOS.

## التفعيل والأمان

- أُزيل عميل التحقق عن بُعد من التطبيق. `VesperLicenseSDK.verify` يفشل مغلقاً، و`check` يرجع `false`: لا يُقبل أي مفتاح محلياً، ويبقى التفعيل غير متاح إلى أن يُربط verifier معتمد.
- خادم `license-api/` وSDK داخل `sdk/` باقيان كمكوّنين مستقلين، لكن التطبيق لم يعد يستدعيهما.
- خادم VesperDash منفصل عن التحقق من الترخيص؛ تكامل المحتوى/سياسة الإصدارات بقي كما هو. لا يوفّر التطبيق أي مسار محلي لتجاوز التحقق.
- **Anti-crack** (`VesperSecurity.swift` + `LicenseManager.swift`):
  - Anti-debug: `PT_DENY_ATTACH`، فحص `P_TRACED`، فحص اسم العملية الأب (debugserver / lldb / IDA / Frida / gdb / cycript)، ومتغيرات `DYLD_*`.
  - Anti-proxy: فحص إعدادات proxy في النظام (`CFNetworkCopySystemProxySettings`) ومتغيرات `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`.
  - Anti-IDA / Anti-Frida / Anti-Cycript / Anti-SSL-Kill-Switch: فحص الصور المحمّلة (`_dyld_image_name`) والملفات المشبوهة.
  - **Dead man switch**: عند كشف crack/debug/proxy/instrumentation، يمسح `LicenseManager` بيانات التفعيل من Keychain، يكتب قفل أمان، ويوقف التفعيل حتى إعادة تثبيت التطبيق.
- **Anti-clone**: الترخيص المحفوظ مربوط بهوية التطبيق (bundle id + executable + version + build).
- لم يعد بناء التطبيق يحقن token أو HMAC secret أو عناوين خادم الترخيص داخل `Info.plist`. إذا استُخدمت تلك القيم لخادم مستقل، احتفظ بها في إعداداته الآمنة ولا تضعها في المستودع أو السجلات.

## البناء

يتطلب بناء IPA جهاز macOS مع Xcode:

```bash
./build_unsigned.sh
```

بناء التطبيق لم يعد يحتاج `VESPER_PACKAGE_TOKEN` أو `VESPER_HMAC_SECRET` أو `VESPER_LICENSE_URL`، ولا يضمّن إعدادات خادم الترخيص في الـIPA. GitHub Actions ما زالت تختبر مكوّنات الخادم المستقلة، لكنها لا تمرر أسرار الترخيص إلى بناء التطبيق.

## License API / SDK المستقل

- خادم API: راجع `license-api/README.md` و`license-api/DEPLOY.md`. يخدم اللوحة على `/` و`/admin`، ويوفر `/api/admin/licenses/export` لتصدير المفاتيح إلى ملف `.txt`.
- اللوحة: زر **Export .txt** في تبويب Licenses يصدّر المفاتيح المفلترة، ونافذة إنشاء المفاتيح فيها **Download TXT**.
- SDK المستقل: راجع `sdk/README.md`. هذا المكوّن منفصل عن عميل التطبيق الذي أُزيل.

## VesperDash (خادم المحتوى)

راجع `vesperdash/README.md`. إعداداته في `/etc/vesperdash.env` تشمل `VESPERDASH_LICENSE_API_URL`, `VESPERDASH_PACKAGE_TOKEN`, `VESPERDASH_HMAC_SECRET`, و`VESPERDASH_PACKAGE_PASSWORDS`.

## ملاحظات

- أرشيف SDK القديم (M3SB) محذوف من المشروع.
- `design-backups/` نسخ تصميم قديمة غير مستعملة.
