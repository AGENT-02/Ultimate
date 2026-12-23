# STATUS — SnapPlusAttest

## الإصدار الحالي: 1.1

### اللي اتغير في 1.1
- اتضافت 6 ملفات جديدة: `SPCore.h/.m` (هيلبرز + ماركرز + swizzling + لوج)،
  `SPArgos.m` (argocap)، `SPTelemetry.m` (attestshield/blizzshield/screenshield/
  attesttrace)، `SPIdentity.m` (devshield/namestrip)، `SPCloak.m` (cloak/audit/
  frtrace/kcdump/headerclean)، `SPBoot.m` (dispatcher).
- `SnapPlusAttest.m` بقى بينده `SPBootInstall()` بدل 4 installers بس.
  لو SnapKM موجود بيشتغل لوحده، وطبقتنا بتشتغل فوقه بماركر `sp_both`.
- `build.sh` + `Makefile`: الملفات الجديدة + `-framework Security` +
  `-fvisibility=hidden -Wl,-x -Wl,-dead_strip` (دي اللي بتعمل symcloak/sigcloak
  فعليًا — إخفاء الرموز شغل linker مش hook).
- `README_AR.md`: قسم v1.1 كامل (خريطة المراحل + الماركرز + الحدود).

### اتأكدت منه
- كل الدوال المستخدمة ليها تعريف (فحص آلي للـ headers والـ statics).
- توازن الأقواس في كل الملفات.
- ترتيب التثبيت مبني على اعتماديات حقيقية (identity قبل seal، shield قبل export).

### **متحققش منه** (مهم)
- **مفيش build اتجرب** — مفيش iOS SDK في بيئة الكتابة. لو ظهر خطأ compile
  ابعته وأنا أظبطه فورًا.
- **مفيش اختبار على جهاز** — الهوكات مبنية على تفكيك `SnapKM` 12.0.6
  (md5 `98f01de51dc06837c63474ca137c9097`)، مش على تشغيل حقيقي.

### اتقصّى واتساب
- `onetapoff` — مش متعمول (الـ selector مش معروف).
- `sigcloak`/`symcloak`/`headerclean` — اتحلّوا على مستوى linker مش runtime.
- شاشة «unusual activity» — فلاج سيرفر على الحساب، مش حاجة الـ dylib بيرفعها.

### الخطوة الجاية
1. build عندك (أو من GitHub Actions) وابعتلي أي خطأ compile.
2. على الجهاز: `Documents/sp_boot.log` بيوضح أي مرحلة نجحت.
3. لو الحساب متقفل: حساب جديد + بايلود سليم، مش حل من جوه التطبيق.
