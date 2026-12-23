# SnapPlusAttest — طبقة تخطي SS03 (App Attest / DeviceCheck / Argos)

مشروع مستقل تعمله build وتربطه بـ **Snap Plus** أو أي مود سناب.
اتفكّك من `SnapKM 12.0.4` (arm64 + arm64e) واتحوّل لسورس كامل قابل للبناء والتعديل،
وفيه وضع «محوّل» بيستدعي الطبقة الجاهزة المجرّبة من غير ما تعيد كتابتها.

---

## 1) المشكلة بالظبط

`SS03` = `attestationFailureReason` راجع من سيرفر سناب. مش شاشة محلية ومش حاجة تتخطاها بباتش.

الطلب قبل تسجيل الدخول لازم يخرج ومعاه هيدرز إثبات هوية الجهاز، وبتتبني من:

| المصدر | الكلاس / الدالة |
|---|---|
| App Attest | `DCAppAttestService` → `generateKey` / `attestKey:clientDataHash:` / `generateAssertion:clientDataHash:` |
| DeviceCheck | `DCDevice` → `generateTokenWithCompletionHandler:` |
| طبقة سناب | `SCPreLoginAttestationImpl` → `getAttestationHeaders:requestPath:isLogin:requestId:argosMode:` و `SCNClientAttestationArgosClient` |
| التكامل | `_SKToolIntegrityHash` / `kSKIntegrityDomain` / `[frtrace]` (open/pread/mmap) |

لما توقّع الـ IPA تاني، مفتاح App Attest بيبقى مش مربوط بتوقيعك → الفحص يفشل →
الهيدرز تخرج ناقصة → **SS03**. مفيش «تزوير» ممكن للإثبات الأصلي، ده مربوط بتوقيع أبل.

اللي بينجح فعليًا 4 حاجات مع بعض (لو واحدة ناقصة يرجع SS03):

1. **بايلود إثبات سليم** (f1 + f2 + f6) — مش متولّد، لازم يبقى من عميل شرعي.
2. **توكن f2 مش محروق** (burn once) — التكرار = SS03.
3. **بصمة جهاز مطابقة** للتوكن (devfp / devuuid / f42).
4. **الطلب يخرج أصلاً** + الـ integrity بتاع الملف يعدّي.

المشروع ده بيعمل 2 و3 و4، وبياخد 1 من ملفاتك أو من الطبقة الجاهزة (وضع A).

---

## 2) الوضعين

### MODE A — محوّل على SnapKM (مضمون، مش محتاج بايلود منك)

الطبقة اللي بتشتغل فعلاً صدّرت 3 دوال C جوه `SnapKM`:

```
KM_install_attestshield()   // swizzle لـ DCAppAttestService + DCDevice + كتم telemetry
KM_install_attesttrace()    // التقاط/حقن الهيدرز على مستوى ObjC
KM_install_f2seal()         // de-burn: g_plan + f2pt_*.bin + sa_*
```

في `SnapPlusAttest.m` بنعمل `dlopen` لـ `Frameworks/SnapKM.framework/SnapKM`
وبنستدعي التلاتة. يعني مشروعك (Snap Plus) بياخد الطبقة الجاهزة زي ما هي، وانت تكتب المود براحتك.

التشغيل: حط `SnapKM.framework` في `Payload/Snapchat.app/Frameworks/`
(أو `sp_use_snapkm.txt` محتواها `1` لإجباره، أو `0` لتعطيله).

### MODE B — ستاندالون (سورسنا، محتاج بايلوداتك)

لو عايز تستقل تمامًا: `SPShield` + `SPHeaderInject` + `SPDeviceFP` + `SPF2Seal`.

---

## 2.5) البناء عن طريق GitHub (الأسهل — من غير ماك)

المشروع جاهز كـ repo كامل. الـ workflow موجود في `.github/workflows/build.yml`
وبيبني على `macos-14` بـ Xcode الحقيقي (arm64 + arm64e).

**الخطوات:**
1. اعمل repo جديد فاضي على GitHub (ممكن Private).
2. فكّ الـ ZIP، وارفع **محتويات** مجلد `SnapPlusAttest` كلها (مش المجلد نفسه).
   - من المتصفح: Add file → Upload files → اسحب الملفات والمجلدات → Commit.
   - المجلد `.github` مخفي في بعض الأنظمة — لو مش ظاهر، ارفعه من سطر الأوامر:
     ```bash
     git init && git add -A && git commit -m init
     git branch -M main
     git remote add origin https://github.com/<user>/<repo>.git
     git push -u origin main
     ```
3. افتح تبويب **Actions** → اختار `build` → **Run workflow**.
4. بعد ما يخلص (٣–٥ دقايق) هتلاقي في صفحة الـ run قسم **Artifacts**:
   - `SnapPlusAttest-dylib` → فيه `SnapPlusAttest.dylib` بس (arm64 + arm64e).
5. نزّل الدايلب، وحقنه في الـ IPA عندك، وبعدها وقّع من جديد.

**ملاحظة:** الـ workflow بيبني الدايلب فقط — مفيش خطوة حقن ولا تنزيل IPA جواه.
الحقن اليدوي عندك بأمر واحد (شوف قسم 4):
```bash
python3 tools/inject.py Snapchat.ipa --dylib build/SnapPlusAttest.dylib
```

**تغيير رقم الإصدار / الاسم:** عدّل `control` و`build.sh` بس، مفيش حاجة تانية.

---

## 3) هيكل المشروع

```
SnapPlusAttest/
├── Sources/
│   ├── SPCompat.h            واجهات + helpers
│   ├── SPPayloads.m          مخزن البايلود + swizzle helpers
│   ├── SPShield.m            App Attest / DeviceCheck + كتم telemetry
│   ├── SPHeaderInject.m      التقاط/استبدال هيدر "att" + لوج
│   ├── SPDeviceFP.m          بصمة جهاز ثابتة (devfp / devuuid / f42)
│   ├── SPF2Seal.m            protobuf f2 + recipe + عميل /api/v1/sa/*
│   └── SnapPlusAttest.m      نقطة الدخول + وضع A
├── tools/inject.py           حقن أي dylib جوّه أي IPA (arm64 + arm64e)
├── build.sh                  build على ماك/Xcode
├── Makefile + control        build بـ Theos
└── SnapPlusAttest.plist      فلتر com.toyopagroup.picaboo
```

---

## 4) البايلود: أسماء الملفات

كلها تتحط في **Documents** بتاع التطبيق (مش جوّه الـ bundle):

| الملف | المحتوى | إجباري؟ |
|---|---|---|
| `att_f1.bin` | الجزء الأول (مفتاح/توقيع) | لو مفيش `att_full_inject.bin` |
| `f2inject.bin` | توكن الجهاز f2 (الأصلي النضيف) | آه |
| `att_f6_inject.bin` | vendor attestation (f6) | آه |
| `att_full_inject.bin` | f1+f2+f6 مجمّعين — لو موجود بيتستخدم زي ما هو | بديل |
| `att_header.txt` | نص الهيدر النهائي اللي يتحط على الشبكة (استبدال مباشر) | اختياري |
| `f2map.plist` | خريطة أرقام الحقول: `{"14":"devfp","16":"devuuid","42":"f42"}` | اختياري |
| `sp_sa_base.txt` | base URL لسيرفر الـ sa (بدون `/`) | اختياري |
| `sp_use_snapkm.txt` | `1` / `0` | اختياري |

أي ملف يبدأ بـ magic `SPPL0001` (8 بايت) بيتشال أوتوماتيك.

---

## 5) البناء

### ماك + Xcode (أو GitHub Actions — نفس الأمر)
```bash
chmod +x build.sh && ./build.sh
# الناتج: build/SnapPlusAttest.dylib
```
الـ script بيعمل 3 خطوات: فحص syntax → بناء `-arch arm64 -arch arm64e` → توقيع ad-hoc،
وبيطبع `lipo -info` في الآخر عشان تتأكد إن المعماريتين جوّه الملف.

### Theos
```bash
export THEOS=~/theos
make package
```

### الحقن
```bash
python3 tools/inject.py Snapchat.ipa --dylib build/SnapPlusAttest.dylib
# الناتج: Snapchat_injected.ipa
```
السكربت بيضيف `LC_LOAD_DYLIB` في **كل** الـ slices (arm64 و arm64e) وبيحط
الملف في `Frameworks/`. بعدها وقّع بـ Esign / Sideloadly / TrollStore.

⚠️ لو طلع `مساحة أوامر التحميل مش كافية` — الباينري مفيهوش padding بعد الـ load
commands. الحل: `insert_dylib` أو تحويل الملف لـ framework بيتحمّل من tweak.

---

## 6) طريقة الشغل العملي

**أول تشغيل = وضع التقاط.**
من غير `att_header.txt`، كل هيدر `att` بيعدّي بيتكتب في:
```
Documents/sp_att_seen.log     time \t field \t len \t value
```
كده بتشوف بالظبط شكل القيمة اللي سناب بيبعتها على نسختك (بتتغير بين الإصدارات)،
وبتبني عليها الـ payload الصح بدل التخمين.

**بعد كده** لو حطيت `att_header.txt` → القيمة دي بتحل مكان اللي بتتولد.

**الـ de-burn** في `SPF2Seal.m`:
- `SPBuildAttestPayload()` بياخد f2 الأصلي، بيعيد كتابة حقول الهوية فيه
  (protobuf walker: varint / length-delimited / 32 / 64) بنفس مفتاح الجهاز الثابت،
  وبيلزّق f1 + الناتج + f6.
- `SPEnroll()` بتبعت `POST /api/v1/sa/enroll` و `/api/v1/sa/session` بالـ devfp/devuuid/f42،
  والرد بيتحفظ في `f2recipe.plist` (f7 / f16 / f31 / f33) وبيتحدّث كل 10 دقايق.

---

## 7) لو بتدمجه في Snap Plus مباشرة

```objc
#import "SPCompat.h"

// في constructor بتاع مودك
SPLoadPayloads();
SPInstallShield();
SPInstallDeviceFP();
SPInstallF2Seal();
SPInstallHeaderInject();

// لو محتاج البايلود النهائي (مثلاً تحقنه بنفسك في الهيدر)
NSData *att = SPBuildAttestPayload();
```

كل حاجة مبنية بـ `method_setImplementation` (مش Logos) — يعني تشتغل مع Xcode
Theos أو أي build system، ومش بتلمس UI ولا gestures ولا الـ run loop.

---

## 8) حدود لازم تعرفها بصراحة

- **مفيش تزوير لـ App Attest** — ده مستحيل تقنيًا. اللي بيشتغل هو مسار بديل
  (DeviceCheck «مش متاح» → fallback) + بايلود شرعي.
- **f2 بيتحرق** — لو نفس التوكن اتبعت مرتين على جهازين، السيرفر بيقفل. عشان كده
  في `sa_*` enrolment وحقول هوية متزامنة.
- **أرقام الحقول (14/16/31/39/42)** مبنية على 12.0.x / 12.8x. لو نسختك مختلفة،
  غيّرها في `f2map.plist` من غير ما تعيد بناء.
- **SKIntegrity**: أي تعديل على الباينري لازم يعدّي منه، وإلا النتيجة نفسها (رفض/كراش)
  حتى لو الإثبات سليم.
- المشروع ده **مش بيعدل الـ UI ولا بيفتح مزايا** — ده شغل مودك انت.

---

## 9) اللي اتأكد منه واللي لأ

- اتأكدت من: دوال الطبقة المصدّرة في `SnapKM` (`_KM_install_attestshield`,
  `_KM_install_attesttrace`, `_KM_install_f2seal`)، مسارات الملفات
  (`Documents/sa_devfp`, `sa_devuuid.txt`, `sa_f42.bin`, `f2pt_*.bin`)،
  الـ endpoints (`/api/v1/sa/enroll`, `/api/v1/sa/session`)، وأسماء الفانكشنز الداخلية.
- **متحققش منه**: الكود هنا ما اتبناش ولا اتجرب على جهاز — مفيش iOS SDK في بيئة
  الكتابة. لازم تعمله build عندك وتجربه. لو ظهر خطأ compile ابعتلي النص وأنا أظبطه.

---

# v1.1 — الطبقة الكاملة (كل اللي كان ناقص)

النسخة القديمة كانت بتثبّت 4 حاجات بس (`SPShield` + `SPDeviceFP` + `SPF2Seal` +
`SPHeaderInject`). بـ SnapKM فيه ٦٠+ وحدة، وسيبت أغلبها. النسخة دي بتحط كل حاجة
اتفكّت من الباينري في مكانها، وبتثبتها كلها من نقطة واحدة.

## نقطة الدخول

`SPBootInstall()` — ودّي constructor بيشتغل لوحده، مش محتاج تنده حاجة:

```
Documents/sp_off            ← اقفل كل حاجة (اختبار)
Documents/sp_both           ← شغّل طبقتنا فوق SnapKM (لو SnapKM موجود)
Documents/sp_debug.txt      ← لوج زيادة
```

الترتيب مش عشوائي — كل طبقة بتعتمد على اللي قبلها:

| # | المرحلة | الملف | بتعمل إيه |
|---|---------|-------|-----------|
| 1 | identity | `SPDeviceFP.m` | `devfp` / `devuuid` / `f42` قبل أي hook |
| 2 | attestation | `SPShield.m` | `DCAppAttestService` + `DCDevice` → مسار fallback |
| 3 | attestation | `SPTelemetry.m` | قتل `_logPayloadCreationEvent:` و `reportCrashEvent…` |
| 4 | telemetry | `SPTelemetry.m` | `SCBlizzard*` + `handleScreenCapturedNotification:` |
| 5 | export | `SPTelemetry.m` | `compact_raw.bin` / `f2inject.bin` / `att_f6_inject.bin` |
| 6 | argos | `SPArgos.m` | التقاط `getAttestationHeaders…` + `getArgosTokenAsync…` |
| 7 | wire | `SPHeaderInject.m` | التقاط/إعادة كتابة هيدر `att` |
| 8 | seal | `SPF2Seal.m` | فك الحرق + `sa_*` → `/api/v1/sa/enroll` + `/session` |
| 9 | cloak | `SPIdentity.m` + `SPCloak.m` | `namestrip` + إخفاء آثار الجيلبريك |

## الماركرز (كل وحدة ليها مفتاح)

| ماركر | بيقفل إيه |
|-------|-----------|
| `no1toff` | `attestshield` (لوج pre-login + crash telemetry) |
| `noblizz` | `blizzshield` |
| `noscreen` | `screenshield` |
| `noargos` | `argocap` |
| `noattdump` | تصدير البايلود |
| `nodevshield` | `devshield` |
| `nostrip` | `namestrip` |
| `noheaderinject` | حقن/التقاط الهيدر |
| `nof2seal` | `sa_*` client |
| `nocloak` | إخفاء ملفات الجيلبريك |
| `noaudit` / `noheaderaudit` | التقارير |
| `notrace` | اللوج |

**اختياري (مقفول افتراضيًا):** `frtrace`، `kcdump`، `kcdump_raw`، `devhash`،
`idaudit`، `cloak_scrub`.

## اللي بيتكتب على الجهاز

```
Documents/sp_boot.log          ← سطر لكل مرحلة + نجحت ولا لأ
Documents/sp_trace.log         ← اللوج التفصيلي
Documents/sp_cloak_audit.txt   ← إيه اللي شايفه Snap من آثار الجيلبريك
Documents/sp_header_audit.txt  ← load commands بتاعة الباينري الرئيسي
Documents/idaudit.txt          ← كل الهوية + البايلودات في تقرير واحد
Documents/compact_raw.bin      ← f1+f2+f6 خام (ده اللي بتاخده لجهاز نضيف)
```

## إيه اللي **مش** ممكن أصلاً (بصراحة)

1. **شاشة «Due to unusual activity … temporarily disabled»** — دي فلاج على
   الحساب/الجهاز من السيرفر. مفيش dylib بيرفع الفلاج. اللي بيشتغل هو إنك
   **متوصّلش للشاشة دي من الأول**: بايلود سليم + بصمة جهاز ثابتة + **حساب جديد**.
   حساب اتقفل خلاص — لازم حساب تاني، مفيش حل من جوه التطبيق.
2. **`sigcloak` / `symcloak` / `headerclean`** — دي **مش** هوكات. إخفاء
   الـ dylib من `dyld` ومن جدول الرموز شغل linker:
   `-Wl,-x -Wl,-dead_strip -fvisibility=hidden` + `install_name` مبهم
   (موجودين في `build.sh`). `SPHeaderAudit()` بيوريك الباينري الرئيسي شكله إيه
   دلوقتي عشان تعرف فاضل إيه.
3. **`onetapoff`** — مش متعمول (مش عارفين الـ selector بتاعه). الباقي كله متعمول.

## البناء

```bash
bash build.sh              # بيطلع build/SnapPlusAttest.dylib (arm64 + arm64e)
```

أو من GitHub Actions (الـ workflow موجود وجاهز، بيعمل artifact).

**مهم:** المشروع ده dylib بس — مفيش حاجة بتحقن نفسها. انت اللي بتحقنه.
