#!/bin/bash
# build.sh — يبني SnapPlusAttest.dylib (arm64 + arm64e)
# يشتغل على ماك فيه Xcode، أو على GitHub Actions (macos runner) — نفس الأمر.
set -e

cd "$(dirname "$0")"

OUT=${OUT:-build}
mkdir -p "$OUT"

SRC="Sources/SPCore.m Sources/SPPayloads.m Sources/SPShield.m Sources/SPHeaderInject.m \
     Sources/SPDeviceFP.m Sources/SPF2Seal.m Sources/SPArgos.m Sources/SPTelemetry.m \
     Sources/SPIdentity.m Sources/SPCloak.m Sources/SPPayloadPipe.m \
     Sources/SPBoot.m Sources/SnapPlusAttest.m"

INSTALL_NAME="@executable_path/Frameworks/SnapPlusAttest.dylib"
MIN_IOS=15.0

echo "[*] sdk: $(xcrun --sdk iphoneos --show-sdk-version 2>/dev/null || echo missing)"

# arm64e مش مدعوم في كل نسخ الـ toolchain — بنكتشفه الأول
ARCHS="-arch arm64"
if echo 'int main(void){return 0;}' | xcrun -sdk iphoneos clang -arch arm64e -x c -c - -o /dev/null 2>/dev/null; then
  ARCHS="-arch arm64 -arch arm64e"
fi
echo "[*] arches: $ARCHS"

# خطوة 1: فحص syntax سريع (بتقول اسم الملف والخطأ بدقة قبل الـ link)
xcrun -sdk iphoneos clang -fsyntax-only -fobjc-arc -fblocks \
  -miphoneos-version-min=$MIN_IOS -arch arm64 \
  -framework Foundation -framework UIKit -framework Security \
  $SRC

# خطوة 2: البناء
xcrun -sdk iphoneos clang \
  $ARCHS \
  -miphoneos-version-min=$MIN_IOS \
  -fobjc-arc -fblocks -O2 \
  -dynamiclib \
  -framework Foundation -framework UIKit -framework CoreFoundation -framework Security \
  -fvisibility=hidden -Wl,-x -Wl,-dead_strip \
  -install_name "$INSTALL_NAME" \
  -o "$OUT/SnapPlusAttest.dylib" \
  $SRC

# خطوة 3: توقيع ad-hoc (مؤقت — هيتشال لما تعيد توقيع الـ IPA)
codesign -f -s - "$OUT/SnapPlusAttest.dylib" 2>/dev/null || true

echo "[*] result:"
lipo -info "$OUT/SnapPlusAttest.dylib"
echo "[✓] $OUT/SnapPlusAttest.dylib  ($(wc -c < "$OUT/SnapPlusAttest.dylib") bytes)"
