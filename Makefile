# build بديل بـ Theos (اختياري — الأساسي هو build.sh / GitHub Actions)
ARCHS = arm64 arm64e
TARGET = iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = Snapchat

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = SnapPlusAttest
SnapPlusAttest_FILES = Sources/SPPayloads.m \
                       Sources/SPShield.m \
                       Sources/SPHeaderInject.m \
                       Sources/SPDeviceFP.m \
                       Sources/SPF2Seal.m \
                       Sources/SnapPlusAttest.m
SnapPlusAttest_CFLAGS = -fobjc-arc -fblocks -O2
SnapPlusAttest_FRAMEWORKS = Foundation UIKit CoreFoundation

include $(THEOS_MAKE_PATH)/tweak.mk
