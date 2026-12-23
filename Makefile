# build Ø¨Ø¯ÙŠÙ„ Ø¨Ù€ Theos (Ø§Ø®ØªÙŠØ§Ø±ÙŠ â€” Ø§Ù„Ø£Ø³Ø§Ø³ÙŠ Ù‡Ùˆ build.sh / GitHub Actions)
ARCHS = arm64 arm64e
TARGET = iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = Snapchat

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = SnapPlusAttest
SnapPlusAttest_FILES = Sources/SPCore.m \
                       Sources/SPPayloads.m \
                       Sources/SPShield.m \
                       Sources/SPHeaderInject.m \
                       Sources/SPDeviceFP.m \
                       Sources/SPF2Seal.m \
                       Sources/SPArgos.m \
                       Sources/SPTelemetry.m \
                       Sources/SPIdentity.m \
                       Sources/SPCloak.m \
                       Sources/SPPayloadPipe.m \
                       Sources/SPBoot.m \
                       Sources/SnapPlusAttest.m
SnapPlusAttest_CFLAGS = -fobjc-arc -fblocks -O2
SnapPlusAttest_FRAMEWORKS = Foundation UIKit CoreFoundation Security
SnapPlusAttest_CFLAGS += -fvisibility=hidden

include $(THEOS_MAKE_PATH)/tweak.mk
