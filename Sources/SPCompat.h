//
//  SPCompat.h — SnapPlusAttest
//  Pre-login attestation layer (App Attest / DeviceCheck / Argos) for Snapchat mods
//

#ifndef SP_COMPAT_H
#define SP_COMPAT_H

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <UIKit/UIKit.h>
#include <stdlib.h>
#include <string.h>

#define SP_LOG(fmt, ...) NSLog((@"[SnapPlus] " fmt), ##__VA_ARGS__)

// payload store keys
extern NSString *const SPKeyF1;      // f1  — key/signature part
extern NSString *const SPKeyF2;      // f2  — device token part (the one that gets burned)
extern NSString *const SPKeyF6;      // f6  — vendor attestation part
extern NSString *const SPKeyFull;    // f1+f2+f6 already concatenated
extern NSString *const SPKeyAttest;  // raw blob returned from App Attest hooks
extern NSString *const SPKeyHeader;  // exact string that replaces the "att" header

// paths
NSString *SPDocsDir(void);          // <app>/Documents

// lifecycle
void SPLoadPayloads(void);

// installers
void SPInstallShield(void);        // App Attest + DeviceCheck swizzle
void SPInstallDeviceFP(void);      // persistent devfp / devuuid / f42
void SPInstallF2Seal(void);        // de-burn pipeline + sa_* client
void SPInstallHeaderInject(void);  // capture / rewrite the "att" header
void SPInstallSnapKMAdapter(void); // reuse the proven installers exported by SnapKM

// payload store
NSData *SPPayload(NSString *key);
void SPSetPayload(NSString *key, NSData *data);
NSData *SPBuildAttestPayload(void);   // f1 + sealed(f2) + f6

// persistent device identity
NSData *SPDeviceFPData(void);
NSData *SPDeviceUUIDData(void);
NSData *SPF42Data(void);

// runtime helpers
BOOL SPSSetIMP(Class cls, SEL sel, IMP imp, BOOL classMethod);
IMP  SPReplaceIMP(Class cls, SEL sel, IMP imp, BOOL classMethod);

// protobuf field replacer (top level wire format 0/1/2/5)
NSData *SPPBReplaceFields(NSData *proto, NSDictionary<NSNumber *, NSData *> *replacements);

// ---------------------------------------------------------------- v1.1 stack
//
// One call installs every layer in the correct order (see SPBoot.m).
// Helpers, marker files and tracing live in SPCore.h.
//
void SPBootInstall(void);

void SPInstallArgosCapture(void);     // SCNClientAttestationArgosClient
void SPArgosDumpStats(void);

void SPInstallAttestShield(void);     // SCPreLoginAttestationImpl / SCBlizzardCrashLogger
void SPInstallBlizzShield(void);      // SCBlizzard* telemetry surface
void SPInstallScreenShield(void);     // handleScreenCapturedNotification:
void SPAttestTraceExport(void);       // compact_raw.bin / f2inject.bin / f6 / full

// live payload pipe (v1.3): captures the payload Snapchat really builds, splits
// it into f1/f2/f6 and injects the override blobs back in place.
void SPInstallPayloadPipe(void);
NSData *SPPipeLiveF1(void);
NSData *SPPipeLiveF2(void);
NSData *SPPipeLiveF6(void);
NSData *SPPipeLastPayloadIn(void);
NSData *SPPipeLastPayloadOut(void);
NSUInteger SPPipeSeenCount(void);
NSUInteger SPPipePatchCount(void);

void SPInstallDevShield(void);        // logDurableDeviceIDWithContext: / deviceTokenIdHash
void SPInstallNameStrip(void);        // Info.plist / arguments / environment normalisation

void SPInstallCloak(void);            // NSFileManager artifact cloak + os version
void SPCloakAudit(void);              // Documents/sp_cloak_audit.txt
void SPHeaderAudit(void);             // main image load-command report
void SPInstallFRTrace(void);          // opt-in: main binary read tracing
void SPInstallKCDump(void);           // opt-in: keychain item listing

#endif /* SP_COMPAT_H */
