//
//  SPTelemetry.m — attestshield / blizzshield / screenshield / attesttrace
//
//  What Snapchat reports about a sideloaded install, and what we do with it:
//
//   • SCPreLoginAttestationImpl
//        - _logPayloadCreationEvent:requestCount:requestType:
//     Fires every time a pre-login attestation payload is built. On a re-signed
//     binary the payload is always incomplete → the server sees "payload created
//     but attestation failed" and the fraud counter goes up. We drop the call.
//
//   • SCBlizzardCrashLogger / SCBlizzard*  (Snap's in-house telemetry)
//        - reportCrashEventWithAppVersion:isCrashLoop:applicationState:
//          crashCategory:crashId:
//        - log*: / track*: / send*: / report*:
//     A crash loop on a flagged install is what turns a warning into a ban.
//     We drop the crash/telemetry surface for Blizzard classes.
//
//   • - handleScreenCapturedNotification:   (screen shield)
//     Screen-recording detection pings home. Dropped.
//
//  attesttrace is not a hook: it simply writes the payload blobs you already
//  own to Documents so they can be reused / inspected:
//     compact_raw.bin       f1 + f2 + f6 exactly as loaded
//     f2inject.bin          f2 alone (the part that gets burned)
//     att_f6_inject.bin     f6 alone
//     att_full_inject.bin   the sealed payload that actually gets sent
//

#import "SPCore.h"

static BOOL g_attestShield = NO;
static BOOL g_blizzShield  = NO;
static BOOL g_screenShield = NO;

#pragma mark - nops

static void sp_nop(void) { }
static BOOL sp_no(void)  { return NO; }
static BOOL sp_yes(void) { return YES; }
static id   sp_nil(void) { return nil; }

#pragma mark - attestshield

void SPInstallAttestShield(void) {
    if (g_attestShield) return;
    g_attestShield = YES;

    if (SPOff(@"no1toff")) {
        SPTrace(@"[attestshield] disabled by marker no1toff");
        return;
    }

    NSInteger a = SPSwapAllClasses(@"_logPayloadCreationEvent:requestCount:requestType:",
                                   (IMP)sp_nop, nil);
    NSInteger c = SPSwapAllClasses(@"reportCrashEventWithAppVersion:isCrashLoop:applicationState:crashCategory:crashId:",
                                   (IMP)sp_nop, nil);

    Class pre = NSClassFromString(@"SCPreLoginAttestationImpl");
    if (pre) {
        SPSwap(pre, NSSelectorFromString(@"_logPayloadCreationEvent:requestCount:requestType:"),
               (IMP)sp_nop, NO);
    }
    Class blizz = NSClassFromString(@"SCBlizzardCrashLogger");
    if (blizz) {
        SPSwap(blizz, NSSelectorFromString(@"reportCrashEventWithAppVersion:isCrashLoop:applicationState:crashCategory:crashId:"),
               (IMP)sp_nop, NO);
        SPSwap(blizz, NSSelectorFromString(@"isCrashLoop"), (IMP)sp_no, NO);
        SPSwap(blizz, NSSelectorFromString(@"crashCategory"), (IMP)sp_nil, NO);
    }

    // attestation availability: make the client take the reduced path instead of
    // retrying forever with an impossible one.
    Class dc = NSClassFromString(@"DCAppAttestService");
    if (dc) SPSwap(dc, @selector(isSupported), (IMP)sp_yes, NO);

    SPTrace(@"[attestshield] payloadEvent(nop)=%ld crashEvent(nop)=%ld preLogin=%@ blizzard=%@",
            (long)a, (long)c, pre ? @"yes" : @"no", blizz ? @"yes" : @"no");
}

#pragma mark - blizzshield

void SPInstallBlizzShield(void) {
    if (g_blizzShield) return;
    g_blizzShield = YES;

    if (SPOff(@"noblizz")) {
        SPTrace(@"[blizzshield] disabled by marker noblizz");
        return;
    }

    NSInteger n = SPSwapPrefixes(@"SCBlizzard",
                                 @[@"log", @"report", @"track", @"send", @"record", @"upload"],
                                 (IMP)sp_nop);
    SPTrace(@"[blizzshield] neutralised %ld telemetry methods", (long)n);
}

#pragma mark - screenshield

void SPInstallScreenShield(void) {
    if (g_screenShield) return;
    g_screenShield = YES;

    if (SPOff(@"noscreen")) {
        SPTrace(@"[screenshield] disabled by marker noscreen");
        return;
    }

    NSInteger a = SPSwapAllClasses(@"handleScreenCapturedNotification:", (IMP)sp_nop, nil);
    NSInteger b = SPSwapAllClasses(@"handleScreenCaptureChanged:", (IMP)sp_nop, nil);
    NSInteger c = SPSwapPrefixes(@"ScreenCapture", @[@"report", @"log", @"send"], (IMP)sp_nop);

    SPTrace(@"[screenshield] notification=%ld changed=%ld reporter=%ld",
            (long)a, (long)b, (long)c);
}

#pragma mark - attesttrace (payload export)

void SPAttestTraceExport(void) {
    if (SPOff(@"noattdump")) {
        SPTrace(@"[att] export disabled by marker noattdump");
        return;
    }

    NSData *f1 = SPPayload(SPKeyF1);
    NSData *f2 = SPPayload(SPKeyF2);
    NSData *f6 = SPPayload(SPKeyF6);
    NSData *full = SPPayload(SPKeyFull);
    if (!full.length) full = SPBuildAttestPayload();

    NSUInteger wrote = 0;
    if (f2.length) {
        [f2 writeToFile:SPPath(@"f2inject.bin") atomically:YES];
        wrote++;
    }
    if (f6.length) {
        [f6 writeToFile:SPPath(@"att_f6_inject.bin") atomically:YES];
        wrote++;
    }

    NSMutableData *compact = [NSMutableData data];
    if (f1.length) [compact appendData:f1];
    if (f2.length) [compact appendData:f2];
    if (f6.length) [compact appendData:f6];
    if (compact.length) {
        [compact writeToFile:SPPath(@"compact_raw.bin") atomically:YES];
        wrote++;
    }
    if (full.length) {
        [full writeToFile:SPPath(@"att_full_inject.bin") atomically:YES];
        wrote++;
    }

    SPTrace(@"[att] exported %lu blobs (f1=%lu f2=%lu f6=%lu full=%lu)",
            (unsigned long)wrote,
            (unsigned long)f1.length, (unsigned long)f2.length,
            (unsigned long)f6.length, (unsigned long)full.length);
}
