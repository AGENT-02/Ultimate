//
//  SPBoot.m — one entry point that installs every subsystem in the right order.
//
//  Why a boot dispatcher: the usual reason a rebuilt dylib "does nothing" is not
//  a broken hook, it is an install order. The attestation stack has to look like
//  this, otherwise a later layer replaces an earlier one's IMP and the earlier
//  layer's call-through target is lost:
//
//    1  identity pinning        (devfp / devuuid / f42 exist before anything binds)
//    2  App Attest + DeviceCheck shield / telemetry suppression
//    3  ppplain telemetry layers (Blizzard, screen capture)
//    4  payload export          (only after the shield filled in the values)
//    5  argocap                 (last Attestation hook = sees what actually goes out)
//    6  header capture/inject
//    7  f2seal / sa_* client    (needs pinned identity + payload)
//    8  cloak / syscloak / namestrip   (must be in place before first request)
//    9  optional audits
//
//  Everything is marker-controlled, one file per subsystem, so a bad layer can be
//  switched off on device without rebuilding:
//      no1toff   attestshield off        noblizz   Blizzard logger off
//      noscreen  screen shield off       noargos   argocap off
//      noattdump payload export off      nodevshield devshield off
//      nostrip   Info.plist/args strip off
//      nocloak   file-manager cloak off   noaudit   cloak audit off
//      noheaderaudit  header audit off    notrace   tracing off
//      nof2seal  sa_* client off
//      sp_off    everything off (only marker reporting)
//      nofa_guard   fast-enumeration guard off
//      nocrashlog   uncaught-exception log off
//      noheaderinject  attestation header rewrite off
//  Opt-in:  frtrace, kcdump, kcdump_raw, devhash, idaudit, cloak_scrub
//

#import "SPCore.h"
#include <unistd.h>

static NSMutableArray<NSString *> *g_phases = nil;

static void SPPhase(NSString *name, NSString *detail) {
    if (!g_phases) g_phases = [NSMutableArray array];
    NSString *line = [NSString stringWithFormat:@"%-26s %@", name.UTF8String, detail ?: @""];
    [g_phases addObject:line];
    SPTrace(@"boot | %@", line);
}

static void SPWriteBootLog(void) {
    NSMutableString *s = [NSMutableString string];
    [s appendFormat:@"SnapPlusAttest boot  %@\n", [NSDate date]];
    [s appendFormat:@"bundle=%s uid=%d\n\n",
        [[NSBundle mainBundle].bundleIdentifier UTF8String] ?: "?",
        (int)getuid()];
    for (NSString *line in g_phases) [s appendFormat:@"%@\n", line];
    SPWriteText(@"sp_boot.log", s);
}

#pragma mark - scrub (opt-in)

static void SPCloakScrub(void) {
    if (!SPOn(@"cloak_scrub")) return;

    // Remove artefacts that only *detection* can use: our own trace/audit output
    // and the marker files SnapKM leaves behind in Documents. Never touches the
    // payload blobs (f1/f2/f6) or anything outside the app container.
    NSArray *victims = @[ @"sp_trace.log", @"frtrace.log", @"kcdump.txt",
                          @"sp_cloak_audit.txt", @"sp_header_audit.txt",
                          @"no1toff", @"noCgate", @"nocloak", @"nosig", @"nostrip",
                          @"dc_live", @"kcdump", @"idaudit", @"frtrace" ];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSUInteger n = 0;
    for (NSString *name in victims) {
        NSString *p = SPPath(name);
        if ([fm fileExistsAtPath:p] && [fm removeItemAtPath:p error:NULL]) n++;
    }
    SPTrace(@"[cloak] scrub removed %lu artefacts", (unsigned long)n);
    SPPhase(@"cloak-scrub", [NSString stringWithFormat:@"removed %lu", (unsigned long)n]);
}

#pragma mark - audit report (opt-in)

static void SPWriteIDAudit(void) {
    if (!SPOn(@"idaudit")) return;

    NSMutableString *s = [NSMutableString string];
    [s appendFormat:@"idaudit %@\n", [NSDate date]];
    [s appendFormat:@"devfp   %@\n", SPHexStr(SPDeviceFPData())];
    [s appendFormat:@"devuuid %@\n",
        SPStr([[NSString alloc] initWithData:SPDeviceUUIDData() encoding:NSUTF8StringEncoding])];
    [s appendFormat:@"f42     %@\n", SPHexStr(SPF42Data())];
    [s appendFormat:@"f1      %luB\n", (unsigned long)SPPayload(SPKeyF1).length];
    [s appendFormat:@"f2      %luB\n", (unsigned long)SPPayload(SPKeyF2).length];
    [s appendFormat:@"f6      %luB\n", (unsigned long)SPPayload(SPKeyF6).length];
    [s appendFormat:@"full    %luB\n", (unsigned long)SPPayload(SPKeyFull).length];
    [s appendFormat:@"argos   %@\n", SPReadText(@"f2recipe.plist") ? @"recipe stored" : @"no recipe"];
    [s appendString:SPReadText(@"sp_cloak_audit.txt") ?: @""];

    SPWriteText(@"idaudit.txt", s);
    SPPhase(@"idaudit", @"written Documents/idaudit.txt");
}

#pragma mark - boot

void SPBootInstall(void) {
    if (SPOff(@"sp_off")) {
        SPTrace(@"[boot] sp_off present — every subsystem disabled");
        return;
    }

    SPTraceReset();
    SPTrace(@"[boot] A11112X1 starting (standalone build)");

    /* 0 — safety nets first: an ObjC exception or a bogus fast enumeration
       inside Snapchat must be logged, not turned into an abort */
    SPInstallCrashLogger();
    SPInstallFAGuard();
    SPPhase(@"safetynet", @"crash logger + fast-enumeration guard");

    /* 1 — identity */
    SPDeviceFPData();
    SPDeviceUUIDData();
    SPF42Data();
    SPPhase(@"identity", [NSString stringWithFormat:@"devfp=%luB uuid=%luB f42=%luB",
                          (unsigned long)SPDeviceFPData().length,
                          (unsigned long)SPDeviceUUIDData().length,
                          (unsigned long)SPF42Data().length]);

    // Pinning the private fingerprint getters is a *behaviour change* for the
    // client, so it stays opt-in: create Documents/pin_devfp to enable.
    if (SPOn(@"pin_devfp")) {
        SPInstallDeviceFP();
        SPPhase(@"devfp-pin", @"fingerprint getters pinned (pin_devfp)");
    }

    /* 2 — Apple attestation surface */
    SPInstallShield();                   // DCAppAttestService + DCDevice
    SPInstallAttestShield();             // pre-login payload log + crash telemetry
    SPPhase(@"attestation", @"AppAttest/DeviceCheck + payload/crash suppression");

    /* 2b — the layer that actually produces what the server judges.
       Capture/split/inject has to be installed before the first pre-login call;
       the export below then only reports what is already on disk. */
    SPInstallPayloadPipe();
    SPPhase(@"payloadpipe", [NSString stringWithFormat:@"live capture+inject (seen=%lu patched=%lu)",
                             (unsigned long)SPPipeSeenCount(),
                             (unsigned long)SPPipePatchCount()]);

    /* 3 — telemetry */
    SPInstallBlizzShield();
    SPInstallScreenShield();
    SPPhase(@"telemetry", @"blizzard + screen capture suppressed");

    /* 4 — payload export */
    SPAttestTraceExport();
    SPPhase(@"attesttrace", @"payload blobs exported to Documents");

    /* 5 — argos */
    SPInstallArgosCapture();
    SPArgosDumpStats();
    SPPhase(@"argocap", @"getAttestationHeaders / getArgosTokenAsync captured");

    /* 6 — headers on the wire */
    if (SPOff(@"noheaderinject")) {
        SPTrace(@"[boot] header inject disabled");
    } else {
        SPInstallHeaderInject();
        SPPhase(@"headerinject", @"attestation header capture/rewrite active");
    }

    /* 7 — seal + sa_* client */
    if (SPOff(@"nof2seal")) {
        SPTrace(@"[boot] f2seal disabled by marker");
        SPPhase(@"f2seal", @"disabled");
    } else {
        SPInstallF2Seal();
        SPPhase(@"f2seal", @"identity sealed, sa_* enrolment scheduled");
    }

    /* 8 — cloak */
    SPInstallNameStrip();
    SPInstallCloak();
    SPCloakScrub();
    SPPhase(@"cloak", @"namestrip + filemanager cloak");

    /* 9 — opt-in diagnostics */
    SPCloakAudit();
    SPHeaderAudit();
    SPInstallFRTrace();
    SPInstallKCDump();
    SPWriteIDAudit();

    SPWriteBootLog();
    SPTrace(@"[boot] A11112X1 online — full stack installed");
}
