//
//  SPShield.m — App Attest / DeviceCheck shield
//
//  Why this exists:
//  Snapchat builds "attestation headers" (argos) from three sources:
//    - DCAppAttestService (Apple App Attest: generateKey / attestKey / generateAssertion)
//    - DCDevice           (DeviceCheck: generateToken)
//    - SCNClientAttestationArgosClient / SCPreLoginAttestationImpl (snap layer)
//  On a re-signed (sideloaded) binary App Attest always fails, the headers go out
//  incomplete and the server answers attestationFailureReason = SS03.
//
//  We do NOT try to forge a valid Apple attestation (impossible — the key is bound
//  to the original signature). Instead we make DeviceCheck report "not available",
//  which makes the client fall back to the reduced path, and we feed our own blob
//  to the App Attest callbacks so nothing throws before that fallback happens.
//

#import "SPCore.h"

static NSString *gKeyId = nil;
static BOOL gInstalled = NO;

static NSData *SPRandom(NSUInteger len) {
    NSMutableData *d = [NSMutableData dataWithLength:len];
    if (len) arc4random_buf(d.mutableBytes, len);
    return d;
}

static NSString *SPKeyId(void) {
    if (gKeyId.length) return gKeyId;
    NSData *uuid = SPDeviceUUIDData();
    NSString *raw = uuid.length
        ? [[NSString alloc] initWithData:uuid encoding:NSUTF8StringEncoding]
        : [[NSUUID UUID] UUIDString];
    gKeyId = [[raw stringByReplacingOccurrencesOfString:@"-" withString:@""] lowercaseString];
    return gKeyId;
}

#pragma mark - App Attest

static BOOL sp_isSupported(id self, SEL _cmd) { return YES; }

static void sp_generateKey(id self, SEL _cmd, id completion) {
    NSString *kid = SPKeyId();
    SP_LOG(@"AppAttest generateKey -> %@", kid);
    if (completion) {
        void (^cb)(NSString *, NSError *) = (void (^)(NSString *, NSError *))completion;
        cb(kid, nil);
    }
}

static void sp_attestKey(id self, SEL _cmd, NSString *keyId, NSData *hash, id completion) {
    if (keyId.length) gKeyId = keyId;
    NSMutableData *out = [NSMutableData data];
    [out appendBytes:"apple-appattest" length:16];
    NSData *blob = SPPayload(SPKeyAttest);
    if (blob.length) [out appendData:blob];
    else            [out appendData:SPRandom(0x480)];
    if (hash.length) [out appendData:hash];

    SP_LOG(@"AppAttest attestKey keyId=%@ hash=%luB -> obj=%luB",
           keyId, (unsigned long)hash.length, (unsigned long)out.length);

    if (completion) {
        void (^cb)(NSData *, NSError *) = (void (^)(NSData *, NSError *))completion;
        cb(out, nil);
    }
}

static void sp_generateAssertion(id self, SEL _cmd, NSString *keyId, NSData *hash, id completion) {
    NSMutableData *out = [NSMutableData data];
    [out appendBytes:"apple-appassertion" length:19];
    [out appendData:SPRandom(48)];
    if (hash.length) [out appendData:hash];

    SP_LOG(@"AppAttest generateAssertion keyId=%@ -> obj=%luB",
           keyId, (unsigned long)out.length);

    if (completion) {
        void (^cb)(NSData *, NSError *) = (void (^)(NSData *, NSError *))completion;
        cb(out, nil);
    }
}

#pragma mark - DeviceCheck

static BOOL sp_notSupported(id self, SEL _cmd) { return NO; }

static void sp_deviceToken(id self, SEL _cmd, id completion) {
    NSError *e = [NSError errorWithDomain:@"com.apple.devicecheck.error"
                                     code:1
                                 userInfo:@{NSLocalizedDescriptionKey: @"NOT_AVAILABLE"}];
    SP_LOG(@"DeviceCheck generateToken -> NOT_AVAILABLE (fallback path)");
    if (completion) {
        void (^cb)(NSData *, NSError *) = (void (^)(NSData *, NSError *))completion;
        cb(nil, e);
    }
}

#pragma mark - telemetry suppression

static void SPSuppressTelemetry(void) {
    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return;

    Class *classes = (Class *)malloc(sizeof(Class) * (size_t)count);
    if (!classes) return;
    count = objc_getClassList(classes, count);

    SEL sels[2] = {
        NSSelectorFromString(@"_logPayloadCreationEvent:"),
        NSSelectorFromString(@"reportCrashEvent:")
    };

    for (int i = 0; i < count; i++) {
        Class c = classes[i];
        const char *name = class_getName(c);
        if (!name) continue;
        if (!(strstr(name, "Attest") || strstr(name, "DCApp") || strstr(name, "Telemetry"))) continue;

        for (int k = 0; k < 2; k++) {
            Method m = class_getInstanceMethod(c, sels[k]);
            if (!m) m = class_getClassMethod(c, sels[k]);
            // Type-aware: a bare nop here used to hand Snapchat a leftover
            // register value wherever the real method returned an object, and
            // the next fast-enumeration aborted the app.
            if (m && SPNeutralizeMethod(m)) {
                SP_LOG(@"[attestshield] %s %s suppressed", name, sel_getName(sels[k]));
            }
        }
    }
    free(classes);
}

#pragma mark - install

void SPInstallShield(void) {
    if (gInstalled) return;
    gInstalled = YES;

    Class attest = NSClassFromString(@"DCAppAttestService");
    if (attest && SPOff(@"nofakeattest")) {
        SP_LOG(@"[attestshield] fake App Attest left OFF (marker nofakeattest) — real path");
    } else if (attest) {
        SPSSetIMP(attest, @selector(isSupported), (IMP)sp_isSupported, NO);
        SPSSetIMP(attest, NSSelectorFromString(@"generateKeyWithCompletionHandler:"), (IMP)sp_generateKey, NO);
        SPSSetIMP(attest, NSSelectorFromString(@"attestKey:clientDataHash:completionHandler:"), (IMP)sp_attestKey, NO);
        SPSSetIMP(attest, NSSelectorFromString(@"generateAssertion:clientDataHash:completionHandler:"), (IMP)sp_generateAssertion, NO);
        SP_LOG(@"[attestshield] DCAppAttestService hooked");
    } else {
        SP_LOG(@"[attestshield] DCAppAttestService not found (framework missing?)");
    }

    Class dev = NSClassFromString(@"DCDevice");
    if (dev) {
        SPSSetIMP(dev, @selector(isSupported), (IMP)sp_notSupported, NO);
        SPSSetIMP(dev, NSSelectorFromString(@"generateTokenWithCompletionHandler:"), (IMP)sp_deviceToken, NO);
        SP_LOG(@"[attestshield] DCDevice hooked (isSupported=NO, token=NOT_AVAILABLE)");
    } else {
        SP_LOG(@"[attestshield] DCDevice not found");
    }

    SPSuppressTelemetry();
}
