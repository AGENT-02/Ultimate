//
//  SPPayloadPipe.m — live pre-login attestation payload: capture → split → inject
//
//  WHY THIS FILE EXISTS (v1.3)
//  ---------------------------
//  In v1.2 the dylib hooked the App Attest surface but never touched the object
//  Snapchat actually hands to the server. The log said it best:
//
//      [att] exported 0 blobs (f1=0 f2=0 f6=0 full=0)
//
//  Nothing in the source ever produced those bytes, so the "att" header went out
//  with Snapchat's own (failing) values and the server answered SS03 →
//  "Due to unusual activity".
//
//  The original SnapKM framework does not carry the blobs inside its binary
//  either. Verified on 12.0.6, both slices (arm64 + arm64e):
//
//    * __ZL9inject_f2   → reads  Documents/f2inject.bin   (must be exactly 180 bytes)
//    * __ZL9inject_f6   → reads  <app bundle>/cleanf6.bin, then <app bundle>/eng13/cleanf6.bin,
//                                then Documents/att_f6_inject.bin   (must be > 199 bytes)
//    * __ZL11inject_full → reads Documents/att_full_inject.bin     (must be >= 201 bytes)
//    * and all three are driven from two ObjC hooks (names taken from the binary):
//
//        generateAttestationPayloadForLoginOrRegistration:requestPath:requestType:
//        generateAttestationPayloadForLogin:requestPath:
//
//    Pipeline order in the original: full → f6 → f2, first match wins.
//
//  Byte layout of the payload (measured off the original's constants):
//
//      f1 = payload[  0 .. 14 )    prefix: 0a 09 <9 bytes>
//      f2 = payload[ 14 .. 194 )   device token: 0a 09 .. 12 b4 01 …
//      f6 = payload[194 .. end )   vendor attestation
//
//  f2 is therefore patched with a plain in-place 180-byte overwrite at offset 14,
//  which is exactly what the original does ("180B @off14").
//
//  WHAT THIS MODULE ADDS
//  ---------------------
//   1. Capture: every payload Snapchat builds is written to Documents before it
//      is touched (sp_live_payload.bin) and split into sp_live_f1/f2/f6.bin.
//      That is how you get real bytes off a device instead of a zero-length log.
//   2. Inject: the same full → f6 → f2 order as the original, same length and
//      header checks, plus an optional 14-byte f1 override.
//   3. Explain: the server's own verdict is written to sp_att_seen.log
//      (attestationFailureReason / clientAttestationFailureReason /
//      attestationRequired / _generateVendorAttestationWithKeyId…), so the next
//      round is driven by what the server says, not by a guess.
//
//  Marker files (Documents/):
//      nopipe        : disable capture + inject entirely
//      dumpfull      : log the whole payload as hex (default: first 32 bytes)
//      nof1inject    : ignore a 14-byte f1 override even if present
//

#import "SPCore.h"

#pragma mark - layout (verified against SnapKM 12.0.6)

#define SPF1_LEN   14
#define SPF2_LEN   180
#define SPF1F2_LEN 194      /* SPF1_LEN + SPF2_LEN */

static NSMutableDictionary<NSString *, NSValue *> *g_origMap = nil;

static NSData *g_liveF1 = nil, *g_liveF2 = nil, *g_liveF6 = nil;

IMP SPPipeOrigFor(id self, SEL sel);   /* defined below, used by the hook bodies */

static NSUInteger g_seen    = 0;
static NSUInteger g_patched = 0;
static NSData *g_lastIn  = nil;
static NSData *g_lastOut = nil;

#pragma mark - small helpers

static NSString *SPPipeLogPath(void) {
    return [SPDocsDir() stringByAppendingPathComponent:@"sp_att_seen.log"];
}

static void SPNote(NSString *line) {
    if (!line.length) return;
    SPTrace(@"[pipe] %@", line);
    NSString *entry = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], line];
    NSString *path = SPPipeLogPath();
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) {
        [entry writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        return;
    }
    @try {
        [fh seekToEndOfFile];
        [fh writeData:[entry dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    } @catch (__unused NSException *e) { }
}

static NSString *SPHexOf(NSData *d, NSUInteger max) {
    if (!d.length) return @"";
    NSUInteger n = MIN(d.length, max);
    const uint8_t *b = (const uint8_t *)d.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:n * 2];
    for (NSUInteger i = 0; i < n; i++) [s appendFormat:@"%02x", b[i]];
    if (d.length > n) [s appendFormat:@"...(%lu total)", (unsigned long)d.length];
    return s;
}

/* The payload head the original validates before touching f2/f6:
   0a 09 <9 bytes> 12 b4 01  — field 1 (9 bytes) then field 2 declared as 180. */
static BOOL SPHeadOK(NSData *d) {
    if (d.length < SPF1_LEN) return NO;
    const uint8_t *b = (const uint8_t *)d.bytes;
    return (b[0] == 0x0a && b[1] == 0x09 &&
            b[11] == 0x12 && b[12] == 0xb4 && b[13] == 0x01);
}

/* Bundle copy of a vendor blob: <app>/<name>, <app>/eng13/<name>, then the
   dylib's own bundle. Same search the original does for cleanf6.bin. */
static NSData *SPBundleBlob(NSString *name) {
    NSMutableArray<NSString *> *dirs = [NSMutableArray array];
    NSString *b = [NSBundle mainBundle].bundlePath;
    NSString *r = [NSBundle mainBundle].resourcePath;
    if (b.length) {
        [dirs addObject:b];
        [dirs addObject:[b stringByAppendingPathComponent:@"eng13"]];
    }
    if (r.length) {
        [dirs addObject:r];
        [dirs addObject:[r stringByAppendingPathComponent:@"eng13"]];
    }
    NSString *own = [[NSBundle bundleForClass:NSClassFromString(@"SPPipeAnchor") ?: [NSObject class]] bundlePath];
    if (own.length) [dirs addObject:own];

    for (NSString *dir in dirs) {
        NSString *p = [dir stringByAppendingPathComponent:name];
        NSData *d = [NSData dataWithContentsOfFile:p];
        if (d.length) {
            SPNote([NSString stringWithFormat:@"bundle blob %@ (%lu bytes) from %@",
                    name, (unsigned long)d.length, dir]);
            return d;
        }
    }
    return nil;
}

static NSData *SPDocBlob(NSString *name) {
    return [NSData dataWithContentsOfFile:[SPDocsDir() stringByAppendingPathComponent:name]];
}

#pragma mark - capture

static void SPSplitAndStore(NSData *p) {
    if (!p.length) return;

    if (SPOn(@"dumpfull")) {
        SPWriteText(@"sp_live_payload.hex", SPHexOf(p, p.length));
    }

    if (p.length >= SPF1_LEN) {
        g_liveF1 = [p subdataWithRange:NSMakeRange(0, SPF1_LEN)];
        [g_liveF1 writeToFile:SPPath(@"sp_live_f1.bin") atomically:YES];
    }
    if (p.length >= SPF1F2_LEN && SPHeadOK(p)) {
        g_liveF2 = [p subdataWithRange:NSMakeRange(SPF1_LEN, SPF2_LEN)];
        [g_liveF2 writeToFile:SPPath(@"sp_live_f2.bin") atomically:YES];
        g_liveF6 = (p.length > SPF1F2_LEN)
                 ? [p subdataWithRange:NSMakeRange(SPF1F2_LEN, p.length - SPF1F2_LEN)]
                 : nil;
        if (g_liveF6.length) [g_liveF6 writeToFile:SPPath(@"sp_live_f6.bin") atomically:YES];
    }

    [p writeToFile:SPPath(@"sp_live_payload.bin") atomically:YES];
}

#pragma mark - inject

static BOOL SPApplyHead(NSMutableData *m, NSData *blob, NSUInteger off, NSUInteger len) {
    if (!blob.length || blob.length != len) return NO;
    if (m.length < off + len) return NO;
    [m replaceBytesInRange:NSMakeRange(off, len) withBytes:blob.bytes];
    return YES;
}

/* full → f6 → f2, first match wins — same precedence as the original. */
static NSData *SPBuildPatched(NSData *in) {
    NSData *full = SPPayload(SPKeyFull) ?: SPDocBlob(@"att_full_inject.bin");
    if (full.length >= 201) {
        SPNote([NSString stringWithFormat:@"inject FULL (%lu bytes) — verbatim",
                (unsigned long)full.length]);
        return full;
    }

    NSData *f6 = SPPayload(SPKeyF6);
    if (!f6.length) f6 = SPBundleBlob(@"cleanf6.bin");
    if (!f6.length) f6 = SPDocBlob(@"att_f6_inject.bin");
    if (f6.length > 199 && in.length >= SPF1F2_LEN && SPHeadOK(in)) {
        NSMutableData *out = [in mutableCopy];
        [out appendData:f6];
        SPNote([NSString stringWithFormat:@"inject f6: keep our f1+f2 (%dB) + f6 (%lu bytes)",
                SPF1F2_LEN, (unsigned long)f6.length]);
        return out;
    }

    NSData *f1 = SPOff(@"nof1inject") ? nil : (SPPayload(SPKeyF1) ?: SPDocBlob(@"f1inject.bin"));
    NSData *f2 = SPPayload(SPKeyF2) ?: SPDocBlob(@"f2inject.bin");

    BOOL wantF1 = (f1.length == SPF1_LEN);
    BOOL wantF2 = (f2.length == SPF2_LEN);

    if (!wantF1 && !wantF2) {
        SPNote(@"no override available — payload left untouched");
        return in;
    }
    if (in.length < SPF1F2_LEN || !SPHeadOK(in)) {
        SPNote([NSString stringWithFormat:
                @"override skipped: payload head unexpected (%lu bytes, %@)",
                (unsigned long)in.length, SPHexOf(in, 16)]);
        return in;
    }

    NSMutableData *out = [in mutableCopy];
    NSString *what = @"";
    if (wantF1 && SPApplyHead(out, f1, 0, SPF1_LEN)) {
        what = @"f1";
    }
    if (wantF2 && SPApplyHead(out, f2, SPF1_LEN, SPF2_LEN)) {
        what = what.length ? [what stringByAppendingString:@"+f2"] : @"f2";
        SPNote(@"f2 overwritten in place: 180B @off14");
    }
    if (what.length) {
        SPNote([NSString stringWithFormat:@"inject %@ -> %lu bytes",
                what, (unsigned long)out.length]);
        return out;
    }
    return in;
}

#pragma mark - the hook body

static id SPProcessPayload(id in, id path, long type) {
    if (![in isKindOfClass:[NSData class]] || ((NSData *)in).length == 0) return in;

    NSData *data = (NSData *)in;
    g_seen++;
    g_lastIn = data;

    SPSplitAndStore(data);

    SPNote([NSString stringWithFormat:@"payload #%lu path=%@ type=%ld len=%lu head=%@",
            (unsigned long)g_seen, path ?: @"?", type,
            (unsigned long)data.length, SPHexOf(data, 32)]);

    NSData *out = SPBuildPatched(data);

    if (out.length != data.length || ![out isEqualToData:data]) {
        g_patched++;
        [out writeToFile:SPPath(@"sp_sent_payload.bin") atomically:YES];
        SPNote([NSString stringWithFormat:@"payload #%lu patched -> %lu bytes",
                (unsigned long)g_seen, (unsigned long)out.length]);
    }

    g_lastOut = out;
    return out;
}

static id sp_gen3(id self, SEL _cmd, id a1, id a2, long a3) {
    IMP orig = SPPipeOrigFor(self, _cmd);
    id in = orig ? ((id (*)(id, SEL, id, id, long))orig)(self, _cmd, a1, a2, a3) : nil;
    @try {
        return SPProcessPayload(in, a1, a3);
    } @catch (__unused NSException *e) {
        return in;
    }
}

static id sp_gen2(id self, SEL _cmd, id a1, id a2) {
    IMP orig = SPPipeOrigFor(self, _cmd);
    id in = orig ? ((id (*)(id, SEL, id, id))orig)(self, _cmd, a1, a2) : nil;
    @try {
        return SPProcessPayload(in, a1, -1);
    } @catch (__unused NSException *e) {
        return in;
    }
}

/* Return value is passed through untouched as a machine word: on some builds the
   reason is an enum, on others a boxed object, and a uintptr return is ABI-correct
   for both — nothing gets reinterpreted, only logged. */
static uintptr_t sp_failReason(id self, SEL _cmd) {
    IMP orig = SPPipeOrigFor(self, _cmd);
    uintptr_t v = orig ? ((uintptr_t (*)(id, SEL))orig)(self, _cmd) : 0;
    @try {
        SPNote([NSString stringWithFormat:@"[server] -[%@ %@] = %lu (0x%lx)",
                NSStringFromClass([self class]), NSStringFromSelector(_cmd),
                (unsigned long)v, (unsigned long)v]);
    } @catch (__unused NSException *e) { }
    return v;
}

static void sp_vendorGen(id self, SEL _cmd, id keyId, id attestation, id assertion,
                         void *error, double overhead, id handler) {
    @try {
        NSUInteger att = [attestation isKindOfClass:[NSData class]] ? [(NSData *)attestation length] : 0;
        NSUInteger asr = [assertion isKindOfClass:[NSData class]] ? [(NSData *)assertion length] : 0;
        SPNote([NSString stringWithFormat:
                @"[server] vendorAttestation keyId=%@ attest=%luB assert=%luB overhead=%.1f",
                SPStr(keyId), (unsigned long)att, (unsigned long)asr, overhead]);
    } @catch (__unused NSException *e) { }
    IMP orig = SPPipeOrigFor(self, _cmd);
    if (orig) {
        ((void (*)(id, SEL, id, id, id, void *, double, id))orig)
            (self, _cmd, keyId, attestation, assertion, error, overhead, handler);
    }
}

#pragma mark - install

/* original IMP lookup: walk the receiver's class chain, since the owning class of
   a swizzled method can be any ancestor of the receiver. */
IMP SPPipeOrigFor(id self, SEL sel) {
    if (!g_origMap) return NULL;
    const char *s = sel_getName(sel);
    for (Class c = object_getClass(self); c; c = class_getSuperclass(c)) {
        NSString *key = [NSString stringWithFormat:@"%s|%s", class_getName(c), s];
        NSValue *v = g_origMap[key];
        if (v) return (IMP)[v pointerValue];
    }
    return NULL;
}

/* Swizzles `sel` on every class that carries its OWN implementation. Returns the
   number of methods replaced. */
static NSInteger SPInstallEverywhere(NSString *selName, IMP newImp) {
    SEL sel = NSSelectorFromString(selName);
    if (!sel) return 0;
    if (!g_origMap) g_origMap = [NSMutableDictionary dictionary];

    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return 0;
    Class *classes = (Class *)malloc(sizeof(Class) * (size_t)count);
    if (!classes) return 0;
    count = objc_getClassList(classes, count);

    NSInteger hit = 0;
    for (int i = 0; i < count; i++) {
        Class c = classes[i];
        unsigned int n = 0;
        Method *list = class_copyMethodList(c, &n);
        if (!list) continue;
        for (unsigned int k = 0; k < n; k++) {
            if (method_getName(list[k]) != sel) continue;
            IMP cur = method_getImplementation(list[k]);
            if (cur == newImp) break;
            NSString *key = [NSString stringWithFormat:@"%s|%s", class_getName(c), sel_getName(sel)];
            g_origMap[key] = [NSValue valueWithPointer:(const void *)cur];
            method_setImplementation(list[k], newImp);
            hit++;
            break;
        }
        free(list);
    }
    free(classes);
    return hit;
}

void SPInstallPayloadPipe(void) {
    if (SPOff(@"nopipe")) {
        SPTrace(@"[pipe] disabled by marker nopipe");
        return;
    }

    NSInteger a = SPInstallEverywhere(@"generateAttestationPayloadForLoginOrRegistration:requestPath:requestType:",
                                      (IMP)sp_gen3);
    NSInteger b = SPInstallEverywhere(@"generateAttestationPayloadForLogin:requestPath:",
                                      (IMP)sp_gen2);

    SPNote([NSString stringWithFormat:@"installed gen3=%ld gen2=%ld", (long)a, (long)b]);
    if (a == 0 && b == 0) {
        SPNote(@"WARNING: neither payload selector found — the class layout changed on this build");
    }

    /* the server's own verdict — logged only, never altered */
    SPInstallEverywhere(@"attestationFailureReason", (IMP)sp_failReason);
    SPInstallEverywhere(@"clientAttestationFailureReason", (IMP)sp_failReason);
    SPInstallEverywhere(@"attestationRequired", (IMP)sp_failReason);
    SPInstallEverywhere(@"_generateVendorAttestationWithKeyId:attestation:assertion:error:overheadStartSec:completionHandler:",
                       (IMP)sp_vendorGen);

    NSData *f2 = SPPayload(SPKeyF2);
    NSData *f6 = SPPayload(SPKeyF6);
    NSData *full = SPPayload(SPKeyFull);
    SPNote([NSString stringWithFormat:@"blobs at install: f2=%lu f6=%lu full=%lu",
            (unsigned long)f2.length, (unsigned long)f6.length, (unsigned long)full.length]);
    if (!f2.length && !f6.length && !full.length) {
        SPNote(@"no override blob yet — the first login attempt will capture the real "
               @"payload into Documents/sp_live_payload.bin (send that file back)");
    }
}

NSData *SPPipeLiveF1(void)         { return g_liveF1; }
NSData *SPPipeLiveF2(void)         { return g_liveF2; }
NSData *SPPipeLiveF6(void)         { return g_liveF6; }
NSData *SPPipeLastPayloadIn(void)  { return g_lastIn; }
NSData *SPPipeLastPayloadOut(void) { return g_lastOut; }
NSUInteger SPPipeSeenCount(void)   { return g_seen; }
NSUInteger SPPipePatchCount(void)  { return g_patched; }
