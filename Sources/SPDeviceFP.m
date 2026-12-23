//
//  SPDeviceFP.m — persistent device identity
//
//  The f2 token is bound to a device fingerprint. If the fingerprint you ship
//  does not match the token, the server sees a mismatch and answers SS03 again.
//  So we keep one identity on disk and reuse it for every login:
//
//    Documents/sa_devfp        (8 bytes  — devfp)
//    Documents/sa_devuuid.txt  (uuid string)
//    Documents/sa_f42.bin      (vendor / f42 override)
//
//  Generated once, never rotated unless you delete the files.
//

#import "SPCore.h"

static NSData *gDevFP = nil;
static NSData *gDevUUID = nil;
static NSData *gF42 = nil;
static BOOL gInstalled = NO;

static NSData *SPLoadOrCreate(NSString *path, NSUInteger len) {
    NSData *d = [NSData dataWithContentsOfFile:path];
    if (d.length) return d;

    NSMutableData *m = [NSMutableData dataWithLength:len];
    if (len) arc4random_buf(m.mutableBytes, len);
    [m writeToFile:path atomically:YES];
    SP_LOG(@"created %@ (%lu bytes)", path.lastPathComponent, (unsigned long)len);
    return m;
}

NSData *SPDeviceFPData(void) {
    if (gDevFP) return gDevFP;
    NSString *p = [SPDocsDir() stringByAppendingPathComponent:@"sa_devfp"];
    gDevFP = SPLoadOrCreate(p, 8);
    return gDevFP;
}

NSData *SPDeviceUUIDData(void) {
    if (gDevUUID) return gDevUUID;
    NSString *p = [SPDocsDir() stringByAppendingPathComponent:@"sa_devuuid.txt"];
    NSString *s = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:NULL];
    if (!s.length) {
        s = [[NSUUID UUID] UUIDString];
        [s writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        SP_LOG(@"created sa_devuuid.txt = %@", s);
    }
    gDevUUID = [[s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                dataUsingEncoding:NSUTF8StringEncoding];
    return gDevUUID;
}

NSData *SPF42Data(void) {
    if (gF42) return gF42;
    NSString *p = [SPDocsDir() stringByAppendingPathComponent:@"sa_f42.bin"];
    gF42 = SPLoadOrCreate(p, 32);
    return gF42;
}

#pragma mark - optional hooks

// Some internal fingerprint getters are private ObjC methods; if they exist we pin them.
// Names differ between Snapchat builds, so we only touch what we find.
static NSArray<NSString *> *SPFingerprintSelectors(void) {
    return @[
        @"deviceFingerprint",
        @"devfp",
        @"deviceToken",
        @"clientDeviceId",
    ];
}

typedef struct SPFPRec {
    char  sel[128];
    IMP   orig;
    BOOL  sawString;
    BOOL  sawData;
    BOOL  opaque;      // returned something we cannot reproduce -> pass through
} SPFPRec;

static SPFPRec g_fpRecs[32];
static int     g_fpRecCount = 0;

static SPFPRec *SPFPRecFor(SEL sel) {
    const char *n = sel_getName(sel);
    if (!n) return NULL;
    for (int i = 0; i < g_fpRecCount; i++) {
        if (strncmp(g_fpRecs[i].sel, n, sizeof(g_fpRecs[0].sel) - 1) == 0) return &g_fpRecs[i];
    }
    return NULL;
}

//  Pinning a getter means handing back *our* value, so it has to come back in
//  the exact shape the original returned: an NSData[] where an NSData lived, a
//  hex NSString where a string lived. Guessing here is what turns a fingerprint
//  override into an "unrecognized selector" abort three frames later.
static id sp_fp(id self, SEL _cmd) {
    SPFPRec *r = SPFPRecFor(_cmd);
    id orig = nil;
    if (r && r->orig) {
        id (*fn)(id, SEL) = (id (*)(id, SEL))r->orig;
        orig = fn(self, _cmd);
    }

    if (r && !r->opaque) {
        if ([orig isKindOfClass:[NSString class]])      r->sawString = YES;
        else if ([orig isKindOfClass:[NSData class]])   r->sawData = YES;
        else if (orig)                                  r->opaque = YES;   // unknown class
    }

    if (r && r->opaque) return orig;                        // never fake a shape we do not know
    if (r && r->sawString && !r->sawData) return SPHexStr(SPDeviceFPData());
    return SPDeviceFPData();
}

void SPInstallDeviceFP(void) {
    if (gInstalled) return;
    gInstalled = YES;

    // force generation so files exist from first launch
    SPDeviceFPData();
    SPDeviceUUIDData();
    SPF42Data();

    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return;
    Class *classes = (Class *)malloc(sizeof(Class) * (size_t)count);
    if (!classes) return;
    count = objc_getClassList(classes, count);

    NSArray *sels = SPFingerprintSelectors();
    int pinned = 0;

    for (int i = 0; i < count; i++) {
        const char *name = class_getName(classes[i]);
        if (!name) continue;
        if (!(strstr(name, "Attest") || strstr(name, "Device") || strstr(name, "Snap"))) continue;

        for (NSString *selName in sels) {
            SEL sel = NSSelectorFromString(selName);
            Method m = class_getInstanceMethod(classes[i], sel);
            if (!m) continue;
            const char *types = method_getTypeEncoding(m);
            if (!types || types[0] != '@') continue;   // only object returns, and only zero-arg getters
            const char *args = strchr(types, ':');
            if (args) continue;
            if (g_fpRecCount >= (int)(sizeof(g_fpRecs) / sizeof(g_fpRecs[0]))) continue;
            if (method_getImplementation(m) == (IMP)sp_fp) continue;

            SPFPRec *rec = &g_fpRecs[g_fpRecCount++];
            memset(rec, 0, sizeof(*rec));
            const char *sn = sel_getName(sel);
            snprintf(rec->sel, sizeof(rec->sel), "%s", sn ? sn : "");
            rec->orig = method_setImplementation(m, (IMP)sp_fp);
            pinned++;
        }
    }
    free(classes);

    SP_LOG(@"[f2seal] DEVFP pinned on %d getter(s), devfp=%@", pinned, SPDeviceFPData());
}
