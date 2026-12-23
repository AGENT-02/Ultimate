//
//  SPIdentity.m — devshield / namestrip / identity pinning
//
//  devshield
//     - logDurableDeviceIDWithContext:   reports the *durable* device id (the one
//       that survives a reinstall) to Snap. That is exactly the id that gets a
//       device flagged, so the call is dropped. `deviceTokenIdHash` is logged and,
//       with marker "devhash", replaced by a hash derived from our pinned devfp.
//
//  namestrip
//     Anything Snap reads out of Info.plist / NSProcessInfo that can betray an
//     injected dylib (bundle name suffixes, DYLD_* env vars, process arguments
//     naming a dylib path) is normalised before the client ever sees it.
//
//  Nothing here changes the DeviceCheck token itself — that is DCDevice, and it
//  is already handled in SPShield.m.
//

#import "SPCore.h"

static IMP  g_origBundleId     = NULL;
static IMP  g_origInfoValue    = NULL;
static IMP  g_origInfoDict     = NULL;
static IMP  g_origProcessArgs  = NULL;
static IMP  g_origProcessEnv   = NULL;
static IMP  g_origDeviceHash   = NULL;
static BOOL g_devInstalled     = NO;
static BOOL g_nameInstalled    = NO;

#pragma mark - string sanitiser

static NSArray<NSString *> *SPBadTokens(void) {
    static NSArray *tokens = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        tokens = @[ @"SnapPlus", @"SnapKM", @"SnapPlusAttest", @"Cydia", @"Sileo",
                    @"Substrate", @"Substitute", @"libhooker", @"ellekit",
                    @"Frida", @"frida", @"Dopamine", @"palera1n", @"unc0ver",
                    @"TweakInject", @"jbroot", @"/var/jb" ];
    });
    return tokens;
}

static BOOL SPHasBadToken(NSString *s) {
    if (!s.length) return NO;
    for (NSString *t in SPBadTokens()) {
        if ([s rangeOfString:t].location != NSNotFound) return YES;
    }
    return NO;
}

static id SPCleanValue(id value) {
    if ([value isKindOfClass:[NSString class]]) {
        return SPHasBadToken(value) ? @"" : value;
    }
    if ([value isKindOfClass:[NSArray class]]) {
        NSMutableArray *out = [NSMutableArray array];
        for (id v in (NSArray *)value) {
            id c = SPCleanValue(v);
            if (c) [out addObject:c];
        }
        return out;
    }
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        [(NSDictionary *)value enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
            id c = SPCleanValue(v);
            if (c && k) out[k] = c;
        }];
        return out;
    }
    return value;
}

#pragma mark - bundle hooks

static NSString *sp_bundleIdentifier(id self, SEL _cmd) {
    NSString *orig = nil;
    if (g_origBundleId) {
        NSString *(*fn)(id, SEL) = (NSString *(*)(id, SEL))g_origBundleId;
        orig = fn(self, _cmd);
    }
    if (![self isEqual:[NSBundle mainBundle]]) return orig;
    if (![orig isEqualToString:@"com.toyopagroup.picaboo"]) {
        SPTrace(@"[namestrip] bundleIdentifier %@ -> com.toyopagroup.picaboo", SPStr(orig));
        return @"com.toyopagroup.picaboo";
    }
    return orig;
}

static id sp_objectForInfoDictionaryKey(id self, SEL _cmd, NSString *key) {
    id v = nil;
    if (g_origInfoValue) {
        id (*fn)(id, SEL, NSString *) = (id (*)(id, SEL, NSString *))g_origInfoValue;
        v = fn(self, _cmd, key);
    }
    id cleaned = SPCleanValue(v);
    if (cleaned != v) SPTrace(@"[namestrip] Info.plist[%@] cleaned", SPStr(key));
    return cleaned;
}

static NSDictionary *sp_infoDictionary(id self, SEL _cmd) {
    NSDictionary *d = nil;
    if (g_origInfoDict) {
        NSDictionary *(*fn)(id, SEL) = (NSDictionary *(*)(id, SEL))g_origInfoDict;
        d = fn(self, _cmd);
    }
    if (![d isKindOfClass:[NSDictionary class]]) return d;
    id cleaned = SPCleanValue(d);
    return [cleaned isKindOfClass:[NSDictionary class]] ? cleaned : d;
}

static NSArray<NSString *> *sp_arguments(id self, SEL _cmd) {
    NSArray *a = nil;
    if (g_origProcessArgs) {
        NSArray *(*fn)(id, SEL) = (NSArray *(*)(id, SEL))g_origProcessArgs;
        a = fn(self, _cmd);
    }
    if (![a isKindOfClass:[NSArray class]]) return a;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:a.count];
    for (id v in a) {
        if ([v isKindOfClass:[NSString class]] && SPHasBadToken(v)) continue;
        [out addObject:v];
    }
    if (out.count != a.count) SPTrace(@"[namestrip] process arguments filtered (%lu -> %lu)",
                                      (unsigned long)a.count, (unsigned long)out.count);
    return out;
}

static NSDictionary<NSString *, NSString *> *sp_environment(id self, SEL _cmd) {
    NSDictionary *e = nil;
    if (g_origProcessEnv) {
        NSDictionary *(*fn)(id, SEL) = (NSDictionary *(*)(id, SEL))g_origProcessEnv;
        e = fn(self, _cmd);
    }
    if (![e isKindOfClass:[NSDictionary class]]) return e;

    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    [e enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
        if (![k isKindOfClass:[NSString class]]) return;
        NSString *key = (NSString *)k;
        if ([key hasPrefix:@"DYLD_"]) return;                 // injection breadcrumbs
        if ([key isEqualToString:@"_MSSafeMode"]) return;
        if ([key isEqualToString:@"__XCODE_BUILT_PRODUCTS_DIR_PATHS"]) return;
        if ([key isEqualToString:@"SIMULATOR_"]) return;
        out[key] = v;
    }];
    return out;
}

#pragma mark - devshield

static void sp_nop(void) { }

static id sp_deviceTokenIdHash(id self, SEL _cmd) {
    id v = nil;
    if (g_origDeviceHash) {
        id (*fn)(id, SEL) = (id (*)(id, SEL))g_origDeviceHash;
        v = fn(self, _cmd);
    }
    SPTrace(@"[devshield] deviceTokenIdHash = %@ (marker devhash=%d)",
            SPStr(v), SPOn(@"devhash"));

    if (!SPOn(@"devhash")) return v;                            // pass through

    NSData *devfp = SPDeviceFPData();
    if (!devfp.length) return v;
    NSString *h = [[SPHexStr(devfp) substringToIndex:MIN((NSUInteger)32, SPHexStr(devfp).length)] lowercaseString];
    return [h dataUsingEncoding:NSUTF8StringEncoding] ?: v;
}

void SPInstallDevShield(void) {
    if (g_devInstalled) return;
    g_devInstalled = YES;

    // pin the identity first so whatever still goes out is at least stable
    SPDeviceFPData(); SPDeviceUUIDData(); SPF42Data();

    if (SPOff(@"nodevshield")) {
        SPTrace(@"[devshield] disabled by marker nodevshield");
        return;
    }

    NSInteger a = SPSwapAllClasses(@"logDurableDeviceIDWithContext:", (IMP)sp_nop, nil);

    Class ident = SPClassLike(@"SnapDeviceIdentity");
    if (ident) {
        SPSwap(ident, NSSelectorFromString(@"logDurableDeviceIDWithContext:"), (IMP)sp_nop, NO);
        g_origDeviceHash = SPSwap(ident, NSSelectorFromString(@"deviceTokenIdHash"),
                                  (IMP)sp_deviceTokenIdHash, NO);
    } else {
        g_origDeviceHash = SPSwap(SPClassLike(@"deviceidentity"),
                                  NSSelectorFromString(@"deviceTokenIdHash"),
                                  (IMP)sp_deviceTokenIdHash, NO);
    }

    SPTrace(@"[devshield] durableID(nop)=%ld class=%@ hash=%@",
            (long)a, ident ? NSStringFromClass(ident) : @"none",
            g_origDeviceHash ? @"hooked" : @"missing");
}

#pragma mark - namestrip

void SPInstallNameStrip(void) {
    if (g_nameInstalled) return;
    g_nameInstalled = YES;

    if (SPOff(@"nostrip")) {
        SPTrace(@"[namestrip] disabled by marker nostrip");
        return;
    }

    Class bundle = [NSBundle class];
    g_origBundleId  = SPSwap(bundle, @selector(bundleIdentifier), (IMP)sp_bundleIdentifier, NO);
    g_origInfoValue = SPSwap(bundle, @selector(objectForInfoDictionaryKey:),
                             (IMP)sp_objectForInfoDictionaryKey, NO);
    g_origInfoDict  = SPSwap(bundle, @selector(infoDictionary), (IMP)sp_infoDictionary, NO);

    Class pi = [NSProcessInfo class];
    g_origProcessArgs = SPSwap(NSClassFromString(@"NSProcessInfo"), @selector(arguments),
                               (IMP)sp_arguments, NO);
    g_origProcessEnv  = SPSwap(NSClassFromString(@"NSProcessInfo"), @selector(environment),
                               (IMP)sp_environment, NO);
    (void)pi;

    SPTrace(@"[namestrip] installed bundleId=%d infoValue=%d infoDict=%d args=%d env=%d",
            g_origBundleId != NULL, g_origInfoValue != NULL, g_origInfoDict != NULL,
            g_origProcessArgs != NULL, g_origProcessEnv != NULL);
}
