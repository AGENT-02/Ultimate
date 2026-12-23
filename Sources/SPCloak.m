//
//  SPCloak.m — cloak / headerclean / sigcloak / syscloak / frtrace / kcdump / idaudit
//
//  These are the "don't look like a hacked install" layers. Split in two groups,
//  because only one of them can honestly be done at runtime:
//
//  RUNTIME (real hooks in this file)
//     cloak      — every NSFileManager existence check for a jailbreak artifact
//                  answers NO, and attribute reads for those paths fail.
//     syscloak   — process arguments / environment / os version string are
//                  normalised (the arg+env part lives in SPIdentity.m).
//     frtrace    — opt-in: logs every read of Snapchat's own Mach-O file. Useful
//                  to see whether the client is fingerprinting its own binary.
//     kcdump     — opt-in: lists keychain items (service/account/label). With
//                  marker "kcdump_raw" it also dumps the values as hex.
//     idaudit    — opt-in: one report with device identity, payload inventory,
//                  jailbreak artifacts found, our own image path, main image
//                  load-command anomalies.
//
//  BUILD TIME (cannot be fixed by a hook)
//     sigcloak / symcloak / headerclean
//        Hiding our own dylib from dyld enumeration, from symbol lookups and from
//        a Mach-O header comparison is a linker problem, not a runtime one:
//          -Wl,-x -Wl,-dead_strip -Wl,-no_exported_symbols
//          + a non-descriptive install_name (build.sh does this already).
//        SPHeaderAudit() below reports what the main image currently looks like
//        so you can see whether anything is left to hide.
//

#import "SPCore.h"
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <Security/Security.h>

static IMP  g_origFileExists   = NULL;
static IMP  g_origFileExistsDir = NULL;
static IMP  g_origAttributes   = NULL;
static IMP  g_origOSVersion    = NULL;
static IMP  g_origDataContents = NULL;
static BOOL g_cloakInstalled   = NO;
static BOOL g_traceInstalled   = NO;
static BOOL g_kcInstalled      = NO;

#pragma mark - cloak (file manager)

static BOOL sp_fileExistsAtPath(id self, SEL _cmd, NSString *path) {
    if (SPLooksLikeTweakPath(path)) {
        SPTrace(@"[cloak] fileExists(%@) -> NO", path);
        return NO;
    }
    BOOL (*fn)(id, SEL, NSString *) = (BOOL (*)(id, SEL, NSString *))g_origFileExists;
    return fn ? fn(self, _cmd, path) : NO;
}

static BOOL sp_fileExistsAtPathDir(id self, SEL _cmd, NSString *path, BOOL *isDir) {
    if (SPLooksLikeTweakPath(path)) {
        SPTrace(@"[cloak] fileExists(%@,isDir) -> NO", path);
        if (isDir) *isDir = NO;
        return NO;
    }
    BOOL (*fn)(id, SEL, NSString *, BOOL *) = (BOOL (*)(id, SEL, NSString *, BOOL *))g_origFileExistsDir;
    return fn ? fn(self, _cmd, path, isDir) : NO;
}

static NSDictionary *sp_attributes(id self, SEL _cmd, NSString *path, NSError **err) {
    if (SPLooksLikeTweakPath(path)) {
        if (err) {
            *err = [NSError errorWithDomain:NSCocoaErrorDomain code:260 userInfo:nil];
        }
        SPTrace(@"[cloak] attributes(%@) -> ENOENT", path);
        return nil;
    }
    NSDictionary *(*fn)(id, SEL, NSString *, NSError **) =
        (NSDictionary *(*)(id, SEL, NSString *, NSError **))g_origAttributes;
    return fn ? fn(self, _cmd, path, err) : nil;
}

#pragma mark - syscloak

static NSString *sp_osVersionString(id self, SEL _cmd) {
    NSString *v = nil;
    if (g_origOSVersion) {
        NSString *(*fn)(id, SEL) = (NSString *(*)(id, SEL))g_origOSVersion;
        v = fn(self, _cmd);
    }
    if (!v.length) return @"Version 17.0 (Build 21A326)";
    return v;
}

#pragma mark - install

void SPInstallCloak(void) {
    if (g_cloakInstalled) return;
    g_cloakInstalled = YES;

    if (SPOff(@"nocloak")) {
        SPTrace(@"[cloak] disabled by marker nocloak");
        return;
    }

    Class fm = [NSFileManager class];
    g_origFileExists    = SPSwap(fm, @selector(fileExistsAtPath:), (IMP)sp_fileExistsAtPath, NO);
    g_origFileExistsDir = SPSwap(fm, @selector(fileExistsAtPath:isDirectory:),
                                 (IMP)sp_fileExistsAtPathDir, NO);
    g_origAttributes    = SPSwap(fm, @selector(attributesOfItemAtPath:error:),
                                 (IMP)sp_attributes, NO);

    Class pi = NSClassFromString(@"NSProcessInfo");
    g_origOSVersion     = SPSwap(pi, @selector(operatingSystemVersionString),
                                 (IMP)sp_osVersionString, NO);
    (void)g_origOSVersion;

    SPTrace(@"[cloak] installed exists=%d isDir=%d attrs=%d",
            g_origFileExists != NULL, g_origFileExistsDir != NULL, g_origAttributes != NULL);
}

#pragma mark - audit

void SPCloakAudit(void) {
    if (SPOff(@"noaudit")) return;

    NSMutableString *r = [NSMutableString string];
    [r appendFormat:@"SnapPlusAttest cloak audit %@\n", [NSDate date]];
    [r appendFormat:@"bundle=%@\n", SPStr([NSBundle mainBundle].bundleIdentifier)];

    [r appendString:@"\n-- jailbreak artifacts visible --\n"];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *probe = @[ @"/Applications/Cydia.app", @"/Library/MobileSubstrate/MobileSubstrate.dylib",
                        @"/var/jb", @"/usr/sbin/frida-server", @"/bin/bash", @"/usr/lib/libhooker.dylib" ];
    for (NSString *p in probe) {
        [r appendFormat:@"%@ %@\n", [fm fileExistsAtPath:p] ? @"FOUND   " : @"clean   ", p];
    }

    [r appendString:@"\n-- loaded images (non-system) --\n"];
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *s = [NSString stringWithUTF8String:name];
        if (!s.length) continue;
        if ([s hasPrefix:@"/System/"] || [s hasPrefix:@"/usr/lib/"]) continue;
        [r appendFormat:@"%s %@\n", _dyld_get_image_header(i) ? "IMG" : "???", s];
    }

    [r appendString:@"\n-- payload inventory --\n"];
    [r appendFormat:@"f1=%lu f2=%lu f6=%lu full=%lu devfp=%lu devuuid=%lu f42=%lu\n",
        (unsigned long)SPPayload(SPKeyF1).length, (unsigned long)SPPayload(SPKeyF2).length,
        (unsigned long)SPPayload(SPKeyF6).length, (unsigned long)SPPayload(SPKeyFull).length,
        (unsigned long)SPDeviceFPData().length, (unsigned long)SPDeviceUUIDData().length,
        (unsigned long)SPF42Data().length];

    SPWriteText(@"sp_cloak_audit.txt", r);
    SPTrace(@"[cloak] audit written (%lu chars)", (unsigned long)r.length);
}

void SPHeaderAudit(void) {
    if (SPOff(@"noheaderaudit")) return;

    const struct mach_header_64 *hdr =
        (const struct mach_header_64 *)_dyld_get_image_header(0);
    if (!hdr) return;

    const uint8_t *base = (const uint8_t *)hdr;
    const uint8_t *p = base + sizeof(struct mach_header_64);
    NSMutableString *r = [NSMutableString string];
    [r appendFormat:@"main image load commands @ %p\n", (const void *)hdr];

    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB ||
            lc->cmd == LC_REEXPORT_DYLIB) {
            const struct dylib_command *dc = (const struct dylib_command *)lc;
            const char *name = (const char *)(p + dc->dylib.name.offset);
            NSString *s = name ? [NSString stringWithUTF8String:name] : @"?";
            BOOL suspicious = s.length && ![s hasPrefix:@"/usr/lib/"] && ![s hasPrefix:@"/System/"];
            [r appendFormat:@"%@ %@\n", suspicious ? @"INJECTED?" : @"system   ", s];
        }
        if (lc->cmdsize == 0) break;
        p += lc->cmdsize;
    }

    NSString *prev = SPReadText(@"sp_header_audit.txt") ?: @"";
    SPWriteText(@"sp_header_audit.txt", [[prev stringByAppendingString:r] stringByAppendingString:@"\n"]);
    SPTrace(@"[headerclean] audit written (%lu chars)", (unsigned long)r.length);
}

#pragma mark - frtrace (opt-in)

static void SPFRTraceNote(NSString *path) {
    if (!path.length) return;
    NSString *exe = [NSBundle mainBundle].executablePath;
    if (!exe.length) return;
    if (![path isEqualToString:exe]) return;
    SPTrace(@"[frtrace] main binary read: %@", path);
    SPAppendText(@"frtrace.log", [NSString stringWithFormat:@"%@ %@\n", [NSDate date], path]);
}

static NSData *sp_dataWithContentsOfFile(id self, SEL _cmd, NSString *path) {
    SPFRTraceNote(path);
    NSData *(*fn)(id, SEL, NSString *) = (NSData *(*)(id, SEL, NSString *))g_origDataContents;
    return fn ? fn(self, _cmd, path) : nil;
}

void SPInstallFRTrace(void) {
    if (g_traceInstalled) return;
    g_traceInstalled = YES;

    if (!SPOn(@"frtrace")) {
        SPTrace(@"[frtrace] off (create Documents/frtrace to enable)");
        return;
    }

    g_origDataContents = SPSwap([NSData class], @selector(dataWithContentsOfFile:),
                                (IMP)sp_dataWithContentsOfFile, YES);
    if (!g_origDataContents) {
        g_origDataContents = SPSwap([NSData class], @selector(dataWithContentsOfFile:),
                                    (IMP)sp_dataWithContentsOfFile, NO);
    }
    SPTrace(@"[frtrace] installed origin=%d", g_origDataContents != NULL);
}

#pragma mark - kcdump (opt-in)

void SPInstallKCDump(void) {
    if (g_kcInstalled) return;
    g_kcInstalled = YES;

    if (!SPOn(@"kcdump")) {
        SPTrace(@"[kcdump] off (create Documents/kcdump to enable)");
        return;
    }

    BOOL raw = SPOn(@"kcdump_raw");
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"keychain dump %@\n", [NSDate date]];

    NSArray *classes = @[ (__bridge id)kSecClassGenericPassword, (__bridge id)kSecClassInternetPassword ];
    NSUInteger total = 0;

    for (id kclass in classes) {
        NSMutableDictionary *q = [NSMutableDictionary dictionary];
        q[(__bridge id)kSecClass] = kclass;
        q[(__bridge id)kSecReturnAttributes] = @YES;
        q[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;

        CFTypeRef result = NULL;
        OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)q, &result);
        if (st != errSecSuccess || !result) {
            [out appendFormat:@"class %@ -> OSStatus %d\n", kclass, (int)st];
            if (result) CFRelease(result);
            continue;
        }

        NSArray *items = (__bridge_transfer NSArray *)result;
        if (![items isKindOfClass:[NSArray class]]) items = @[ items ];

        for (NSDictionary *item in items) {
            if (![item isKindOfClass:[NSDictionary class]]) continue;
            total++;
            [out appendFormat:@"- svc=%@ acct=%@ lbl=%@\n",
                SPStr(item[(__bridge id)kSecAttrService]),
                SPStr(item[(__bridge id)kSecAttrAccount]),
                SPStr(item[(__bridge id)kSecAttrLabel])];
            if (!raw) continue;

            NSMutableDictionary *q2 = [NSMutableDictionary dictionary];
            q2[(__bridge id)kSecClass] = kclass;
            q2[(__bridge id)kSecReturnData] = @YES;
            q2[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
            if (item[(__bridge id)kSecAttrAccount])
                q2[(__bridge id)kSecAttrAccount] = item[(__bridge id)kSecAttrAccount];
            if (item[(__bridge id)kSecAttrService])
                q2[(__bridge id)kSecAttrService] = item[(__bridge id)kSecAttrService];

            CFTypeRef data = NULL;
            if (SecItemCopyMatching((__bridge CFDictionaryRef)q2, &data) == errSecSuccess && data) {
                NSData *d = (__bridge_transfer NSData *)data;
                if ([d isKindOfClass:[NSData class]]) {
                    [out appendFormat:@"  value=%luB %@\n", (unsigned long)d.length,
                        [[SPHexStr(d) substringToIndex:MIN((NSUInteger)96, SPHexStr(d).length)] description]];
                }
            }
        }
    }

    [out appendFormat:@"total=%lu\n", (unsigned long)total];
    SPWriteText(@"kcdump.txt", out);
    SPTrace(@"[kcdump] dumped %lu items (raw=%d)", (unsigned long)total, raw);
}
