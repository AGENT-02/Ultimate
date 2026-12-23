//
//  SPCore.m â SnapPlusAttest shared runtime helpers
//

#import "SPCore.h"
#import <stdarg.h>
#import <stdlib.h>
#import <string.h>

#pragma mark - markers

BOOL SPOff(NSString *marker) {
    if (!marker.length) return NO;
    return [[NSFileManager defaultManager] fileExistsAtPath:SPPath(marker)];
}

BOOL SPOn(NSString *marker) {
    return SPPath(marker).length ? [[NSFileManager defaultManager] fileExistsAtPath:SPPath(marker)] : NO;
}

#pragma mark - files

NSString *SPPath(NSString *name) {
    return [SPDocsDir() stringByAppendingPathComponent:name ?: @""];
}

BOOL SPWriteText(NSString *name, NSString *text) {
    if (!name.length) return NO;
    NSError *err = nil;
    BOOL ok = [text ?: @"" writeToFile:SPPath(name)
                            atomically:YES
                              encoding:NSUTF8StringEncoding
                                 error:&err];
    if (!ok && err) SPTrace(@"write %@ failed: %@", name, err.localizedDescription);
    return ok;
}

BOOL SPAppendText(NSString *name, NSString *text) {
    if (!name.length) return NO;
    NSString *old = [NSString stringWithContentsOfFile:SPPath(name)
                                             encoding:NSUTF8StringEncoding
                                                error:NULL] ?: @"";
    return SPWriteText(name, [old stringByAppendingString:text ?: @""]);
}

NSString *SPReadText(NSString *name) {
    if (!name.length) return nil;
    return [NSString stringWithContentsOfFile:SPPath(name)
                                     encoding:NSUTF8StringEncoding
                                        error:NULL];
}

#pragma mark - tracing

static BOOL gTraceOn = YES;
static BOOL gTraceInit = NO;

void SPTraceReset(void) {
    gTraceInit = NO;
    gTraceOn = !SPOff(@"notrace");
    SPWriteText(@"sp_trace.log", @"");
}

void SPTrace(NSString *fmt, ...) {
    if (!gTraceInit) {
        gTraceInit = YES;
        gTraceOn = !SPOff(@"notrace");
    }
    if (!gTraceOn || !fmt.length) return;

    va_list ap;
    va_start(ap, fmt);
    NSString *body = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);

    static NSDateFormatter *df = nil;
    if (!df) {
        df = [[NSDateFormatter alloc] init];
        df.dateFormat = @"HH:mm:ss.SSS";
    }
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", [df stringFromDate:[NSDate date]], body];

    NSString *p = [SPDocsDir() stringByAppendingPathComponent:@"sp_trace.log"];
    FILE *f = fopen(p.fileSystemRepresentation, "a");
    if (!f) return;
    fputs(line.UTF8String, f);
    fclose(f);
}

#pragma mark - swizzling

IMP SPSwap(Class cls, SEL sel, IMP newIMP, BOOL classMethod) {
    if (!cls || !sel || !newIMP) return NULL;
    Method m = classMethod ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m) return NULL;
    IMP old = method_getImplementation(m);
    if (old == newIMP) return old;
    method_setImplementation(m, newIMP);
    return old;
}

static Class *SPAllClasses(int *outCount) {
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) { if (outCount) *outCount = 0; return NULL; }
    Class *cs = (Class *)malloc(sizeof(Class) * (size_t)n);
    if (!cs) { if (outCount) *outCount = 0; return NULL; }
    n = objc_getClassList(cs, n);
    if (outCount) *outCount = n;
    return cs;
}

NSInteger SPSwapAllClasses(NSString *selName, IMP newIMP, NSString *nameContains) {
    if (!selName.length || !newIMP) return 0;
    int n = 0;
    Class *cs = SPAllClasses(&n);
    if (!cs) return 0;

    SEL sel = NSSelectorFromString(selName);
    const char *filter = nameContains.length ? nameContains.UTF8String : NULL;
    NSInteger hits = 0;

    for (int i = 0; i < n; i++) {
        Class c = cs[i];
        const char *nm = class_getName(c);
        if (!nm) continue;
        if (filter && !strstr(nm, filter)) continue;
        Method m = class_getInstanceMethod(c, sel);
        if (!m) continue;
        if (method_getImplementation(m) == newIMP) continue;
        method_setImplementation(m, newIMP);
        hits++;
    }
    free(cs);
    return hits;
}

NSInteger SPSwapPrefixes(NSString *classContains,
                         NSArray<NSString *> *selPrefixes,
                         IMP newIMP) {
    if (!selPrefixes.count || !newIMP) return 0;
    int n = 0;
    Class *cs = SPAllClasses(&n);
    if (!cs) return 0;

    const char *filter = classContains.length ? classContains.UTF8String : NULL;
    NSInteger hits = 0;

    for (int i = 0; i < n; i++) {
        Class c = cs[i];
        const char *nm = class_getName(c);
        if (!nm) continue;
        if (filter && !strstr(nm, filter)) continue;

        unsigned int mc = 0;
        Method *methods = class_copyMethodList(c, &mc);
        if (!methods) continue;
        for (unsigned int k = 0; k < mc; k++) {
            Method m = methods[k];
            const char *sn = sel_getName(method_getName(m));
            if (!sn) continue;
            BOOL match = NO;
            for (NSString *prefix in selPrefixes) {
                if (strncmp(sn, prefix.UTF8String, prefix.length) == 0) { match = YES; break; }
            }
            if (!match) continue;
            if (method_getImplementation(m) == newIMP) continue;
            method_setImplementation(m, newIMP);
            hits++;
        }
        free(methods);
    }
    free(cs);
    return hits;
}

#pragma mark - type-safe neutralisers

//  Stubs are separate C functions, not blocks, so the ABI is exactly what the
//  caller expects: the value goes back in the same register class the real
//  method used. Nothing here reads `self` or `_cmd`.

static void            sp_r_void(void)                 { }
static id              sp_r_obj(id s, SEL c)           { return nil; }
static void           *sp_r_ptr(id s, SEL c)           { return NULL; }
static char            sp_r_c(id s, SEL c)             { return 0; }
static unsigned char   sp_r_C(id s, SEL c)             { return 0; }
static short           sp_r_s(id s, SEL c)             { return 0; }
static unsigned short  sp_r_S(id s, SEL c)             { return 0; }
static int             sp_r_i(id s, SEL c)             { return 0; }
static unsigned int    sp_r_I(id s, SEL c)             { return 0; }
static long            sp_r_l(id s, SEL c)             { return 0; }
static unsigned long   sp_r_L(id s, SEL c)             { return 0; }
static long long       sp_r_q(id s, SEL c)             { return 0; }
static unsigned long long sp_r_Q(id s, SEL c)          { return 0; }
static float           sp_r_f(id s, SEL c)             { return 0.0f; }
static double          sp_r_d(id s, SEL c)             { return 0.0; }
static long double     sp_r_D(id s, SEL c)             { return 0.0L; }

IMP SPStubForReturnType(const char *types) {
    if (!types || !types[0]) return NULL;
    switch (types[0]) {
        case 'v': return (IMP)sp_r_void;
        case '@':            // object / block / Class-as-id
        case '#':
        case ':': return (IMP)sp_r_obj;
        case '*':
        case '^': return (IMP)sp_r_ptr;
        case 'c': return (IMP)sp_r_c;
        case 'B':
        case 'C': return (IMP)sp_r_C;
        case 's': return (IMP)sp_r_s;
        case 'S': return (IMP)sp_r_S;
        case 'i': return (IMP)sp_r_i;
        case 'I': return (IMP)sp_r_I;
        case 'l': return (IMP)sp_r_l;
        case 'L': return (IMP)sp_r_L;
        case 'q': return (IMP)sp_r_q;
        case 'Q': return (IMP)sp_r_Q;
        case 'f': return (IMP)sp_r_f;
        case 'd': return (IMP)sp_r_d;
        case 'D': return (IMP)sp_r_D;
        default:  return NULL;   // '{' struct  '(' union  '[' array  'b' bitfield
    }
}

BOOL SPNeutralizeMethod(Method m) {
    if (!m) return NO;
    const char *types = method_getTypeEncoding(m);
    IMP stub = SPStubForReturnType(types);
    if (!stub) {
        SPTrace(@"[shield] SKIP %s â return type '%s' is not representable, method left untouched",
                sel_getName(method_getName(m)), types ?: "?");
        return NO;
    }
    if (method_getImplementation(m) == stub) return YES;
    method_setImplementation(m, stub);
    return YES;
}

void SPNeutralizeSelector(Class cls, SEL sel) {
    if (!cls || !sel) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) m = class_getClassMethod(cls, sel);
    SPNeutralizeMethod(m);
}

NSInteger SPSwapAllClassesSafe(NSString *selName, NSString *nameContains) {
    if (!selName.length) return 0;
    int n = 0;
    Class *cs = SPAllClasses(&n);
    if (!cs) return 0;

    SEL sel = NSSelectorFromString(selName);
    const char *filter = nameContains.length ? nameContains.UTF8String : NULL;
    NSInteger hits = 0, skipped = 0, logged = 0;

    for (int i = 0; i < n; i++) {
        Class c = cs[i];
        const char *nm = class_getName(c);
        if (!nm) continue;
        if (filter && !strstr(nm, filter)) continue;

        Method m = class_getInstanceMethod(c, sel);
        if (!m) continue;

        const char *types = method_getTypeEncoding(m);
        IMP stub = SPStubForReturnType(types);
        if (!stub) {
            skipped++;
            if (logged++ < 20) {
                SPTrace(@"[shield] SKIP %s %s ('%s')", nm, sel_getName(sel), types ?: "?");
            }
            continue;
        }
        if (method_getImplementation(m) == stub) continue;
        method_setImplementation(m, stub);
        hits++;
    }
    free(cs);
    SPTrace(@"[shield] %@ -> %ld neutralised, %ld skipped (bad return type)",
            selName, (long)hits, (long)skipped);
    return hits;
}

NSInteger SPSwapPrefixesSafe(NSString *classContains,
                             NSArray<NSString *> *selPrefixes) {
    if (!selPrefixes.count) return 0;
    int n = 0;
    Class *cs = SPAllClasses(&n);
    if (!cs) return 0;

    const char *filter = classContains.length ? classContains.UTF8String : NULL;
    NSInteger hits = 0, skipped = 0, logged = 0;

    for (int i = 0; i < n; i++) {
        Class c = cs[i];
        const char *nm = class_getName(c);
        if (!nm) continue;
        if (filter && !strstr(nm, filter)) continue;

        unsigned int mc = 0;
        Method *methods = class_copyMethodList(c, &mc);
        if (!methods) continue;

        for (unsigned int k = 0; k < mc; k++) {
            Method m = methods[k];
            const char *sn = sel_getName(method_getName(m));
            if (!sn) continue;

            BOOL match = NO;
            for (NSString *prefix in selPrefixes) {
                if (strncmp(sn, prefix.UTF8String, prefix.length) == 0) { match = YES; break; }
            }
            if (!match) continue;

            const char *types = method_getTypeEncoding(m);
            IMP stub = SPStubForReturnType(types);
            if (!stub) {
                skipped++;
                if (logged++ < 20) SPTrace(@"[shield] SKIP %s %s ('%s')", nm, sn, types ?: "?");
                continue;
            }
            if (method_getImplementation(m) == stub) continue;
            method_setImplementation(m, stub);
            hits++;
        }
        free(methods);
    }
    free(cs);
    SPTrace(@"[shield] %@* -> %ld neutralised, %ld skipped (bad return type)",
            classContains ?: @"(?)*", (long)hits, (long)skipped);
    return hits;
}

#pragma mark - fast-enumeration guard

//  Only reached for objects whose class does NOT implement fast enumeration â
//  i.e. exactly the situations that used to raise
//  "-[... countByEnumeratingWithState:objects:count:]: unrecognized selector".
//  Answering 0 turns the loop into a no-op instead of an abort.
static NSUInteger sp_fa_empty(id self, SEL _cmd, void *state,
                              id __unsafe_unretained *buffer, NSUInteger len) {
    static int logged = 0;
    if (logged < 25) {
        logged++;
        SPTrace(@"[fa-guard] %s is not a collection â enumerated as empty",
                class_getName(object_getClass(self)));
    }
    return 0;
}

void SPInstallFAGuard(void) {
    if (SPOff(@"nofa_guard")) {
        SPTrace(@"[fa-guard] disabled by marker nofa_guard");
        return;
    }
    SEL sel = NSSelectorFromString(@"countByEnumeratingWithState:objects:count:");
    if (!sel) return;
    if (class_addMethod([NSObject class], sel, (IMP)sp_fa_empty, "Q@:^v^@Q")) {
        SPTrace(@"[fa-guard] installed on NSObject (empty enumeration fallback)");
    } else {
        SPTrace(@"[fa-guard] already present on NSObject â left as is");
    }
}

#pragma mark - crash logger

static NSUncaughtExceptionHandler *g_prevExceptionHandler = NULL;

static void sp_uncaught(NSException *e) {
    @try {
        NSMutableString *s = [NSMutableString string];
        [s appendFormat:@"uncaught %@\nreason=%@\n", e.name, e.reason];
        if (e.userInfo) [s appendFormat:@"userInfo=%@\n", e.userInfo];
        NSArray *sym = [e callStackSymbols];
        if (sym.count) [s appendFormat:@"stack=\n%@\n", [sym componentsJoinedByString:@"\n"]];
        SPWriteText(@"sp_crash.log", s);
    } @catch (NSException *inner) { (void)inner; }
    if (g_prevExceptionHandler) g_prevExceptionHandler(e);
}

void SPInstallCrashLogger(void) {
    if (SPOff(@"nocrashlog")) return;
    g_prevExceptionHandler = NSGetUncaughtExceptionHandler();
    NSSetUncaughtExceptionHandler(sp_uncaught);
    SPTrace(@"[crashlog] uncaught exception handler installed");
}

Class SPClassLike(NSString *needle) {
    if (!needle.length) return Nil;
    Class direct = NSClassFromString(needle);
    if (direct) return direct;

    int n = 0;
    Class *cs = SPAllClasses(&n);
    if (!cs) return Nil;

    Class found = Nil;
    const char *needleC = needle.UTF8String;
    for (int i = 0; i < n; i++) {
        const char *nm = class_getName(cs[i]);
        if (nm && strstr(nm, needleC)) { found = cs[i]; break; }
    }
    free(cs);
    return found;
}

#pragma mark - printing

NSString *SPStr(id obj) {
    if (!obj) return @"nil";
    uintptr_t p = (uintptr_t)obj;
    if (p < 0x10000) return [NSString stringWithFormat:@"%ld", (long)(intptr_t)p];   // scalar passed as id
    if (p & 0x7) return [NSString stringWithFormat:@"0x%lx (tagged/raw)", (unsigned long)p];
    @try {
        if ([obj isKindOfClass:[NSString class]])     return obj;
        if ([obj isKindOfClass:[NSNumber class]])     return [obj stringValue];
        if ([obj isKindOfClass:[NSData class]])       return [NSString stringWithFormat:@"<data %luB>", (unsigned long)[(NSData *)obj length]];
        if ([obj isKindOfClass:[NSArray class]])      return [NSString stringWithFormat:@"<array %lu>", (unsigned long)[(NSArray *)obj count]];
        if ([obj isKindOfClass:[NSDictionary class]]) return [NSString stringWithFormat:@"<dict %lu>", (unsigned long)[(NSDictionary *)obj count]];
        return [obj description] ?: @"?";
    } @catch (NSException *e) {
        (void)e;
        return [NSString stringWithFormat:@"0x%lx (not an object)", (unsigned long)p];
    }
}

NSString *SPHexStr(NSData *d) {
    if (!d.length) return @"";
    const uint8_t *b = d.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 2];
    for (NSUInteger i = 0; i < d.length; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

NSData *SPHexData(NSString *hex) {
    if (!hex.length) return [NSData data];
    NSMutableData *out = [NSMutableData dataWithCapacity:hex.length / 2];
    for (NSUInteger i = 0; i + 1 < hex.length; i += 2) {
        unichar buf[2];
        buf[0] = [hex characterAtIndex:i];
        buf[1] = [hex characterAtIndex:i + 1];
        NSString *pair = [NSString stringWithCharacters:buf length:2];
        unsigned int v = 0;
        if (![[NSScanner scannerWithString:pair] scanHexInt:&v]) continue;
        uint8_t byte = (uint8_t)v;
        [out appendBytes:&byte length:1];
    }
    return out;
}

#pragma mark - detection artifacts

static NSArray<NSString *> *SPArtifactPaths(void) {
    static NSArray *paths = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        paths = @[
            @"/Applications/Cydia.app", @"/Applications/Sileo.app", @"/Applications/Zebra.app",
            @"/Library/MobileSubstrate/MobileSubstrate.dylib",
            @"/Library/MobileSubstrate/DynamicLibraries",
            @"/usr/lib/substrate", @"/usr/lib/libsubstitute.dylib", @"/usr/lib/substitute-loader.dylib",
            @"/usr/lib/libhooker.dylib", @"/usr/lib/libellekit.dylib",
            @"/usr/sbin/frida-server", @"/usr/bin/cycript", @"/usr/bin/ssh", @"/bin/bash",
            @"/usr/lib/libjailbreak.dylib", @"/var/lib/dpkg/status", @"/private/var/lib/apt",
            @"/var/jb", @"/private/preboot", @"/etc/apt",
            @"/.installed_unc0ver", @"/.bootstrapped_electra",
        ];
    });
    return paths;
}

BOOL SPLooksLikeTweakPath(NSString *path) {
    if (!path.length) return NO;
    for (NSString *artifact in SPArtifactPaths()) {
        if ([path hasPrefix:artifact]) return YES;
    }
    if ([path rangeOfString:@"MobileSubstrate"].location != NSNotFound) return YES;
    if ([path rangeOfString:@"TweakInject"].location != NSNotFound) return YES;
    if ([path rangeOfString:@"Substrate"].location != NSNotFound) return YES;
    return NO;
}

BOOL SPIsMainApp(void) {
    NSString *bundle = [NSBundle mainBundle].bundleIdentifier;
    return [bundle isEqualToString:@"com.toyopagroup.picaboo"];
}
