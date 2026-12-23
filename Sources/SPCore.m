//
//  SPCore.m — SnapPlusAttest shared runtime helpers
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
    if ([obj isKindOfClass:[NSString class]])     return obj;
    if ([obj isKindOfClass:[NSNumber class]])     return [obj stringValue];
    if ([obj isKindOfClass:[NSData class]])       return [NSString stringWithFormat:@"<data %luB>", (unsigned long)[(NSData *)obj length]];
    if ([obj isKindOfClass:[NSArray class]])      return [NSString stringWithFormat:@"<array %lu>", (unsigned long)[(NSArray *)obj count]];
    if ([obj isKindOfClass:[NSDictionary class]]) return [NSString stringWithFormat:@"<dict %lu>", (unsigned long)[(NSDictionary *)obj count]];
    if ([obj isKindOfClass:[NSObject class]])     return [obj description] ?: @"?";
    return @"?";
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
