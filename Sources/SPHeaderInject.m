//
//  SPHeaderInject.m — capture / rewrite the outgoing "att" attestation header
//
//  Two modes:
//    CAPTURE  (default)  : writes every attestation header it sees to
//                          Documents/sp_att_seen.log
//    REPLACE  (opt-in)   : if Documents/att_header.txt exists, that exact string
//                          is put on the wire instead of the generated one.
//
//  This is the cleanest injection point that survives Snapchat version bumps:
//  you do not need to know the class that builds headers, only that the value
//  travels on an NSMutableURLRequest.
//

#import "SPCompat.h"

static IMP g_origSetValue = NULL;
static IMP g_origAddValue = NULL;
static IMP g_origSetAll = NULL;
static BOOL gHeaderInstalled = NO;

static void SPLogAttestHeader(NSString *field, NSString *value) {
    NSString *docs = SPDocsDir();
    if (!docs) return;
    NSString *path = [docs stringByAppendingPathComponent:@"sp_att_seen.log"];
    NSString *line = [NSString stringWithFormat:@"%.0f\t%@\tlen=%lu\t%@\n",
                      [NSDate date].timeIntervalSince1970,
                      field,
                      (unsigned long)value.length,
                      value.length > 300 ? [value substringToIndex:300] : value];

    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) {
        [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        return;
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!fh) return;
    @try { [fh seekToEndOfFile]; [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]]; }
    @catch (NSException *e) { }
    [fh closeFile];
}

static BOOL SPIsAttestationHeader(NSString *field) {
    if (!field.length) return NO;
    NSString *low = field.lowercaseString;
    if ([low isEqualToString:@"att"]) return YES;
    if ([low containsString:@"attest"]) return YES;
    if ([low containsString:@"argos"]) return YES;
    return NO;
}

static NSString *SPMaybeReplaceHeader(NSString *field, NSString *value) {
    if (!SPIsAttestationHeader(field)) return value;

    SPLogAttestHeader(field, value ?: @"");

    NSData *repl = SPPayload(SPKeyHeader);
    if (repl.length) {
        NSString *s = [[NSString alloc] initWithData:repl encoding:NSUTF8StringEncoding];
        if (s.length) {
            s = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            SP_LOG(@"[att] header %@ replaced (%lu -> %lu chars)",
                  field, (unsigned long)value.length, (unsigned long)s.length);
            return s;
        }
    }
    return value;
}

static void sp_setValue(id self, SEL _cmd, NSString *value, NSString *field) {
    NSString *v = SPMaybeReplaceHeader(field, value);
    ((void (*)(id, SEL, NSString *, NSString *))g_origSetValue)(self, _cmd, v, field);
}

static void sp_addValue(id self, SEL _cmd, NSString *value, NSString *field) {
    NSString *v = SPMaybeReplaceHeader(field, value);
    if (g_origAddValue) {
        ((void (*)(id, SEL, NSString *, NSString *))g_origAddValue)(self, _cmd, v, field);
    } else {
        ((void (*)(id, SEL, NSString *, NSString *))g_origSetValue)(self, _cmd, v, field);
    }
}

// also catch the CFNetwork / URLSession dictionary form
static void sp_setAllHTTPHeaderFields(id self, SEL _cmd, NSDictionary *headers) {
    if (![headers isKindOfClass:[NSDictionary class]] || !g_origSetAll) {
        if (g_origSetAll) ((void (*)(id, SEL, id))g_origSetAll)(self, _cmd, headers);
        return;
    }
    NSMutableDictionary *m = [headers mutableCopy];
    for (NSString *k in headers.allKeys) {
        if (![k isKindOfClass:[NSString class]]) continue;
        NSString *nv = SPMaybeReplaceHeader(k, headers[k]);
        if (nv) m[k] = nv;
    }
    if (g_origSetAll) ((void (*)(id, SEL, id))g_origSetAll)(self, _cmd, m);
}

void SPInstallHeaderInject(void) {
    if (gHeaderInstalled) return;
    gHeaderInstalled = YES;

    Class req = [NSMutableURLRequest class];
    if (!req) { SP_LOG(@"[att] NSMutableURLRequest not found"); return; }

    g_origSetValue = SPReplaceIMP(req, @selector(setValue:forHTTPHeaderField:), (IMP)sp_setValue, NO);
    g_origAddValue = SPReplaceIMP(req, @selector(addValue:forHTTPHeaderField:), (IMP)sp_addValue, NO);

    // setAllHTTPHeaderFields: is defined on NSMutableURLRequest's superclass in some SDKs,
    // patch on the class that actually owns it
    Class owner = req;
    while (owner && !class_getInstanceMethod(owner, @selector(setAllHTTPHeaderFields:))) {
        owner = class_getSuperclass(owner);
    }
    if (owner) {
        g_origSetAll = SPReplaceIMP(owner, @selector(setAllHTTPHeaderFields:), (IMP)sp_setAllHTTPHeaderFields, NO);
    }

    SP_LOG(@"[att] header inject installed (capture -> Documents/sp_att_seen.log)");
}
