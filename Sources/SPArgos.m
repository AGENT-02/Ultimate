//
//  SPArgos.m — argocap: Snap's Argos attestation client
//
//  Snapchat builds its attestation headers inside
//      SCNClientAttestationArgosClient
//          - getAttestationHeaders:requestPath:isLogin:requestId:argosMode:
//          - getArgosTokenAsync:requestId:callback:
//
//  Those two methods are the only place where the final header dictionary is
//  assembled, which makes them the only honest place to (a) see what the client
//  actually produced on your account/device and (b) override a field if you own
//  a payload that the server still accepts.
//
//  What this module does NOT do: invent a valid Apple attestation. The key is
//  bound to the original code signature; nothing on a re-signed binary can mint
//  one. If your account is already flagged, the header value is irrelevant —
//  see README (the "unusual activity" screen is a server-side account flag).
//

#import "SPCore.h"

static IMP  g_origHeaders = NULL;
static IMP  g_origToken   = NULL;
static BOOL g_installed   = NO;
static NSUInteger g_hdrCalls = 0;
static NSUInteger g_tokCalls = 0;

#pragma mark - header overrides

//  Documents/sp_headers.txt   — one "Key=Value" per line, applied on top of the
//  dictionary the client produced.  Empty value removes the key.
static NSDictionary<NSString *, NSString *> *SPHeaderOverrides(void) {
    NSString *raw = SPReadText(@"sp_headers.txt");
    if (!raw.length) return nil;

    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    for (NSString *line in [raw componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        NSString *t = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (!t.length || [t hasPrefix:@"#"]) continue;
        NSRange eq = [t rangeOfString:@"="];
        if (eq.location == NSNotFound) continue;
        NSString *key = [[t substringToIndex:eq.location]
                         stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        NSString *val = [[t substringFromIndex:eq.location + 1]
                         stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (key.length) out[key] = val;
    }
    return out.count ? out : nil;
}

#pragma mark - hooks

//  getAttestationHeaders:requestPath:isLogin:requestId:argosMode:
//  The argument types are opaque to us (Snap changes them between builds), so
//  everything is taken as `id` and only ever *printed* through SPStr, which is
//  safe for scalars as well.
static id sp_getHeaders(id self, SEL _cmd, id a1, id a2, id a3, id a4, id a5) {
    id result = nil;
    if (g_origHeaders) {
        id (*fn)(id, SEL, id, id, id, id, id) = (id (*)(id, SEL, id, id, id, id, id))g_origHeaders;
        result = fn(self, _cmd, a1, a2, a3, a4, a5);
    }

    g_hdrCalls++;
    NSDictionary *overrides = SPOff(@"noargos") ? nil : SPHeaderOverrides();

    NSMutableString *line = [NSMutableString string];
    [line appendFormat:@"[argocap] #%lu getHdrs a1=%@ path=%@ login=%@ req=%@ mode=%@",
        (unsigned long)g_hdrCalls, SPStr(a1), SPStr(a2), SPStr(a3), SPStr(a4), SPStr(a5)];

    if ([result isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)result;
        [line appendFormat:@" out(%lu)=%@", (unsigned long)dict.count,
            [[dict allKeys] componentsJoinedByString:@","]];

        if (overrides.count) {
            NSMutableDictionary *mut = [dict mutableCopy];
            for (NSString *key in overrides) {
                NSString *val = overrides[key];
                if (!val.length) { [mut removeObjectForKey:key]; continue; }
                mut[key] = val;
            }
            result = mut;
            [line appendFormat:@" patched(%lu)", (unsigned long)overrides.count];
        }
    } else {
        [line appendFormat:@" out=%@", SPStr(result)];
    }

    SPTrace(@"%@", line);
    return result;
}

//  getArgosTokenAsync:requestId:callback:
static void sp_getToken(id self, SEL _cmd, id a1, id a2, id callback) {
    g_tokCalls++;
    SPTrace(@"[argocap] #%lu getTok req=%@ cb=%@",
            (unsigned long)g_tokCalls, SPStr(a2), callback ? @"yes" : @"no");

    if (!g_origToken) {
        // Nothing to call through to: fail softly instead of crashing the login.
        if (callback && (uintptr_t)callback > 0x10000) {
            void (^cb)(id, id) = (void (^)(id, id))callback;
            cb(nil, nil);
        }
        return;
    }
    void (*fn)(id, SEL, id, id, id) = (void (*)(id, SEL, id, id, id))g_origToken;
    fn(self, _cmd, a1, a2, callback);
}

#pragma mark - install

void SPInstallArgosCapture(void) {
    if (g_installed) return;
    g_installed = YES;

    if (SPOff(@"noargos")) {
        SPTrace(@"[argocap] disabled by marker noargos");
        return;
    }

    Class cls = NSClassFromString(@"SCNClientAttestationArgosClient");
    if (!cls) {
        SPTrace(@"[argocap] class not found (Snap build without Argos?)");
        return;
    }

    g_origHeaders = SPSwap(cls,
        NSSelectorFromString(@"getAttestationHeaders:requestPath:isLogin:requestId:argosMode:"),
        (IMP)sp_getHeaders, NO);
    g_origToken = SPSwap(cls,
        NSSelectorFromString(@"getArgosTokenAsync:requestId:callback:"),
        (IMP)sp_getToken, NO);

    SPTrace(@"[argocap] installed getHdrs=%d getTok=%d",
            g_origHeaders != NULL, g_origToken != NULL);

    // Sanity: report the whole selector surface once, so the log tells you which
    // Snap build you are actually running against.
    unsigned int mc = 0;
    Method *methods = class_copyMethodList(cls, &mc);
    NSMutableArray *names = [NSMutableArray array];
    for (unsigned int i = 0; i < mc; i++) {
        const char *n = sel_getName(method_getName(methods[i]));
        if (n) [names addObject:[NSString stringWithUTF8String:n]];
    }
    if (methods) free(methods);
    SPTrace(@"[argocap] class methods: %@", [names componentsJoinedByString:@" "]);
}

void SPArgosDumpStats(void) {
    SPTrace(@"[argocap] stats hdrs=%lu tok=%lu overrides=%lu",
            (unsigned long)g_hdrCalls, (unsigned long)g_tokCalls,
            (unsigned long)SPHeaderOverrides().count);
}
