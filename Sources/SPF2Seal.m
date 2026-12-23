//
//  SPF2Seal.m — f2 de-burn pipeline
//
//  f2 (the device token block) can be used once: once it reaches the server it is
//  bound to that install and cannot be replayed, and a replay shows up as SS03.
//  The de-burn flow is therefore:
//
//    1. keep the ORIGINAL pristine f2 (Documents/f2inject.bin)
//    2. pin one device identity (sa_devfp / sa_devuuid / sa_f42)
//    3. rewrite the identity fields inside f2 so token <-> device always match
//    4. keep the session alive against the sa_* endpoint so the device is enrolled
//       as "clean" instead of blocked
//
//  Field numbers differ per Snapchat build, so the mapping is data driven:
//  Documents/f2map.plist  { "14": "devfp", "16": "devuuid", "42": "f42" }
//
//  Endpoints used by the enrolment client (same ones the working stack uses):
//      POST /api/v1/sa/enroll
//      POST /api/v1/sa/session
//  Base URL comes from Documents/sp_sa_base.txt
//

#import "SPCompat.h"

#pragma mark - varint helpers

static BOOL SPReadVarint(const uint8_t *b, NSUInteger len, NSUInteger *pos, uint64_t *out) {
    uint64_t v = 0;
    int shift = 0;
    NSUInteger p = *pos;
    while (p < len && shift < 64) {
        uint8_t byte = b[p++];
        v |= ((uint64_t)(byte & 0x7f)) << shift;
        if (!(byte & 0x80)) { *pos = p; *out = v; return YES; }
        shift += 7;
    }
    return NO;
}

static void SPWriteVarint(NSMutableData *out, uint64_t v) {
    uint8_t buf[10];
    int i = 0;
    do {
        uint8_t byte = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) byte |= 0x80;
        buf[i++] = byte;
    } while (v);
    [out appendBytes:buf length:(NSUInteger)i];
}

static uint64_t SPDataToUInt(NSData *d) {
    uint64_t v = 0;
    const uint8_t *p = d.bytes;
    for (NSUInteger i = 0; i < d.length && i < 8; i++) v = (v << 8) | p[i];
    return v;
}

NSData *SPPBReplaceFields(NSData *proto, NSDictionary<NSNumber *, NSData *> *repl) {
    if (!proto.length || !repl.count) return proto;

    NSMutableData *out = [NSMutableData dataWithCapacity:proto.length + 64];
    const uint8_t *b = proto.bytes;
    NSUInteger len = proto.length;
    NSUInteger pos = 0;

    while (pos < len) {
        NSUInteger tagStart = pos;
        uint64_t tag = 0;
        if (!SPReadVarint(b, len, &pos, &tag)) { [out appendBytes:b + tagStart length:len - tagStart]; break; }

        uint64_t field = tag >> 3;
        uint32_t wire  = (uint32_t)(tag & 0x7);
        NSData *r = repl[@(field)];

        if (wire == 0) {                       // varint
            NSUInteger valStart = pos;
            uint64_t val = 0;
            if (!SPReadVarint(b, len, &pos, &val)) { [out appendBytes:b + tagStart length:len - tagStart]; break; }
            if (r.length) {
                SPWriteVarint(out, tag);
                SPWriteVarint(out, SPDataToUInt(r));
            } else {
                [out appendBytes:b + tagStart length:pos - tagStart];
            }
            (void)valStart;
        } else if (wire == 2) {                // length delimited
            uint64_t n = 0;
            if (!SPReadVarint(b, len, &pos, &n)) { [out appendBytes:b + tagStart length:len - tagStart]; break; }
            if (n > len - pos) { [out appendBytes:b + tagStart length:len - tagStart]; break; }
            if (r.length) {
                SPWriteVarint(out, tag);
                SPWriteVarint(out, (uint64_t)r.length);
                [out appendData:r];
                SP_LOG(@"[f2seal] field %llu replaced (%llu -> %lu bytes)",
                       field, n, (unsigned long)r.length);
            } else {
                [out appendBytes:b + tagStart length:(NSUInteger)(n + (pos - tagStart))];
            }
            pos += (NSUInteger)n;
        } else if (wire == 5) {                // 32 bit
            if (pos + 4 > len) { [out appendBytes:b + tagStart length:len - tagStart]; break; }
            [out appendBytes:b + tagStart length:(pos - tagStart) + 4];
            pos += 4;
        } else if (wire == 1) {                // 64 bit
            if (pos + 8 > len) { [out appendBytes:b + tagStart length:len - tagStart]; break; }
            [out appendBytes:b + tagStart length:(pos - tagStart) + 8];
            pos += 8;
        } else {
            [out appendBytes:b + tagStart length:len - tagStart];
            break;
        }
    }
    return out;
}

#pragma mark - field map

static NSDictionary<NSNumber *, NSData *> *SPIdentityReplacements(void) {
    NSMutableDictionary *repl = [NSMutableDictionary dictionary];

    NSString *mapPath = [SPDocsDir() stringByAppendingPathComponent:@"f2map.plist"];
    NSDictionary *map = [NSDictionary dictionaryWithContentsOfFile:mapPath];

    if (!map.count) {
        // defaults observed in the 12.0.x / 12.8x builds
        map = @{ @14 : @"devfp", @16 : @"devuuid", @42 : @"f42" };
    }

    for (NSString *key in map) {
        NSString *which = map[key];
        NSData *value = nil;
        if ([which isEqualToString:@"devfp"])       value = SPDeviceFPData();
        else if ([which isEqualToString:@"devuuid"]) value = SPDeviceUUIDData();
        else if ([which isEqualToString:@"f42"])     value = SPF42Data();
        if (!value.length) continue;
        repl[@(key.intValue)] = value;
    }
    return repl;
}

NSData *SPBuildAttestPayload(void) {
    NSData *full = SPPayload(SPKeyFull);
    if (full.length) return full;

    NSData *f1 = SPPayload(SPKeyF1) ?: [NSData data];
    NSData *f2 = SPPayload(SPKeyF2);
    NSData *f6 = SPPayload(SPKeyF6) ?: [NSData data];

    if (!f2.length) return nil;

    NSData *sealed = SPPBReplaceFields(f2, SPIdentityReplacements());

    NSMutableData *out = [NSMutableData data];
    [out appendData:f1];
    [out appendData:sealed];
    [out appendData:f6];

    SP_LOG(@"[f2seal] payload built: f1=%lu + f2=%lu (sealed %lu) + f6=%lu = %lu",
           (unsigned long)f1.length, (unsigned long)f2.length,
           (unsigned long)sealed.length, (unsigned long)f6.length, (unsigned long)out.length);
    return out;
}

#pragma mark - recipe

static NSDictionary *SPRecipe(void) {
    return [NSDictionary dictionaryWithContentsOfFile:
            [SPDocsDir() stringByAppendingPathComponent:@"f2recipe.plist"]] ?: @{};
}

static void SPStoreRecipe(NSDictionary *recipe) {
    if (![recipe isKindOfClass:[NSDictionary class]] || !recipe.count) return;
    [recipe writeToFile:[SPDocsDir() stringByAppendingPathComponent:@"f2recipe.plist"] atomically:YES];
    SP_LOG(@"[f2seal] recipe stored: %@", recipe);
}

#pragma mark - sa_* enrolment client

static NSString *SPBaseURL(void) {
    NSString *s = [NSString stringWithContentsOfFile:
                   [SPDocsDir() stringByAppendingPathComponent:@"sp_sa_base.txt"]
                                            encoding:NSUTF8StringEncoding error:NULL];
    s = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    return s.length ? s : nil;
}

static NSString *SPHex(NSData *d) {
    const uint8_t *b = d.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 2];
    for (NSUInteger i = 0; i < d.length; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

static void SPPOST(NSString *base, NSString *path, NSDictionary *body, void (^done)(NSDictionary *json)) {
    NSURL *url = [NSURL URLWithString:[base stringByAppendingString:path]];
    if (!url) return;

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [req setValue:SPHex(SPDeviceFPData()) forHTTPHeaderField:@"X-Device-FP"];
    [req setValue:[[NSString alloc] initWithData:SPDeviceUUIDData() encoding:NSUTF8StringEncoding]
forHTTPHeaderField:@"X-Device-UUID"];
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];
    req.timeoutInterval = 20;

    [[[NSURLSession sharedSession] dataTaskWithRequest:req
                                     completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
        if (err) { SP_LOG(@"[sa] %@ failed: %@", path, err.localizedDescription); return; }
        NSDictionary *json = nil;
        if (data.length) json = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
        SP_LOG(@"[sa] %@ -> %ld", path, (long)((NSHTTPURLResponse *)resp).statusCode);
        if (done) done([json isKindOfClass:[NSDictionary class]] ? json : nil);
    }] resume];
}

static void SPEnroll(void) {
    NSString *base = SPBaseURL();
    if (!base.length) { SP_LOG(@"[sa] no base url (Documents/sp_sa_base.txt)"); return; }

    NSDictionary *body = @{
        @"devfp"    : SPHex(SPDeviceFPData()),
        @"devuuid"  : [[NSString alloc] initWithData:SPDeviceUUIDData() encoding:NSUTF8StringEncoding] ?: @"",
        @"f42"      : SPHex(SPF42Data()),
        @"platform" : @"ios",
    };

    SPPOST(base, @"/api/v1/sa/enroll", body, ^(NSDictionary *json) {
        if (json) SPStoreRecipe(json);
        SPPOST(base, @"/api/v1/sa/session", body, ^(NSDictionary *json2) {
            if (json2) SPStoreRecipe(json2);
        });
    });
}

#pragma mark - install

void SPInstallF2Seal(void) {
    // prime the payload so the first request already carries a sealed f2
    NSData *built = SPBuildAttestPayload();
    if (built.length) SPSetPayload(SPKeyFull, built);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        SPEnroll();
    });

    // refresh the session every 10 minutes
    [NSTimer scheduledTimerWithTimeInterval:600 repeats:YES block:^(NSTimer *t) {
        SPEnroll();
    }];

    SP_LOG(@"[f2seal] installed (identity pinned, recipe=%@)", SPRecipe().count ? @"stored" : @"none");
}
