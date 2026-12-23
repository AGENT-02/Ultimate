//
//  SPPayloads.m — payload store + runtime helpers
//

#import "SPCompat.h"

NSString *const SPKeyF1 = @"f1";
NSString *const SPKeyF2 = @"f2";
NSString *const SPKeyF6 = @"f6";
NSString *const SPKeyFull = @"full";
NSString *const SPKeyAttest = @"attest";
NSString *const SPKeyHeader = @"header";

static NSMutableDictionary<NSString *, NSData *> *gStore = nil;

NSString *SPDocsDir(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    return paths.firstObject;
}

// files may carry an 8 byte magic header (SPPL0001) — strip it, otherwise take as is
static NSData *SPStrip(NSData *d) {
    static const char magic[8] = {'S','P','P','L','0','0','0','1'};
    if (d.length > 8 && memcmp(d.bytes, magic, 8) == 0) {
        return [d subdataWithRange:NSMakeRange(8, d.length - 8)];
    }
    return d;
}

void SPSetPayload(NSString *key, NSData *data) {
    if (!gStore) gStore = [NSMutableDictionary dictionary];
    if (key.length && data.length) gStore[key] = data;
}

NSData *SPPayload(NSString *key) {
    return gStore[key];
}

void SPLoadPayloads(void) {
    if (!gStore) gStore = [NSMutableDictionary dictionary];
    [gStore removeAllObjects];

    NSString *docs = SPDocsDir();

    // Documents file name -> store key
    NSDictionary<NSString *, NSString *> *map = @{
        @"att_f1.bin"          : SPKeyF1,
        @"f2inject.bin"        : SPKeyF2,
        @"att_f6_inject.bin"   : SPKeyF6,
        @"att_full_inject.bin" : SPKeyFull,
        @"att_assert.bin"      : SPKeyAttest,
    };

    for (NSString *file in map) {
        NSString *p = [docs stringByAppendingPathComponent:file];
        NSData *d = [NSData dataWithContentsOfFile:p];
        if (d.length) {
            SPSetPayload(map[file], SPStrip(d));
            SP_LOG(@"loaded %@ (%lu bytes)", file, (unsigned long)d.length);
        }
    }

    // exact header replacement (plain text)
    NSString *hp = [docs stringByAppendingPathComponent:@"att_header.txt"];
    NSString *h = [NSString stringWithContentsOfFile:hp encoding:NSUTF8StringEncoding error:NULL];
    if (h.length) {
        h = [h stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        SPSetPayload(SPKeyHeader, [h dataUsingEncoding:NSUTF8StringEncoding]);
        SP_LOG(@"loaded att_header.txt (%lu chars)", (unsigned long)h.length);
    }

    SP_LOG(@"payloads: f1=%lu f2=%lu f6=%lu full=%lu",
           (unsigned long)SPPayload(SPKeyF1).length,
           (unsigned long)SPPayload(SPKeyF2).length,
           (unsigned long)SPPayload(SPKeyF6).length,
           (unsigned long)SPPayload(SPKeyFull).length);
}

#pragma mark - runtime helpers

IMP SPReplaceIMP(Class cls, SEL sel, IMP imp, BOOL classMethod) {
    Class target = classMethod ? object_getClass(cls) : cls;
    Method m = class_getInstanceMethod(target, sel);
    if (!m) return NULL;
    return method_setImplementation(m, imp);
}

BOOL SPSSetIMP(Class cls, SEL sel, IMP imp, BOOL classMethod) {
    return SPReplaceIMP(cls, sel, imp, classMethod) != NULL;
}
