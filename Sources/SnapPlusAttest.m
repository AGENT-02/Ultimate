//
//  SnapPlusAttest.m — entry point
//
//  Two ways to use this project:
//
//  MODE A (recommended, zero risk)
//      Reuse the installers exported by the working SnapKM framework:
//          KM_install_attestshield / KM_install_attesttrace / KM_install_f2seal
//      They already ship the verbatim f1/f2/f6 payloads and the proven seal engine.
//      You keep your own mod code (Snap Plus) and just let SnapKM's attestation
//      layer do the SS03 work. Enable with Documents/sp_use_snapkm.txt = 1
//
//  MODE B (standalone)
//      Our own implementation (SPShield + SPHeaderInject + SPF2Seal + SPDeviceFP).
//      Needs your own valid payloads in Documents.
//
//  Whatever mode you pick, nothing here touches the UI, gestures, or your mod.
//

#import "SPCompat.h"
#import <dlfcn.h>

typedef void (*SPVoidFn)(void);

static BOOL SPFileExists(NSString *name) {
    NSString *p = [SPDocsDir() stringByAppendingPathComponent:name];
    return [[NSFileManager defaultManager] fileExistsAtPath:p];
}

static BOOL SPUseSnapKM(void) {
    NSString *flag = [NSString stringWithContentsOfFile:
                      [SPDocsDir() stringByAppendingPathComponent:@"sp_use_snapkm.txt"]
                                               encoding:NSUTF8StringEncoding error:NULL];
    flag = [[flag stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([flag isEqualToString:@"0"] || [flag isEqualToString:@"no"]) return NO;
    if ([flag isEqualToString:@"1"] || [flag isEqualToString:@"yes"]) return YES;

    // auto: probe the loadable paths (these are dyld paths, not filesystem paths)
    const char *probe[] = {
        "@executable_path/Frameworks/SnapKM.framework/SnapKM",
        "@executable_path/Frameworks/SnapKM.dylib",
        NULL
    };
    for (int i = 0; probe[i]; i++) {
        void *h = dlopen(probe[i], RTLD_LAZY);
        if (h) { dlclose(h); return YES; }
    }
    return NO;
}

void SPInstallSnapKMAdapter(void) {
    const char *paths[] = {
        "@executable_path/Frameworks/SnapKM.framework/SnapKM",
        "@executable_path/Frameworks/SnapKM.dylib",
        "@executable_path/Frameworks/SnapPlus/SnapKM.dylib",
        NULL
    };

    void *h = NULL;
    for (int i = 0; paths[i]; i++) {
        h = dlopen(paths[i], RTLD_NOW | RTLD_GLOBAL);
        if (h) { SP_LOG(@"[adapter] loaded %s", paths[i]); break; }
    }

    if (!h) {
        SP_LOG(@"[adapter] SnapKM not found, staying standalone");
        return;
    }

    struct { const char *name; } fns[] = {
        { "KM_install_attestshield" },
        { "KM_install_attesttrace" },
        { "KM_install_f2seal" },
    };

    for (int i = 0; i < 3; i++) {
        void *sym = dlsym(h, fns[i].name);
        SPVoidFn fn = NULL;
        if (sym) memcpy(&fn, &sym, sizeof(fn));
        if (fn) {
            fn();
            SP_LOG(@"[adapter] %s() ok", fns[i].name);
        } else {
            SP_LOG(@"[adapter] %s missing", fns[i].name);
        }
    }
}

__attribute__((constructor))
static void SnapPlusAttestInit(void) {
    @autoreleasepool {
        NSString *bundle = [NSBundle mainBundle].bundleIdentifier;
        if (![bundle isEqualToString:@"com.toyopagroup.picaboo"]) {
            SP_LOG(@"not snapchat (%@), idle", bundle);
            return;
        }

        SPLoadPayloads();

        BOOL km = SPUseSnapKM();
        if (km) {
            SPInstallSnapKMAdapter();
        }

        // SnapKM already installs its own stack; ours is only added on top when
        // explicitly asked for (Documents/sp_both) or when SnapKM is absent.
        if (!km || SPFileExists(@"sp_both")) {
            SPBootInstall();
        } else {
            SP_LOG(@"SnapKM stack active — own stack skipped (sp_both to force)");
        }

        if (SPFileExists(@"sp_debug.txt")) {
            SP_LOG(@"debug: full=%lu built=%lu",
                   (unsigned long)SPPayload(SPKeyFull).length,
                   (unsigned long)SPBuildAttestPayload().length);
        }

        SP_LOG(@"ready — logs in Documents: sp_boot.log / sp_trace.log");
    }
}
