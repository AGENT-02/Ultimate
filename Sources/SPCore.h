//
//  SPCore.h â SnapPlusAttest shared runtime helpers
//
//  Everything the modules below need: marker files, tracing, swizzling by
//  selector (single class or every loaded class), safe object printing.
//

#ifndef SP_CORE_H
#define SP_CORE_H

#import "SPCompat.h"
#include <stdio.h>

// ---------------------------------------------------------------- markers
//
// A marker is a *file* in <app>/Documents . SnapKM's convention is "no<name>"
// meaning "switch <name> off", and a few positive ones (kcdump, frtrace,
// idaudit, dc_live) meaning "opt me in".
//
BOOL SPOff(NSString *marker);        // marker file exists -> subsystem OFF
BOOL SPOn(NSString *marker);         // marker file exists -> opt-in ON

// ---------------------------------------------------------------- tracing
//
// Writes to <app>/Documents/sp_trace.log  (disable with marker "notrace").
// Never throws, never blocks on anything but a local file append.
void SPTrace(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
void SPTraceReset(void);

// ---------------------------------------------------------------- runtime
//
// Swizzle one selector; returns the previous IMP (NULL if not implemented).
IMP SPSwap(Class cls, SEL sel, IMP newIMP, BOOL classMethod);

// Swizzle `selName` on every loaded class whose name contains `nameContains`
// (pass nil for "any class"). Returns how many implementations were replaced.
NSInteger SPSwapAllClasses(NSString *selName, IMP newIMP, NSString *nameContains);

// ---------------------------------------------------------------- type-safe kill
//
// Replacing a method with a stub that does not match its return type is the one
// way this dylib can crash Snapchat without a single frame of ours on the stack:
// the caller receives a leftover register value, believes it is an object, and
// aborts with "unrecognized selector" when it uses it (typically a fast
// enumeration -> countByEnumeratingWithState:objects:count:).
//
// So every "drop this call" hook goes through these three instead of a raw nop.
// They read the method's own type encoding and pick a stub that is ABI-correct:
//   void -> nothing, object -> nil, BOOL/int/long -> 0, float/double -> 0.0,
//   pointer/SEL/Class -> NULL.  Struct / union / array returns are NEVER touched.
//
IMP SPStubForReturnType(const char *types);      // NULL = unsupported, skip
BOOL SPNeutralizeMethod(Method m);               // install type-correct no-op
void SPNeutralizeSelector(Class cls, SEL sel);   // same, looked up by selector

NSInteger SPSwapAllClassesSafe(NSString *selName, NSString *nameContains);
NSInteger SPSwapPrefixesSafe(NSString *classContains,
                             NSArray<NSString *> *selPrefixes);

// Fast-enumeration guard: makes "for (id x in <non-collection>)" iterate zero
// times instead of throwing. Off with marker nofa_guard.
void SPInstallFAGuard(void);

// Writes Documents/sp_crash.log on any uncaught ObjC exception. Off with
// marker nocrashlog.
void SPInstallCrashLogger(void);

// Same, but for every selector of every class whose name contains the filter
// and whose selector name starts with one of the given prefixes.
// Returns number of methods replaced.
NSInteger SPSwapPrefixes(NSString *classContains,
                         NSArray<NSString *> *selPrefixes,
                         IMP newIMP);

// First loaded class whose name equals `needle`, else one that contains it.
Class SPClassLike(NSString *needle);

// ---------------------------------------------------------------- prints
NSString *SPStr(id obj);             // nil-safe, scalar-safe description
NSString *SPHexStr(NSData *d);       // lowercase hex, "" when empty
NSData   *SPHexData(NSString *hex);  // inverse of SPHexStr

// ---------------------------------------------------------------- files
NSString *SPPath(NSString *name);                 // <Documents>/name
BOOL      SPWriteText(NSString *name, NSString *text);   // overwrite
BOOL      SPAppendText(NSString *name, NSString *text);  // append
NSString *SPReadText(NSString *name);                    // nil when absent

// ---------------------------------------------------------------- misc
BOOL SPLooksLikeTweakPath(NSString *path);   // jailbreak / injection artifacts
BOOL SPIsMainApp(void);                      // bundle id check

#endif /* SP_CORE_H */
