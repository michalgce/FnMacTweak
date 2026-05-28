#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <UIKit/UIKit.h>

struct rebinding {
    const char *name;
    void *replacement;
    void **replaced;
};

int rebind_symbols(struct rebinding rebindings[], size_t rebindings_nel);

static BOOL (*orig_isiOSAppOnMac)(id, SEL) = NULL;
static BOOL (*orig_isMacCatalystApp)(id, SEL) = NULL;
static NSOperatingSystemVersion (*orig_operatingSystemVersion)(id, SEL) = NULL;
static NSString *(*orig_operatingSystemVersionString)(id, SEL) = NULL;
static void (*orig_exit)(int) = NULL;
static void (*orig__exit)(int) = NULL;
static void (*orig_abort)(void) = NULL;

static NSString *FNLogPath(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *docs = paths.firstObject ?: NSTemporaryDirectory();
    return [docs stringByAppendingPathComponent:@"FnMacLaunchFix.log"];
}

static void FNLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);

    NSString *entry = [NSString stringWithFormat:@"%@ %@\n", [NSDate date], line];
    NSData *data = [entry dataUsingEncoding:NSUTF8StringEncoding];
    NSString *path = FNLogPath();
    if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
        [data writeToFile:path atomically:YES];
        return;
    }
    NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
    [fh seekToEndOfFile];
    [fh writeData:data];
    [fh closeFile];
}

static NSString *FNStack(void) {
    NSArray<NSString *> *symbols = [NSThread callStackSymbols];
    NSUInteger end = MIN(symbols.count, (NSUInteger)12);
    return [[symbols subarrayWithRange:NSMakeRange(0, end)] componentsJoinedByString:@" | "];
}

static BOOL fixed_isiOSAppOnMac(id self, SEL _cmd) {
    BOOL original = orig_isiOSAppOnMac ? orig_isiOSAppOnMac(self, _cmd) : NO;
    FNLog(@"NSProcessInfo isiOSAppOnMac original=%@ spoofed=NO stack=%@", original ? @"YES" : @"NO", FNStack());
    return NO;
}

static BOOL fixed_isMacCatalystApp(id self, SEL _cmd) {
    BOOL original = orig_isMacCatalystApp ? orig_isMacCatalystApp(self, _cmd) : NO;
    FNLog(@"NSProcessInfo isMacCatalystApp original=%@ spoofed=NO stack=%@", original ? @"YES" : @"NO", FNStack());
    return NO;
}

static NSOperatingSystemVersion fixed_operatingSystemVersion(id self, SEL _cmd) {
    NSOperatingSystemVersion original = {0, 0, 0};
    if (orig_operatingSystemVersion) {
        original = orig_operatingSystemVersion(self, _cmd);
    }
    NSOperatingSystemVersion spoofed = {18, 5, 0};
    FNLog(@"NSProcessInfo operatingSystemVersion original=%ld.%ld.%ld spoofed=%ld.%ld.%ld",
          (long)original.majorVersion, (long)original.minorVersion, (long)original.patchVersion,
          (long)spoofed.majorVersion, (long)spoofed.minorVersion, (long)spoofed.patchVersion);
    return spoofed;
}

static NSString *fixed_operatingSystemVersionString(id self, SEL _cmd) {
    NSString *original = orig_operatingSystemVersionString ? orig_operatingSystemVersionString(self, _cmd) : nil;
    NSString *spoofed = @"Version 18.5 (Build 22F76)";
    FNLog(@"NSProcessInfo operatingSystemVersionString original=%@ spoofed=%@", original ?: @"nil", spoofed);
    return spoofed;
}

__attribute__((noreturn))
static void fixed_exit(int status) {
    FNLog(@"exit(%d) stack=%@", status, FNStack());
    if (orig_exit) orig_exit(status);
    __builtin_trap();
}

__attribute__((noreturn))
static void fixed__exit(int status) {
    FNLog(@"_exit(%d) stack=%@", status, FNStack());
    if (orig__exit) orig__exit(status);
    __builtin_trap();
}

__attribute__((noreturn))
static void fixed_abort(void) {
    FNLog(@"abort() stack=%@", FNStack());
    if (orig_abort) orig_abort();
    __builtin_trap();
}

static void InstallProcessInfoFixes(void) {
    Class cls = objc_getClass("NSProcessInfo");
    if (!cls) {
        FNLog(@"NSProcessInfo class missing");
        return;
    }

    Method iosOnMac = class_getInstanceMethod(cls, @selector(isiOSAppOnMac));
    if (iosOnMac) {
        orig_isiOSAppOnMac = (BOOL (*)(id, SEL))method_setImplementation(iosOnMac, (IMP)fixed_isiOSAppOnMac);
        FNLog(@"installed isiOSAppOnMac spoof");
    }

    Method catalyst = class_getInstanceMethod(cls, @selector(isMacCatalystApp));
    if (catalyst) {
        orig_isMacCatalystApp = (BOOL (*)(id, SEL))method_setImplementation(catalyst, (IMP)fixed_isMacCatalystApp);
        FNLog(@"installed isMacCatalystApp spoof");
    }

    Method osVersion = class_getInstanceMethod(cls, @selector(operatingSystemVersion));
    if (osVersion) {
        orig_operatingSystemVersion = (NSOperatingSystemVersion (*)(id, SEL))method_setImplementation(osVersion, (IMP)fixed_operatingSystemVersion);
        FNLog(@"installed operatingSystemVersion spoof");
    }

    Method osVersionString = class_getInstanceMethod(cls, @selector(operatingSystemVersionString));
    if (osVersionString) {
        orig_operatingSystemVersionString = (NSString *(*)(id, SEL))method_setImplementation(osVersionString, (IMP)fixed_operatingSystemVersionString);
        FNLog(@"installed operatingSystemVersionString spoof");
    }
}

__attribute__((constructor))
static void FnMacLaunchFixCtor(void) {
    FNLog(@"FnMacLaunchFix loaded");
    struct rebinding rebindings[] = {
        {"exit", (void *)fixed_exit, (void **)&orig_exit},
        {"_exit", (void *)fixed__exit, (void **)&orig__exit},
        {"abort", (void *)fixed_abort, (void **)&orig_abort},
    };
    rebind_symbols(rebindings, sizeof(rebindings) / sizeof(rebindings[0]));
    InstallProcessInfoFixes();
}
