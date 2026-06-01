#import "./views/popupViewController.h"
#import "./views/welcomeViewController.h"
#import "./ServerJoinDiagnostics.h"
#import "./globals.h"

#import "../lib/fishhook.h"
#import <sys/sysctl.h>
#import <sys/xattr.h>
#import <sys/mman.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <libkern/OSCacheControl.h>

#import <GameController/GameController.h>
#import <UIKit/UIKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <math.h>
#import <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif
extern void MSHookMessageEx(Class cls, SEL selector, IMP replacement, IMP *result)
    __attribute__((weak_import));
#ifdef __cplusplus
}
#endif

// Pre-calculated sensitivity multipliers (computed once at startup via recalculateSensitivities())
// Formula: (BASE_XY_SENSITIVITY / 100) × (Look% / 100) × MACOS_TO_PC_SCALE

void updateBorderlessMode() {

    @try {
        #pragma clang diagnostic push
        #pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        
        Class nsAppClass = NSClassFromString(@"NSApplication");
        if (!nsAppClass) { return; }
        
        id sharedApp = [nsAppClass performSelector:NSSelectorFromString(@"sharedApplication")];
        NSArray *windows = [sharedApp performSelector:NSSelectorFromString(@"windows")];
        Class nsWindowClass = NSClassFromString(@"NSWindow");

        for (id window in windows) {
            // Safety: Only touch actual NSWindow instances
            if (!nsWindowClass || ![window isKindOfClass:nsWindowClass]) continue;
            
            // 1. Style Mask (NSWindowStyleMaskFullSizeContentView = 1 << 15)
            NSUInteger currentMask = [[window valueForKey:@"styleMask"] unsignedIntegerValue];
            NSUInteger fullSizeMask = (1ULL << 15);
            NSUInteger newMask = isBorderlessModeEnabled ? (currentMask | fullSizeMask) : (currentMask & ~fullSizeMask);
            
            if (currentMask != newMask) {
                [window setValue:@(newMask) forKey:@"styleMask"];
            }

            // 2. Title Bar Transparency & Visibility
            if ([window respondsToSelector:NSSelectorFromString(@"setTitlebarAppearsTransparent:")]) {
                [window setValue:@(isBorderlessModeEnabled) forKey:@"titlebarAppearsTransparent"];
            }
            if ([window respondsToSelector:NSSelectorFromString(@"setTitleVisibility:")]) {
                [window setValue:@(isBorderlessModeEnabled ? 1 : 0) forKey:@"titleVisibility"];
            }
            
            // 3. Traffic Lights (Explicit Button Hiding)
            SEL buttonSel = NSSelectorFromString(@"standardWindowButton:");
            if ([window respondsToSelector:buttonSel]) {
                for (NSInteger i = 0; i <= 2; i++) { // 0=Close, 1=Min, 2=Zoom
                    // Use objc_msgSend for the specific type (NSWindowButton is NSInteger)
                    typedef id (*ButtonFunc)(id, SEL, NSInteger);
                    ButtonFunc getButton = (ButtonFunc)objc_msgSend;
                    id btn = getButton(window, buttonSel, i);

                    if (btn && [btn respondsToSelector:NSSelectorFromString(@"setHidden:")]) {
                        [btn setValue:@(isBorderlessModeEnabled) forKey:@"hidden"];
                    }
                }

                // Titlebar Container (Super-view of close button)
                typedef id (*ButtonFunc)(id, SEL, NSInteger);
                id closeBtn = ((ButtonFunc)objc_msgSend)(window, buttonSel, 0);
                if (closeBtn) {
                    id container = [closeBtn valueForKey:@"superview"];
                    if (container && [container respondsToSelector:NSSelectorFromString(@"setHidden:")]) {
                        [container setValue:@(isBorderlessModeEnabled) forKey:@"hidden"];
                    }
                }
            }

            // 4. Positioning
                if (isBorderlessModeEnabled) {
                    // Borderless: Manual center using visibleFrame (excludes macOS menu bar).
                    // [NSWindow center] uses the full screen frame which causes a vertical
                    // offset because macOS has a bottom-left origin and the menu bar eats
                    // into the top. We also wait 100ms (up from 50ms) so the title bar
                    // hide animation fully settles before we read the window's final size.
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                        id screen = [window valueForKey:@"screen"];
                        if (screen) {
                            NSValue *visibleFrameVal = [screen valueForKey:@"visibleFrame"];
                            CGRect visibleFrame = visibleFrameVal ? [visibleFrameVal CGRectValue] : CGRectZero;
                            CGRect windowFrame = [[window valueForKey:@"frame"] CGRectValue];

                            if (!CGRectIsEmpty(visibleFrame) && !CGRectIsEmpty(windowFrame)) {
                                CGRect targetFrame = windowFrame;
                                targetFrame.origin.x = visibleFrame.origin.x + (visibleFrame.size.width  - windowFrame.size.width)  / 2.0;
                                targetFrame.origin.y = visibleFrame.origin.y + (visibleFrame.size.height - windowFrame.size.height) / 2.0;

                                NSMethodSignature *sig = [window methodSignatureForSelector:NSSelectorFromString(@"setFrame:display:")];
                                if (sig) {
                                    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
                                    [inv setSelector:NSSelectorFromString(@"setFrame:display:")];
                                    [inv setTarget:window];
                                    [inv setArgument:&targetFrame atIndex:2];
                                    BOOL display = YES;
                                    [inv setArgument:&display atIndex:3];
                                    [inv invoke];
                                }
                            }
                        }
                    });
                } else {
                    // Bordered: Top-Aligned Centering
                    id screen = [window valueForKey:@"screen"];
                    if (screen) {
                        CGRect screenFrame = [[screen valueForKey:@"frame"] CGRectValue];
                        CGRect windowFrame = [[window valueForKey:@"frame"] CGRectValue];
                        
                        CGRect targetFrame = windowFrame;
                        targetFrame.origin.x = screenFrame.origin.x + (screenFrame.size.width - windowFrame.size.width) / 2.0;
                        targetFrame.origin.y = screenFrame.origin.y + screenFrame.size.height - windowFrame.size.height;

                        NSMethodSignature *sig = [window methodSignatureForSelector:NSSelectorFromString(@"setFrame:display:")];
                        if (sig) {
                            NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
                            [inv setSelector:NSSelectorFromString(@"setFrame:display:")];
                            [inv setTarget:window];
                            [inv setArgument:&targetFrame atIndex:2];
                            BOOL display = YES;
                            [inv setArgument:&display atIndex:3];
                            [inv invoke];
                        }
                    }
                }

            if ([window respondsToSelector:NSSelectorFromString(@"setMovableByWindowBackground:")]) {
                [window setValue:@YES forKey:@"movableByWindowBackground"];
            }
        }
        
        // UIKit Override: Kill safe areas
        #pragma clang diagnostic push
        #pragma clang diagnostic ignored "-Wdeprecated-declarations"
        for (UIWindow *uiWin in [[UIApplication sharedApplication] windows]) {
        #pragma clang diagnostic pop
            UIView *rootView = uiWin.rootViewController.view;
            if (rootView && [rootView respondsToSelector:@selector(setInsetsLayoutMarginsFromSafeArea:)]) {
                typedef void (*SetInsetsFunc)(id, SEL, BOOL);
                ((SetInsetsFunc)objc_msgSend)(rootView, @selector(setInsetsLayoutMarginsFromSafeArea:), !isBorderlessModeEnabled);
            }
        }
        #pragma clang diagnostic pop
    } @catch (NSException *exception) {
    }
}

// --------- MOUSE FRACTIONAL ACCUMULATION ---------
static double mouseAccumX = 0.0;
static double mouseAccumY = 0.0;
static BOOL wasADS = NO;
static BOOL wasADSInitialized = NO;

// --------- SCROLL ACCUMULATION ---------
// macOS delivers integer deltas with acceleration per scroll event.
// We clamp to 1 tick per event and reset GCKit's cache after each one
// so consecutive same-direction ticks always fire.

// Forward declarations — defined after %ctor but needed inside kbMonitor block
static BOOL isTriggerHeld      = NO;
static BOOL lockClickConsumed  = NO;
static BOOL unlockingWhileFiring = NO;
static void createPopup(void);
static void updateMouseLock(BOOL value);
extern void updateRedDotVisibility(void);

// --------- WASD MOVEMENT VIA GCVirtualController LEFT THUMBSTICK ---------
// W/A/S/D map to left thumbstick X/Y on a virtual GCController.
// Fortnite supports MFi controllers for movement — left stick = movement.
// GCVirtualController is created after app launch (UIKit must be ready).

static BOOL wasdState[4] = {};   // [0]=W [1]=A [2]=S [3]=D
static GCVirtualController *g_virtualController = nil;

static void updateJoystickFromWASD(void) {
    if (!g_virtualController) return;

    float dx = 0, dy = 0;
    if (wasdState[0]) dy += 1.0f;  // W → forward  (positive Y on stick)
    if (wasdState[2]) dy -= 1.0f;  // S → backward
    if (wasdState[1]) dx -= 1.0f;  // A → left
    if (wasdState[3]) dx += 1.0f;  // D → right

    float len = sqrtf(dx*dx + dy*dy);
    if (len > 1.0f) { dx /= len; dy /= len; }

    // setPosition:forDirectionPadElement: takes a CGPoint (x,y) and element name
    SEL sel = NSSelectorFromString(@"setPosition:forDirectionPadElement:");
    if ([g_virtualController respondsToSelector:sel]) {
        CGPoint pos = CGPointMake(dx, dy);
        ((void(*)(id,SEL,CGPoint,id))objc_msgSend)(
            g_virtualController, sel, pos, GCInputLeftThumbstick);
    }
}


// Helper: resolve face button element name to extendedGamepad button accessor
static id getButtonInput(id gamepad, NSString *element) {
    SEL btnSel = nil;
    if      ([element isEqualToString:GCInputButtonA]) btnSel = NSSelectorFromString(@"buttonA");
    else if ([element isEqualToString:GCInputButtonB]) btnSel = NSSelectorFromString(@"buttonB");
    else if ([element isEqualToString:GCInputButtonX]) btnSel = NSSelectorFromString(@"buttonX");
    else if ([element isEqualToString:GCInputButtonY]) btnSel = NSSelectorFromString(@"buttonY");
    return btnSel ? ((id(*)(id,SEL))objc_msgSend)(gamepad, btnSel) : nil;
}

static void setVirtualButton(NSString *element, BOOL pressed) {
    if (!g_virtualController) return;
    id ctrl    = ((id(*)(id,SEL))objc_msgSend)(g_virtualController, NSSelectorFromString(@"controller"));
    id gamepad = ctrl ? ((id(*)(id,SEL))objc_msgSend)(ctrl, NSSelectorFromString(@"extendedGamepad")) : nil;
    id btnInput = gamepad ? getButtonInput(gamepad, element) : nil;
    if (!btnInput) return;
    // GCVirtualController.setValue:forButtonElement: (public API) does NOT propagate to
    // extendedGamepad — the ivar stays 0. Use the private _setValue: on GCControllerButtonInput
    // directly: it updates the value ivar and fires valueChangedHandler, which Fortnite reads.
    SEL sel = NSSelectorFromString(@"_setValue:");
    if ([btnInput respondsToSelector:sel])
        ((void(*)(id,SEL,float))objc_msgSend)(btnInput, sel, pressed ? 1.0f : 0.0f);
}

// --------- DEVICE SPOOFING ---------
// Intercepts sysctl/sysctlbyname to report DEVICE_MODEL and OEM_ID,
// making Fortnite treat this Mac as a supported iOS device.
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;

static int pt_sysctl(int *name, u_int namelen, void *buf, size_t *size, void *arg0, size_t arg1) {
    if (name[0] == CTL_HW && (name[1] == HW_MACHINE || name[1] == HW_PRODUCT)) {
        if (buf == NULL) {
            *size = strlen(DEVICE_MODEL) + 1;
        } else {
            if (*size > strlen(DEVICE_MODEL)) {
                strcpy((char *)buf, DEVICE_MODEL);
            } else {
                return ENOMEM;
            }
        }
        return 0;
    } else if (name[0] == CTL_HW && name[1] == HW_TARGET) {
        if (buf == NULL) {
            *size = strlen(OEM_ID) + 1;
        } else {
            if (*size > strlen(OEM_ID)) {
                strcpy((char *)buf, OEM_ID);
            } else {
                return ENOMEM;
            }
        }
        return 0;
    }
    return orig_sysctl(name, namelen, buf, size, arg0, arg1);
}

static int pt_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if ((strcmp(name, "hw.machine") == 0) || (strcmp(name, "hw.product") == 0) || (strcmp(name, "hw.model") == 0)) {
        if (oldp == NULL) {
            int ret = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
            if (oldlenp && *oldlenp < strlen(DEVICE_MODEL) + 1) {
                *oldlenp = strlen(DEVICE_MODEL) + 1;
            }
            return ret;
        } else if (oldp != NULL) {
            int ret = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
            const char *machine = DEVICE_MODEL;
            strncpy((char *)oldp, machine, strlen(machine));
            ((char *)oldp)[strlen(machine)] = '\0';
            if (oldlenp) *oldlenp = strlen(machine) + 1;
            return ret;
        }
    } else if (strcmp(name, "hw.target") == 0) {
        if (oldp == NULL) {
            int ret = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
            if (oldlenp && *oldlenp < strlen(OEM_ID) + 1) {
                *oldlenp = strlen(OEM_ID) + 1;
            }
            return ret;
        } else if (oldp != NULL) {
            int ret = orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
            const char *machine = OEM_ID;
            strncpy((char *)oldp, machine, strlen(machine));
            ((char *)oldp)[strlen(machine)] = '\0';
            if (oldlenp) *oldlenp = strlen(machine) + 1;
            return ret;
        }
    }
    return orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

// --------- CONSTRUCTOR ---------

// Category to add pan gesture handling to the red dot indicator
@interface UIView (RedDotDragging)
- (void)handlePan:(UIPanGestureRecognizer *)gesture;
@end

@implementation UIView (RedDotDragging)
- (void)handlePan:(UIPanGestureRecognizer *)gesture {
    if (gesture.state == UIGestureRecognizerStateBegan) {
        isRedDotDragging = YES;
    } else if (gesture.state == UIGestureRecognizerStateChanged) {
        CGPoint translation = [gesture translationInView:self.superview];
        CGPoint newCenter = CGPointMake(self.center.x + translation.x, self.center.y + translation.y);
        
        // Keep within screen bounds
        CGRect bounds = self.superview.bounds;
        newCenter.x = MAX(10, MIN(bounds.size.width - 10, newCenter.x));
        newCenter.y = MAX(10, MIN(bounds.size.height - 10, newCenter.y));
        
        self.center = newCenter;
        redDotTargetPosition = newCenter;
        [gesture setTranslation:CGPointZero inView:self.superview];
    } else if (gesture.state == UIGestureRecognizerStateEnded || gesture.state == UIGestureRecognizerStateCancelled) {
        isRedDotDragging = NO;
        
        // Save the red dot position to UserDefaults
        NSDictionary *positionDict = @{
            @"x": @(redDotTargetPosition.x),
            @"y": @(redDotTargetPosition.y)
        };
        [[NSUserDefaults standardUserDefaults] setObject:positionDict forKey:kRedDotPositionKey];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
}
@end

static BOOL FnShouldForceForegroundDownloads(void) {
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if ([defaults objectForKey:@"fnmactweak.disableForegroundDownloads"]) {
        return ![defaults boolForKey:@"fnmactweak.disableForegroundDownloads"];
    }
    return YES;
}

static void FnTweakAppendDownloadLine(NSString *line) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *documents = paths.firstObject ?: NSTemporaryDirectory();
    NSString *path = [documents stringByAppendingPathComponent:@"FnMacTweak-server-join.log"];
    NSString *fullLine = [NSString stringWithFormat:@"%@ download %@\n", [NSDate date], line];
    NSData *data = [fullLine dataUsingEncoding:NSUTF8StringEncoding];
    NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!handle) {
        [data writeToFile:path atomically:YES];
        return;
    }
    @try {
        [handle seekToEndOfFile];
        [handle writeData:data];
    } @catch (__unused NSException *exception) {
    }
    [handle closeFile];
}

static NSString *FnDescribeXattrs(NSString *path) {
    if (path.length == 0) {
        return @"xattrs=<none>";
    }
    const char *fsPath = path.fileSystemRepresentation;
    ssize_t length = listxattr(fsPath, NULL, 0, 0);
    if (length <= 0) {
        return [NSString stringWithFormat:@"xattrs=%zd", length];
    }
    char *buffer = (char *)malloc((size_t)length);
    if (!buffer) {
        return [NSString stringWithFormat:@"xattrs=%zd malloc_failed", length];
    }
    ssize_t written = listxattr(fsPath, buffer, (size_t)length, 0);
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    if (written > 0) {
        for (ssize_t offset = 0; offset < written;) {
            NSString *name = [NSString stringWithUTF8String:buffer + offset] ?: @"<invalid>";
            [names addObject:name];
            offset += (ssize_t)strlen(buffer + offset) + 1;
        }
    }
    free(buffer);
    return [NSString stringWithFormat:@"xattrs=[%@]", [names componentsJoinedByString:@","]];
}

static void FnStripDownloadXattrs(NSString *path, NSString *context) {
    if (path.length == 0) {
        return;
    }
    const char *fsPath = path.fileSystemRepresentation;
    const char *names[] = {
        "com.apple.quarantine",
        "com.apple.provenance",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int result = removexattr(fsPath, names[i], 0);
        int savedErrno = errno;
        if (result == 0 || savedErrno != ENOATTR) {
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"strip_xattr context=%@ path=%@ name=%s result=%d errno=%d",
                context ?: @"<nil>", path, names[i], result, savedErrno]);
        }
    }
}

static NSString *FnHexSampleForFile(NSString *path, unsigned long long offset, NSUInteger length) {
    if (path.length == 0 || length == 0) {
        return @"";
    }
    NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!handle) {
        return @"<open_failed>";
    }
    @try {
        [handle seekToFileOffset:offset];
        NSData *data = [handle readDataOfLength:length];
        const unsigned char *bytes = (const unsigned char *)data.bytes;
        NSMutableString *hex = [NSMutableString stringWithCapacity:data.length * 2];
        for (NSUInteger i = 0; i < data.length; i++) {
            [hex appendFormat:@"%02x", bytes[i]];
        }
        [handle closeFile];
        return hex;
    } @catch (__unused NSException *exception) {
        [handle closeFile];
        return @"<read_failed>";
    }
}

static NSString *FnFileEdgeSamples(NSString *path, unsigned long long size) {
    NSString *first = FnHexSampleForFile(path, 0, 32);
    unsigned long long tailOffset = size > 32 ? size - 32 : 0;
    NSString *last = FnHexSampleForFile(path, tailOffset, 32);
    return [NSString stringWithFormat:@"first32=%@ last32=%@", first, last];
}

typedef void (*FnDidFinishDownloadOrig)(id, SEL, NSURLSession *, NSURLSessionDownloadTask *, NSURL *);
typedef void (*FnDidCompleteTaskOrig)(id, SEL, NSURLSession *, NSURLSessionTask *, NSError *);
typedef void (*FnDidFinishCollectingMetricsOrig)(id, SEL, NSURLSession *, NSURLSessionTask *, NSURLSessionTaskMetrics *);
typedef long long (*FnFindDownloadIdOrig)(id, SEL, NSURLSessionTask *);
typedef void (*FnReplaceTrackedTaskOrig)(id, SEL, NSURLSessionTask *, long long);
typedef id (*FnGetDownloadResultOrig)(id, SEL, uintptr_t, void *, void *);
typedef NSInteger (*FnGetStatusCodeOrig)(id, SEL);
typedef void (*FnSetDownloadResultOrig)(id, SEL, NSInteger, BOOL, id, id);

typedef struct {
    Class cls;
    SEL selector;
    IMP original;
} FnObjCHookEntry;

static FnObjCHookEntry gFnDidFinishHooks[32];
static int gFnDidFinishHookCount;
static FnObjCHookEntry gFnDidCompleteHooks[32];
static int gFnDidCompleteHookCount;
static FnObjCHookEntry gFnDidFinishCollectingMetricsHooks[32];
static int gFnDidFinishCollectingMetricsHookCount;
static FnObjCHookEntry gFnGetDownloadResultHooks[32];
static int gFnGetDownloadResultHookCount;
static FnObjCHookEntry gFnGetStatusCodeHooks[32];
static int gFnGetStatusCodeHookCount;
static FnObjCHookEntry gFnSetDownloadResultHooks[32];
static int gFnSetDownloadResultHookCount;
static IMP gFnFindDownloadIdOrig;
static IMP gFnReplaceTrackedTaskOrig;
static long long gFnSuccessfulDownloadIds[512];
static NSInteger gFnSuccessfulDownloadStatusCodes[512];
static NSString *gFnSuccessfulDownloadTempPaths[512];
static NSString *gFnSuccessfulDownloadBackupPaths[512];
static int gFnSuccessfulDownloadCount;
static int gFnGetDownloadResultMissLogCount;
static int gFnGetStatusCodeLogCount;
static int gFnNSProgressLogCount;
static int gFnDictionaryLogCount;
static int gFnRuntimeDumpCount;
static int gFnSetDownloadResultLogCount;
static int gFnMetricsLogCount;
static int gFnMetricsFilterLogCount;

static NSString *FnBackupPathForDownloadTempPath(NSString *tempPath, long long downloadId) {
    if (tempPath.length == 0) {
        return nil;
    }
    NSString *directory = [tempPath stringByDeletingLastPathComponent];
    if (![directory containsString:@"/PersistentDownloadDir/BackgroundHttp/"]) {
        return nil;
    }
    NSString *backupDirectory = [directory stringByAppendingPathComponent:@"FnMacTweakDownloadBackups"];
    NSString *fileName = [NSString stringWithFormat:@"%lld-%@", downloadId, [tempPath lastPathComponent]];
    return [backupDirectory stringByAppendingPathComponent:fileName];
}

static NSString *FnEnsureDownloadTempBackup(NSString *tempPath, long long downloadId) {
    NSString *backupPath = FnBackupPathForDownloadTempPath(tempPath, downloadId);
    if (backupPath.length == 0) {
        return nil;
    }

    NSFileManager *manager = [NSFileManager defaultManager];
    if (![manager fileExistsAtPath:tempPath]) {
        return nil;
    }
    if ([manager fileExistsAtPath:backupPath]) {
        return backupPath;
    }

    NSError *error = nil;
    NSString *backupDirectory = [backupPath stringByDeletingLastPathComponent];
    [manager createDirectoryAtPath:backupDirectory withIntermediateDirectories:YES attributes:nil error:nil];
    if ([manager linkItemAtPath:tempPath toPath:backupPath error:&error]) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"preserve_temp_backup downloadId=%lld tempPath=%@ backupPath=%@ mode=link",
            downloadId,
            tempPath,
            backupPath]);
        return backupPath;
    }

    error = nil;
    if ([manager copyItemAtPath:tempPath toPath:backupPath error:&error]) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"preserve_temp_backup downloadId=%lld tempPath=%@ backupPath=%@ mode=copy",
            downloadId,
            tempPath,
            backupPath]);
        return backupPath;
    }

    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"preserve_temp_backup_failed downloadId=%lld tempPath=%@ backupPath=%@ error=%@",
        downloadId,
        tempPath,
        backupPath,
        error.localizedDescription ?: @"<nil>"]);
    return nil;
}

static BOOL FnRestoreDownloadTempFromBackup(NSString *tempPath, NSString *backupPath, long long downloadId) {
    if (tempPath.length == 0 || backupPath.length == 0) {
        return NO;
    }

    NSFileManager *manager = [NSFileManager defaultManager];
    if ([manager fileExistsAtPath:tempPath]) {
        return YES;
    }
    if (![manager fileExistsAtPath:backupPath]) {
        return NO;
    }

    NSError *error = nil;
    NSString *tempDirectory = [tempPath stringByDeletingLastPathComponent];
    [manager createDirectoryAtPath:tempDirectory withIntermediateDirectories:YES attributes:nil error:nil];
    if ([manager linkItemAtPath:backupPath toPath:tempPath error:&error]) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"restore_temp_backup downloadId=%lld tempPath=%@ backupPath=%@ mode=link",
            downloadId,
            tempPath,
            backupPath]);
        return YES;
    }

    error = nil;
    if ([manager copyItemAtPath:backupPath toPath:tempPath error:&error]) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"restore_temp_backup downloadId=%lld tempPath=%@ backupPath=%@ mode=copy",
            downloadId,
            tempPath,
            backupPath]);
        return YES;
    }

    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"restore_temp_backup_failed downloadId=%lld tempPath=%@ backupPath=%@ error=%@",
        downloadId,
        tempPath,
        backupPath,
        error.localizedDescription ?: @"<nil>"]);
    return NO;
}

static BOOL FnIsEpicResultStatusKey(id key) {
    NSString *keyString = [key isKindOfClass:[NSString class]] ? (NSString *)key : [key description];
    return [keyString isEqualToString:@"com.epicgames.nsprogress.resultstatuscode"];
}

static BOOL FnIsEpicTempPathKey(id key) {
    NSString *keyString = [key isKindOfClass:[NSString class]] ? (NSString *)key : [key description];
    return [keyString isEqualToString:@"com.epicgames.nsprogress.tempfilepath"];
}

static id FnCorrectEpicResultStatusValue(id value, NSString *context) {
    if (!value || value == (id)kCFNull) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"dictionary force_resultstatuscode context=%@ original=%@ replacement=200",
            context ?: @"<nil>",
            value ?: @"<nil>"]);
        return @(200);
    }
    if ([value respondsToSelector:@selector(integerValue)] && [value integerValue] == 0) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"dictionary force_resultstatuscode context=%@ original=%@ replacement=200",
            context ?: @"<nil>",
            value]);
        return @(200);
    }
    if (gFnDictionaryLogCount < 120) {
        gFnDictionaryLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"dictionary resultstatuscode context=%@ value=%@",
            context ?: @"<nil>",
            value]);
    }
    return value;
}

static void FnMarkSuccessfulDownloadIdWithPath(long long downloadId, NSInteger statusCode, NSString *tempPath) {
    if (downloadId < 0 || statusCode < 200 || statusCode >= 208) {
        return;
    }

    @synchronized ([NSObject class]) {
        NSString *backupPath = FnEnsureDownloadTempBackup(tempPath, downloadId);
        for (int i = 0; i < gFnSuccessfulDownloadCount; i++) {
            if (gFnSuccessfulDownloadIds[i] == downloadId) {
                gFnSuccessfulDownloadStatusCodes[i] = statusCode;
                if (tempPath.length > 0) {
                    gFnSuccessfulDownloadTempPaths[i] = [tempPath copy];
                }
                if (backupPath.length > 0) {
                    gFnSuccessfulDownloadBackupPaths[i] = [backupPath copy];
                }
                return;
            }
        }

        if (gFnSuccessfulDownloadCount < (int)(sizeof(gFnSuccessfulDownloadIds) / sizeof(gFnSuccessfulDownloadIds[0]))) {
            gFnSuccessfulDownloadIds[gFnSuccessfulDownloadCount] = downloadId;
            gFnSuccessfulDownloadStatusCodes[gFnSuccessfulDownloadCount] = statusCode;
            gFnSuccessfulDownloadTempPaths[gFnSuccessfulDownloadCount] = tempPath.length > 0 ? [tempPath copy] : nil;
            gFnSuccessfulDownloadBackupPaths[gFnSuccessfulDownloadCount] = backupPath.length > 0 ? [backupPath copy] : nil;
            gFnSuccessfulDownloadCount++;
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"remember_successful_download downloadId=%lld statusCode=%ld tempPath=%@ backupPath=%@",
                downloadId,
                (long)statusCode,
                tempPath ?: @"<nil>",
                backupPath ?: @"<nil>"]);
        }
    }
}

static BOOL FnLookupSuccessfulDownloadId(long long downloadId, NSInteger *statusCode, NSString **tempPath, NSString **backupPath) {
    @synchronized ([NSObject class]) {
        for (int i = 0; i < gFnSuccessfulDownloadCount; i++) {
            if (gFnSuccessfulDownloadIds[i] == downloadId) {
                if (statusCode) {
                    *statusCode = gFnSuccessfulDownloadStatusCodes[i];
                }
                if (tempPath) {
                    *tempPath = gFnSuccessfulDownloadTempPaths[i];
                }
                if (backupPath) {
                    *backupPath = gFnSuccessfulDownloadBackupPaths[i];
                }
                return YES;
            }
        }
    }
    return NO;
}

static IMP FnFindOriginalIMP(FnObjCHookEntry *entries, int count, Class cls, SEL selector) {
    for (int i = 0; i < count; i++) {
        if (entries[i].cls == cls && entries[i].selector == selector) {
            return entries[i].original;
        }
    }
    return NULL;
}

static BOOL FnShouldHookDownloadDelegateClass(Class cls) {
    const char *name = class_getName(cls);
    if (!name) {
        return NO;
    }
    return strstr(name, "Background") ||
           strstr(name, "ApplePlatform") ||
           strstr(name, "IOS") ||
           strstr(name, "HTTP") ||
           strstr(name, "Http");
}

static BOOL FnIsTargetRuntimeClassName(const char *name) {
    if (!name) {
        return NO;
    }
    return strcmp(name, "FBackgroundNSURLSession") == 0 ||
           strcmp(name, "FBackgroundNSURLSessionDownloadTaskData") == 0 ||
           strcmp(name, "FBackgroundNSURLCDNInfo") == 0 ||
           strcmp(name, "FApplePlatformHttpBackgroundSessionDelegate") == 0 ||
           strcmp(name, "FAppleHttpResponseDelegate") == 0;
}

static BOOL FnShouldDumpRuntimeClass(Class cls) {
    const char *name = class_getName(cls);
    if (!name) {
        return NO;
    }
    if (FnIsTargetRuntimeClassName(name)) {
        return YES;
    }
    if (name[0] == 'F') {
        return strstr(name, "Background") ||
               strstr(name, "Download") ||
               strstr(name, "Http") ||
               strstr(name, "HTTP") ||
               strstr(name, "Response") ||
               strstr(name, "Session");
    }
    return NO;
}

static BOOL FnShouldHighlightSelector(const char *selectorName) {
    if (!selectorName) {
        return NO;
    }
    return strcasestr(selectorName, "download") ||
           strcasestr(selectorName, "status") ||
           strcasestr(selectorName, "result") ||
           strcasestr(selectorName, "task") ||
           strcasestr(selectorName, "progress") ||
           strcasestr(selectorName, "path") ||
           strcasestr(selectorName, "url") ||
           strcasestr(selectorName, "response") ||
           strcasestr(selectorName, "complete") ||
           strcasestr(selectorName, "finish") ||
           strcasestr(selectorName, "error");
}

static void FnDumpRuntimeForDownloadClasses(NSString *phase) {
    if (gFnRuntimeDumpCount >= 2) {
        return;
    }
    gFnRuntimeDumpCount++;

    int classCount = objc_getClassList(NULL, 0);
    if (classCount <= 0) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"runtime_dump phase=%@ skipped reason=no_classes", phase ?: @"<nil>"]);
        return;
    }

    Class *classes = (Class *)calloc((size_t)classCount, sizeof(Class));
    if (!classes) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"runtime_dump phase=%@ skipped reason=calloc_failed", phase ?: @"<nil>"]);
        return;
    }

    classCount = objc_getClassList(classes, classCount);
    int dumpedClasses = 0;
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"runtime_dump phase=%@ begin classCount=%d", phase ?: @"<nil>", classCount]);

    for (int i = 0; i < classCount && dumpedClasses < 160; i++) {
        Class cls = classes[i];
        if (!FnShouldDumpRuntimeClass(cls)) {
            continue;
        }

        unsigned int methodCount = 0;
        Method *methods = class_copyMethodList(cls, &methodCount);
        NSMutableArray<NSString *> *interesting = [NSMutableArray array];
        NSMutableArray<NSString *> *allNames = [NSMutableArray array];
        for (unsigned int j = 0; methods && j < methodCount; j++) {
            SEL sel = method_getName(methods[j]);
            const char *selName = sel_getName(sel);
            const char *types = method_getTypeEncoding(methods[j]);
            NSString *entry = [NSString stringWithFormat:@"%s|%s",
                               selName ?: "<nil>",
                               types ?: "<nil>"];
            if (FnShouldHighlightSelector(selName)) {
                [interesting addObject:entry];
            }
            if (allNames.count < 140) {
                [allNames addObject:entry];
            }
        }

        unsigned int ivarCount = 0;
        Ivar *ivars = class_copyIvarList(cls, &ivarCount);
        NSMutableArray<NSString *> *ivarNames = [NSMutableArray array];
        for (unsigned int j = 0; ivars && j < ivarCount && ivarNames.count < 100; j++) {
            const char *ivarName = ivar_getName(ivars[j]);
            const char *ivarType = ivar_getTypeEncoding(ivars[j]);
            [ivarNames addObject:[NSString stringWithFormat:@"%s|%s",
                                  ivarName ?: "<nil>",
                                  ivarType ?: "<nil>"]];
        }

        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"runtime_dump phase=%@ class=%s super=%s methods=%u interesting=[%@] all_first=[%@] ivars=[%@]",
            phase ?: @"<nil>",
            class_getName(cls),
            class_getSuperclass(cls) ? class_getName(class_getSuperclass(cls)) : "<nil>",
            methodCount,
            [interesting componentsJoinedByString:@"; "],
            [allNames componentsJoinedByString:@"; "],
            [ivarNames componentsJoinedByString:@"; "]]);

        if (methods) {
            free(methods);
        }
        if (ivars) {
            free(ivars);
        }
        dumpedClasses++;
    }

    free(classes);
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"runtime_dump phase=%@ end dumpedClasses=%d", phase ?: @"<nil>", dumpedClasses]);
}

static NSString *FnDescribeProgressUserInfo(NSProgress *progress) {
    if (!progress) {
        return @"<nil>";
    }
    @try {
        return [NSString stringWithFormat:@"completed=%lld total=%lld userInfo=%@",
                progress.completedUnitCount,
                progress.totalUnitCount,
                progress.userInfo ?: @{}];
    } @catch (__unused NSException *exception) {
        return @"<progress_read_failed>";
    }
}

static NSArray *FnFilteredTaskTransactionMetrics(NSArray *transactions, NSString *context) {
    if (![transactions isKindOfClass:[NSArray class]] || transactions.count < 2) {
        return transactions;
    }

    BOOL hasSuccessfulHTTPTransaction = NO;
    for (id transaction in transactions) {
        id response = [transaction respondsToSelector:@selector(response)] ? [transaction response] : nil;
        if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
            NSInteger statusCode = [(NSHTTPURLResponse *)response statusCode];
            if (statusCode >= 200 && statusCode < 208) {
                hasSuccessfulHTTPTransaction = YES;
                break;
            }
        }
    }
    if (!hasSuccessfulHTTPTransaction) {
        return transactions;
    }

    NSMutableArray *filtered = [NSMutableArray arrayWithCapacity:transactions.count];
    int removed = 0;
    for (id transaction in transactions) {
        id response = [transaction respondsToSelector:@selector(response)] ? [transaction response] : nil;
        NSInteger statusCode = 0;
        NSURL *url = nil;
        if ([response isKindOfClass:[NSHTTPURLResponse class]]) {
            NSHTTPURLResponse *httpResponse = (NSHTTPURLResponse *)response;
            statusCode = httpResponse.statusCode;
            url = httpResponse.URL;
        }
        if (statusCode == 0 && url == nil) {
            removed++;
            continue;
        }
        [filtered addObject:transaction];
    }

    if (removed == 0 || filtered.count == 0) {
        return transactions;
    }
    if (gFnMetricsFilterLogCount < 160) {
        gFnMetricsFilterLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"metrics_filter context=%@ original=%lu filtered=%lu removed=%d",
            context ?: @"<nil>",
            (unsigned long)transactions.count,
            (unsigned long)filtered.count,
            removed]);
    }
    return filtered;
}

static void FnReplacementDidFinishDownloading(id self, SEL _cmd, NSURLSession *session,
                                              NSURLSessionDownloadTask *downloadTask,
                                              NSURL *location) {
    NSString *path = location.path ?: @"<nil>";
    NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
    unsigned long long fileSize = [attributes[NSFileSize] unsignedLongLongValue];
    NSDictionary *headers = @{};
    if ([downloadTask.response isKindOfClass:[NSHTTPURLResponse class]]) {
        headers = ((NSHTTPURLResponse *)downloadTask.response).allHeaderFields ?: @{};
    }
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"runtime didFinish class=%s task=%lu status=%ld expected=%lld count=%lld path=%@ size=%@ %@ session=%@ headers=%@ progress={%@} %@",
        class_getName(object_getClass(self)),
        (unsigned long)downloadTask.taskIdentifier,
        (long)((NSHTTPURLResponse *)downloadTask.response).statusCode,
        downloadTask.countOfBytesExpectedToReceive,
        downloadTask.countOfBytesReceived,
        path,
        attributes[NSFileSize] ?: @"<nil>",
        FnDescribeXattrs(path),
        session.configuration.identifier ?: @"<nil>",
        headers,
        FnDescribeProgressUserInfo(downloadTask.progress),
        FnFileEdgeSamples(path, fileSize)]);
    FnStripDownloadXattrs(path, @"before_orig_didFinish");

    IMP original = FnFindOriginalIMP(gFnDidFinishHooks, gFnDidFinishHookCount,
                                     object_getClass(self), _cmd);
    if (original) {
        ((FnDidFinishDownloadOrig)original)(self, _cmd, session, downloadTask, location);
    }
}

static void FnReplacementDidCompleteWithError(id self, SEL _cmd, NSURLSession *session,
                                             NSURLSessionTask *task, NSError *error) {
    NSInteger statusCode = 0;
    if ([task.response isKindOfClass:[NSHTTPURLResponse class]]) {
        statusCode = ((NSHTTPURLResponse *)task.response).statusCode;
    }
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"runtime didComplete class=%s task=%lu status=%ld expected=%lld count=%lld error=%@ code=%ld userInfo=%@ session=%@ progress={%@}",
        class_getName(object_getClass(self)),
        (unsigned long)task.taskIdentifier,
        (long)statusCode,
        task.countOfBytesExpectedToReceive,
        task.countOfBytesReceived,
        error.domain ?: @"<nil>",
        (long)error.code,
        error.userInfo ?: @{},
        session.configuration.identifier ?: @"<nil>",
        FnDescribeProgressUserInfo(task.progress)]);

    IMP original = FnFindOriginalIMP(gFnDidCompleteHooks, gFnDidCompleteHookCount,
                                     object_getClass(self), _cmd);
    if (original) {
        ((FnDidCompleteTaskOrig)original)(self, _cmd, session, task, error);
    }
}

static NSString *FnDescribeTaskMetrics(NSURLSessionTaskMetrics *metrics) {
    if (!metrics) {
        return @"<nil>";
    }
    @try {
        NSMutableArray<NSString *> *parts = [NSMutableArray array];
        for (NSURLSessionTaskTransactionMetrics *transaction in metrics.transactionMetrics ?: @[]) {
            NSInteger statusCode = 0;
            NSString *urlString = @"<nil>";
            NSString *networkProtocol = @"<nil>";
            if ([transaction.response isKindOfClass:[NSHTTPURLResponse class]]) {
                NSHTTPURLResponse *response = (NSHTTPURLResponse *)transaction.response;
                statusCode = response.statusCode;
                urlString = response.URL.absoluteString ?: @"<nil>";
            }
            if ([transaction respondsToSelector:@selector(networkProtocolName)]) {
                networkProtocol = transaction.networkProtocolName ?: @"<nil>";
            }
            [parts addObject:[NSString stringWithFormat:
                @"{status=%ld protocol=%@ fetch=%ld reused=%d url=%@}",
                (long)statusCode,
                networkProtocol,
                (long)transaction.resourceFetchType,
                transaction.isReusedConnection,
                urlString]];
        }
        return [NSString stringWithFormat:
            @"redirects=%lu transactions=[%@]",
            (unsigned long)metrics.redirectCount,
            [parts componentsJoinedByString:@"; "]];
    } @catch (__unused NSException *exception) {
        return @"<metrics_read_failed>";
    }
}

static void FnReplacementDidFinishCollectingMetrics(id self, SEL _cmd, NSURLSession *session,
                                                    NSURLSessionTask *task,
                                                    NSURLSessionTaskMetrics *metrics) {
    if (gFnMetricsLogCount < 240) {
        gFnMetricsLogCount++;
        NSInteger statusCode = 0;
        if ([task.response isKindOfClass:[NSHTTPURLResponse class]]) {
            statusCode = ((NSHTTPURLResponse *)task.response).statusCode;
        }
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"runtime didFinishCollectingMetrics class=%s task=%lu status=%ld expected=%lld count=%lld session=%@ metrics={%@}",
            class_getName(object_getClass(self)),
            (unsigned long)task.taskIdentifier,
            (long)statusCode,
            task.countOfBytesExpectedToReceive,
            task.countOfBytesReceived,
            session.configuration.identifier ?: @"<nil>",
            FnDescribeTaskMetrics(metrics)]);
    }

    IMP original = FnFindOriginalIMP(gFnDidFinishCollectingMetricsHooks,
                                     gFnDidFinishCollectingMetricsHookCount,
                                     object_getClass(self), _cmd);
    if (original) {
        ((FnDidFinishCollectingMetricsOrig)original)(self, _cmd, session, task, metrics);
    }
}

static void FnReplacementSetDownloadResult(id self, SEL _cmd,
                                           NSInteger resultStatus,
                                           BOOL isDiskSpaceError,
                                           id tempFile,
                                           id download) {
    NSInteger forcedStatus = resultStatus;
    BOOL forcedDiskSpace = isDiskSpaceError;
    long long downloadId = -1;
    long long taskIdentifier = -1;
    if ([download respondsToSelector:@selector(unsignedLongLongValue)]) {
        downloadId = (long long)[download unsignedLongLongValue];
    } else if ([download respondsToSelector:@selector(taskIdentifier)]) {
        taskIdentifier = (long long)[download taskIdentifier];
        downloadId = taskIdentifier;
        if (gFnFindDownloadIdOrig) {
        long long mappedDownloadId =
                ((FnFindDownloadIdOrig)gFnFindDownloadIdOrig)(self,
                                                             NSSelectorFromString(@"FindDownloadIdForTask:"),
                                                             (NSURLSessionTask *)download);
            if (mappedDownloadId > 0) {
                downloadId = mappedDownloadId;
            }
        }
    }
    NSString *tempPath = nil;
    if ([tempFile isKindOfClass:[NSURL class]]) {
        tempPath = [(NSURL *)tempFile path];
    } else if ([tempFile isKindOfClass:[NSString class]]) {
        tempPath = (NSString *)tempFile;
    } else if ([tempFile respondsToSelector:@selector(path)]) {
        tempPath = [tempFile path];
    } else if (tempFile && tempFile != (id)kCFNull) {
        tempPath = [tempFile description];
    }

    if (resultStatus == 0 && tempFile && tempFile != (id)kCFNull) {
        forcedStatus = 200;
        forcedDiskSpace = NO;
    }

    if (gFnSetDownloadResultLogCount < 240 || forcedStatus != resultStatus || forcedDiskSpace != isDiskSpaceError) {
        gFnSetDownloadResultLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"set_download_result class=%s download=%@ taskIdentifier=%lld derivedDownloadId=%lld status=%ld forcedStatus=%ld disk=%d forcedDisk=%d tempFile=%@ tempPath=%@",
            class_getName(object_getClass(self)),
            download ?: @"<nil>",
            taskIdentifier,
            downloadId,
            (long)resultStatus,
            (long)forcedStatus,
            isDiskSpaceError,
            forcedDiskSpace,
            tempFile ?: @"<nil>",
            tempPath ?: @"<nil>"]);
    }

    if (forcedStatus >= 200 && forcedStatus < 208 && downloadId >= 0) {
        FnMarkSuccessfulDownloadIdWithPath(downloadId, forcedStatus, tempPath);
        if (taskIdentifier >= 0 && taskIdentifier != downloadId) {
            FnMarkSuccessfulDownloadIdWithPath(taskIdentifier, forcedStatus, tempPath);
        }
    }

    IMP original = FnFindOriginalIMP(gFnSetDownloadResultHooks, gFnSetDownloadResultHookCount,
                                     object_getClass(self), _cmd);
    if (original) {
        ((FnSetDownloadResultOrig)original)(self, _cmd, forcedStatus, forcedDiskSpace, tempFile, download);
    }
}

static long long FnReplacementFindDownloadIdForTask(id self, SEL _cmd, NSURLSessionTask *task) {
    long long result = -1;
    if (gFnFindDownloadIdOrig) {
        result = ((FnFindDownloadIdOrig)gFnFindDownloadIdOrig)(self, _cmd, task);
    }
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"find_download_id class=%s task=%p taskIdentifier=%lu result=%lld status=%ld expected=%lld count=%lld",
        class_getName(object_getClass(self)),
        task,
        (unsigned long)task.taskIdentifier,
        result,
        (long)((NSHTTPURLResponse *)task.response).statusCode,
        task.countOfBytesExpectedToReceive,
        task.countOfBytesReceived]);
    return result;
}

static void FnReplacementReplaceTrackedTaskWithForDownloadId(id self, SEL _cmd,
                                                            NSURLSessionTask *task,
                                                            long long downloadId) {
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"replace_tracked_task class=%s task=%p taskIdentifier=%lu downloadId=%lld status=%ld expected=%lld count=%lld",
        class_getName(object_getClass(self)),
        task,
        (unsigned long)task.taskIdentifier,
        downloadId,
        (long)((NSHTTPURLResponse *)task.response).statusCode,
        task.countOfBytesExpectedToReceive,
        task.countOfBytesReceived]);
    if (gFnReplaceTrackedTaskOrig) {
        ((FnReplaceTrackedTaskOrig)gFnReplaceTrackedTaskOrig)(self, _cmd, task, downloadId);
    }
}

static id FnReplacementGetDownloadResult(id self, SEL _cmd,
                                         uintptr_t downloadId,
                                         void *outStatus,
                                         void *outStatusCode) {
    IMP original = FnFindOriginalIMP(gFnGetDownloadResultHooks, gFnGetDownloadResultHookCount,
                                     object_getClass(self), _cmd);
    id result = nil;
    if (original) {
        result = ((FnGetDownloadResultOrig)original)(self, _cmd, downloadId, outStatus, outStatusCode);
    }

    NSInteger knownStatusCode = 0;
    NSString *knownTempPath = nil;
    NSString *knownBackupPath = nil;
    if (FnLookupSuccessfulDownloadId((long long)downloadId, &knownStatusCode, &knownTempPath, &knownBackupPath)) {
        if (knownTempPath.length == 0) {
            for (int attempt = 0; attempt < 100 && knownTempPath.length == 0; attempt++) {
                [NSThread sleepForTimeInterval:0.01];
                FnLookupSuccessfulDownloadId((long long)downloadId, &knownStatusCode, &knownTempPath, &knownBackupPath);
            }
        }
        if (knownTempPath.length == 0) {
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"get_download_result skip_forced_success_missing_path_after_wait class=%s downloadId=%llu statusCode=%ld ret=%@",
                class_getName(object_getClass(self)),
                (unsigned long long)downloadId,
                (long)knownStatusCode,
                result ?: @"<nil>"]);
            return result;
        }
        FnRestoreDownloadTempFromBackup(knownTempPath, knownBackupPath, (long long)downloadId);
        if (outStatus) {
            *(uint8_t *)outStatus = 1;
        }
        if (outStatusCode) {
            *(NSInteger *)outStatusCode = knownStatusCode;
        }
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"get_download_result forced_success class=%s downloadId=%llu status=1 statusCode=%ld tempPath=%@ backupPath=%@",
            class_getName(object_getClass(self)),
            (unsigned long long)downloadId,
            (long)knownStatusCode,
            knownTempPath ?: @"<nil>",
            knownBackupPath ?: @"<nil>"]);
        return knownTempPath ?: result ?: @"";
    }

    if (!result && gFnGetDownloadResultMissLogCount < 40) {
        gFnGetDownloadResultMissLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"get_download_result miss class=%s downloadId=%llu ret=%@ outStatus=%p outStatusCode=%p",
            class_getName(object_getClass(self)),
            (unsigned long long)downloadId,
            result ?: @"<nil>",
            outStatus,
            outStatusCode]);
    }
    return result;
}

static NSInteger FnReplacementGetStatusCode(id self, SEL _cmd) {
    IMP original = FnFindOriginalIMP(gFnGetStatusCodeHooks, gFnGetStatusCodeHookCount,
                                     object_getClass(self), _cmd);
    NSInteger result = 0;
    if (original) {
        result = ((FnGetStatusCodeOrig)original)(self, _cmd);
    }

    const char *className = class_getName(object_getClass(self));
    if (gFnGetStatusCodeLogCount < 120) {
        gFnGetStatusCodeLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"get_status_code class=%s result=%ld self=%p",
            className,
            (long)result,
            self]);
    }

    if (result == 0 && className &&
        (strstr(className, "Background") ||
         strstr(className, "ApplePlatform") ||
         strstr(className, "IOS"))) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"get_status_code forced_200 class=%s self=%p", className, self]);
        return 200;
    }
    return result;
}

static void FnInstallDownloadDelegateRuntimeHooks(void) {
    if (!MSHookMessageEx) {
        FnTweakAppendDownloadLine(@"runtime hook skipped reason=MSHookMessageEx_unavailable");
        return;
    }

    SEL didFinish = @selector(URLSession:downloadTask:didFinishDownloadingToURL:);
    SEL didComplete = @selector(URLSession:task:didCompleteWithError:);
    SEL didFinishCollectingMetrics = @selector(URLSession:task:didFinishCollectingMetrics:);
    SEL getDownloadResult = NSSelectorFromString(@"GetDownloadResult:OutStatus:OutStatusCode:");
    SEL getStatusCode = NSSelectorFromString(@"GetStatusCode");
    SEL setDownloadResult = NSSelectorFromString(@"SetDownloadResult:IsDiskSpaceError:WithTempFile:ForDownload:");
    int classCount = objc_getClassList(NULL, 0);
    if (classCount <= 0) {
        FnTweakAppendDownloadLine(@"runtime hook skipped reason=no_classes");
        return;
    }

    Class *classes = (Class *)calloc((size_t)classCount, sizeof(Class));
    if (!classes) {
        FnTweakAppendDownloadLine(@"runtime hook skipped reason=calloc_failed");
        return;
    }
    classCount = objc_getClassList(classes, classCount);

    for (int i = 0; i < classCount; i++) {
        Class cls = classes[i];
        if (!FnShouldHookDownloadDelegateClass(cls)) {
            continue;
        }

        if (class_getInstanceMethod(cls, didFinish) &&
            gFnDidFinishHookCount < (int)(sizeof(gFnDidFinishHooks) / sizeof(gFnDidFinishHooks[0]))) {
            FnObjCHookEntry *entry = &gFnDidFinishHooks[gFnDidFinishHookCount++];
            entry->cls = cls;
            entry->selector = didFinish;
            MSHookMessageEx(cls, didFinish, (IMP)FnReplacementDidFinishDownloading, &entry->original);
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"runtime hooked didFinish class=%s", class_getName(cls)]);
        }

        if (class_getInstanceMethod(cls, didComplete) &&
            gFnDidCompleteHookCount < (int)(sizeof(gFnDidCompleteHooks) / sizeof(gFnDidCompleteHooks[0]))) {
            FnObjCHookEntry *entry = &gFnDidCompleteHooks[gFnDidCompleteHookCount++];
            entry->cls = cls;
            entry->selector = didComplete;
            MSHookMessageEx(cls, didComplete, (IMP)FnReplacementDidCompleteWithError, &entry->original);
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"runtime hooked didComplete class=%s", class_getName(cls)]);
        }

        if (class_getInstanceMethod(cls, didFinishCollectingMetrics) &&
            gFnDidFinishCollectingMetricsHookCount < (int)(sizeof(gFnDidFinishCollectingMetricsHooks) / sizeof(gFnDidFinishCollectingMetricsHooks[0]))) {
            FnObjCHookEntry *entry = &gFnDidFinishCollectingMetricsHooks[gFnDidFinishCollectingMetricsHookCount++];
            entry->cls = cls;
            entry->selector = didFinishCollectingMetrics;
            MSHookMessageEx(cls, didFinishCollectingMetrics,
                            (IMP)FnReplacementDidFinishCollectingMetrics,
                            &entry->original);
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"runtime hooked didFinishCollectingMetrics class=%s", class_getName(cls)]);
        }

        if (class_getInstanceMethod(cls, getDownloadResult) &&
            gFnGetDownloadResultHookCount < (int)(sizeof(gFnGetDownloadResultHooks) / sizeof(gFnGetDownloadResultHooks[0]))) {
            FnObjCHookEntry *entry = &gFnGetDownloadResultHooks[gFnGetDownloadResultHookCount++];
            entry->cls = cls;
            entry->selector = getDownloadResult;
            MSHookMessageEx(cls, getDownloadResult,
                            (IMP)FnReplacementGetDownloadResult,
                            &entry->original);
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"runtime hooked GetDownloadResult class=%s", class_getName(cls)]);
        }

        if (class_getInstanceMethod(cls, getStatusCode) &&
            gFnGetStatusCodeHookCount < (int)(sizeof(gFnGetStatusCodeHooks) / sizeof(gFnGetStatusCodeHooks[0]))) {
            FnObjCHookEntry *entry = &gFnGetStatusCodeHooks[gFnGetStatusCodeHookCount++];
            entry->cls = cls;
            entry->selector = getStatusCode;
            MSHookMessageEx(cls, getStatusCode,
                            (IMP)FnReplacementGetStatusCode,
                            &entry->original);
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"runtime hooked GetStatusCode class=%s", class_getName(cls)]);
        }

        if (class_getInstanceMethod(cls, setDownloadResult) &&
            gFnSetDownloadResultHookCount < (int)(sizeof(gFnSetDownloadResultHooks) / sizeof(gFnSetDownloadResultHooks[0]))) {
            FnObjCHookEntry *entry = &gFnSetDownloadResultHooks[gFnSetDownloadResultHookCount++];
            entry->cls = cls;
            entry->selector = setDownloadResult;
            MSHookMessageEx(cls, setDownloadResult,
                            (IMP)FnReplacementSetDownloadResult,
                            &entry->original);
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"runtime hooked SetDownloadResult class=%s", class_getName(cls)]);
        }
    }

    free(classes);

    Class backgroundClass = NSClassFromString(@"FBackgroundNSURLSession");
    if (backgroundClass) {
        SEL findSelector = NSSelectorFromString(@"FindDownloadIdForTask:");
        if (class_getInstanceMethod(backgroundClass, findSelector) && !gFnFindDownloadIdOrig) {
            MSHookMessageEx(backgroundClass, findSelector,
                            (IMP)FnReplacementFindDownloadIdForTask,
                            &gFnFindDownloadIdOrig);
            FnTweakAppendDownloadLine(@"runtime hooked FindDownloadIdForTask class=FBackgroundNSURLSession");
        }

        SEL replaceSelector = NSSelectorFromString(@"ReplaceTrackedTaskWith:ForDownloadId:");
        if (class_getInstanceMethod(backgroundClass, replaceSelector) && !gFnReplaceTrackedTaskOrig) {
            MSHookMessageEx(backgroundClass, replaceSelector,
                            (IMP)FnReplacementReplaceTrackedTaskWithForDownloadId,
                            &gFnReplaceTrackedTaskOrig);
            FnTweakAppendDownloadLine(@"runtime hooked ReplaceTrackedTaskWith class=FBackgroundNSURLSession");
        }
    }
}

static void FnPatchMainImageInstruction(uintptr_t imageOffset,
                                        uint32_t replacement,
                                        NSString *label) {
    const struct mach_header *header = _dyld_get_image_header(0);
    if (!header) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"patch skipped label=%@ reason=no_main_header", label]);
        return;
    }

    uintptr_t address = (uintptr_t)header + imageOffset;
    uint32_t original = *(uint32_t *)address;
    long pageSize = sysconf(_SC_PAGESIZE);
    if (pageSize <= 0) {
        pageSize = 16384;
    }
    uintptr_t page = address & ~((uintptr_t)pageSize - 1);
    int protect = mprotect((void *)page, (size_t)pageSize,
                           PROT_READ | PROT_WRITE | PROT_EXEC);
    kern_return_t vmResult = KERN_SUCCESS;
    if (protect != 0) {
        vmResult = vm_protect(mach_task_self(),
                              (vm_address_t)page,
                              (vm_size_t)pageSize,
                              false,
                              VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    }
    if (protect != 0 && vmResult != KERN_SUCCESS) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"patch failed label=%@ offset=0x%llx address=%p original=0x%08x replacement=0x%08x errno=%d vm=%d",
            label,
            (unsigned long long)imageOffset,
            (void *)address,
            original,
            replacement,
            errno,
            vmResult]);
        return;
    }

    *(uint32_t *)address = replacement;
    sys_icache_invalidate((void *)address, sizeof(uint32_t));
    if (protect == 0) {
        mprotect((void *)page, (size_t)pageSize, PROT_READ | PROT_EXEC);
    } else {
        vm_protect(mach_task_self(),
                   (vm_address_t)page,
                   (vm_size_t)pageSize,
                   false,
                   VM_PROT_READ | VM_PROT_EXECUTE);
    }
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"patch applied label=%@ offset=0x%llx address=%p original=0x%08x replacement=0x%08x method=%@",
        label,
        (unsigned long long)imageOffset,
        (void *)address,
        original,
        replacement,
        protect == 0 ? @"mprotect" : @"vm_protect"]);
}

static void FnPatchBackgroundHttpSuccessDecision(void) {
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if (!([defaults objectForKey:@"fnmactweak.enableBackgroundHttpSuccessPatch"] &&
          [defaults boolForKey:@"fnmactweak.enableBackgroundHttpSuccessPatch"])) {
        FnTweakAppendDownloadLine(@"patch skipped label=background_http_success reason=user_default_not_enabled");
        return;
    }

    // 0x0199aefc: cset w20, lo. Force the local bWasSuccess register to true.
    FnPatchMainImageInstruction(0x0199aefc,
                                0x52800034,
                                @"background_http_success_mov_w20_1");
}

static void FnDisableHTTP3ForSessionConfiguration(NSURLSessionConfiguration *configuration,
                                                  NSString *context) {
    if (!configuration) {
        return;
    }

    BOOL changedPublicFlag = NO;
    SEL assumesHTTP3Setter = NSSelectorFromString(@"setAssumesHTTP3Capable:");
    if ([configuration respondsToSelector:assumesHTTP3Setter]) {
        ((void (*)(id, SEL, BOOL))objc_msgSend)(configuration, assumesHTTP3Setter, NO);
        changedPublicFlag = YES;
    }

    NSMutableDictionary *headers = [configuration.HTTPAdditionalHeaders mutableCopy] ?: [NSMutableDictionary dictionary];
    headers[@"Accept-Encoding"] = @"identity";
    configuration.HTTPAdditionalHeaders = headers;

    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"session_config_disable_http3 context=%@ identifier=%@ publicAssumesSetter=%d headers=%@",
        context ?: @"<nil>",
        configuration.identifier ?: @"<nil>",
        changedPublicFlag,
        configuration.HTTPAdditionalHeaders ?: @{}]);
}

%hook NSURLSessionConfiguration

+ (NSURLSessionConfiguration *)backgroundSessionConfigurationWithIdentifier:(NSString *)identifier {
    if (FnShouldForceForegroundDownloads()) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:@"replace backgroundSessionConfigurationWithIdentifier identifier=%@", identifier]);
        NSLog(@"[FnMacTweak] Replacing background NSURLSessionConfiguration with default for %@", identifier);
        NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration defaultSessionConfiguration];
        FnDisableHTTP3ForSessionConfiguration(configuration, @"backgroundSessionConfigurationWithIdentifier_replaced_default");
        return configuration;
    }
    NSURLSessionConfiguration *configuration = %orig;
    FnDisableHTTP3ForSessionConfiguration(configuration, @"backgroundSessionConfigurationWithIdentifier_orig");
    return configuration;
}

+ (NSURLSessionConfiguration *)backgroundSessionConfiguration:(NSString *)identifier {
    if (FnShouldForceForegroundDownloads()) {
        FnTweakAppendDownloadLine([NSString stringWithFormat:@"replace legacy backgroundSessionConfiguration identifier=%@", identifier]);
        NSLog(@"[FnMacTweak] Replacing legacy background NSURLSessionConfiguration with default for %@", identifier);
        NSURLSessionConfiguration *configuration = [NSURLSessionConfiguration defaultSessionConfiguration];
        FnDisableHTTP3ForSessionConfiguration(configuration, @"backgroundSessionConfiguration_replaced_default");
        return configuration;
    }
    NSURLSessionConfiguration *configuration = %orig;
    FnDisableHTTP3ForSessionConfiguration(configuration, @"backgroundSessionConfiguration_orig");
    return configuration;
}

+ (NSURLSessionConfiguration *)defaultSessionConfiguration {
    NSURLSessionConfiguration *configuration = %orig;
    FnDisableHTTP3ForSessionConfiguration(configuration, @"defaultSessionConfiguration");
    return configuration;
}

%end

%hook FApplePlatformHttpBackgroundSessionDelegate

- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didFinishDownloadingToURL:(NSURL *)location {
    NSString *path = location.path ?: @"<nil>";
    NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"delegate didFinish task=%lu status=%ld expected=%lld count=%lld path=%@ size=%@ %@ session=%@",
        (unsigned long)downloadTask.taskIdentifier,
        (long)((NSHTTPURLResponse *)downloadTask.response).statusCode,
        downloadTask.countOfBytesExpectedToReceive,
        downloadTask.countOfBytesReceived,
        path,
        attributes[NSFileSize] ?: @"<nil>",
        FnDescribeXattrs(path),
        session.configuration.identifier ?: @"<nil>"]);
    %orig;
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    FnTweakAppendDownloadLine([NSString stringWithFormat:
        @"delegate didComplete task=%lu status=%ld expected=%lld count=%lld error=%@ code=%ld userInfo=%@ session=%@",
        (unsigned long)task.taskIdentifier,
        (long)((NSHTTPURLResponse *)task.response).statusCode,
        task.countOfBytesExpectedToReceive,
        task.countOfBytesReceived,
        error.domain ?: @"<nil>",
        (long)error.code,
        error.userInfo ?: @{},
        session.configuration.identifier ?: @"<nil>"]);
    %orig;
}

%end

%hook NSDictionary

- (id)objectForKey:(id)aKey {
    id value = %orig;
    if (FnIsEpicResultStatusKey(aKey)) {
        return FnCorrectEpicResultStatusValue(value, @"objectForKey");
    }
    if (FnIsEpicTempPathKey(aKey) && gFnDictionaryLogCount < 120) {
        gFnDictionaryLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"dictionary tempfilepath context=objectForKey value=%@",
            value ?: @"<nil>"]);
    }
    return value;
}

- (id)objectForKeyedSubscript:(id)key {
    id value = %orig;
    if (FnIsEpicResultStatusKey(key)) {
        return FnCorrectEpicResultStatusValue(value, @"objectForKeyedSubscript");
    }
    if (FnIsEpicTempPathKey(key) && gFnDictionaryLogCount < 120) {
        gFnDictionaryLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"dictionary tempfilepath context=objectForKeyedSubscript value=%@",
            value ?: @"<nil>"]);
    }
    return value;
}

%end

%hook NSMutableDictionary

- (void)setObject:(id)anObject forKey:(id<NSCopying>)aKey {
    id value = anObject;
    if (FnIsEpicResultStatusKey(aKey)) {
        value = FnCorrectEpicResultStatusValue(anObject, @"setObject:forKey:");
    } else if (FnIsEpicTempPathKey(aKey) && gFnDictionaryLogCount < 120) {
        gFnDictionaryLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"dictionary tempfilepath context=setObject:forKey: value=%@",
            anObject ?: @"<nil>"]);
    }
    %orig(value, aKey);
}

- (void)setObject:(id)obj forKeyedSubscript:(id<NSCopying>)key {
    id value = obj;
    if (FnIsEpicResultStatusKey(key)) {
        value = FnCorrectEpicResultStatusValue(obj, @"setObject:forKeyedSubscript:");
    } else if (FnIsEpicTempPathKey(key) && gFnDictionaryLogCount < 120) {
        gFnDictionaryLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"dictionary tempfilepath context=setObject:forKeyedSubscript: value=%@",
            obj ?: @"<nil>"]);
    }
    %orig(value, key);
}

%end

%hook NSProgress

- (void)setUserInfoObject:(id)objectOrNil forKey:(id)key {
    NSString *keyString = [key isKindOfClass:[NSString class]] ? (NSString *)key : [key description];
    id value = objectOrNil;
    if ([keyString isEqualToString:@"com.epicgames.nsprogress.resultstatuscode"]) {
        NSInteger statusCode = 0;
        if ([objectOrNil respondsToSelector:@selector(integerValue)]) {
            statusCode = [objectOrNil integerValue];
        }
        if (statusCode == 0) {
            value = @(200);
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"nsprogress force_resultstatuscode progress=%p original=%@ replacement=200 completed=%lld total=%lld",
                self,
                objectOrNil ?: @"<nil>",
                self.completedUnitCount,
                self.totalUnitCount]);
        } else if (gFnNSProgressLogCount < 160) {
            gFnNSProgressLogCount++;
            FnTweakAppendDownloadLine([NSString stringWithFormat:
                @"nsprogress set_resultstatuscode progress=%p value=%@ completed=%lld total=%lld",
                self,
                objectOrNil ?: @"<nil>",
                self.completedUnitCount,
                self.totalUnitCount]);
        }
    } else if ([keyString isEqualToString:@"com.epicgames.nsprogress.tempfilepath"] &&
               gFnNSProgressLogCount < 160) {
        gFnNSProgressLogCount++;
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"nsprogress set_tempfilepath progress=%p value=%@ completed=%lld total=%lld",
            self,
            objectOrNil ?: @"<nil>",
            self.completedUnitCount,
            self.totalUnitCount]);
    }
    %orig(value, key);
}

%end

%hook NSURLSessionTaskMetrics

- (NSArray *)transactionMetrics {
    NSArray *transactions = %orig;
    return FnFilteredTaskTransactionMetrics(transactions, @"NSURLSessionTaskMetrics.transactionMetrics");
}

%end

%hook NSURLSession

+ (NSURLSession *)sessionWithConfiguration:(NSURLSessionConfiguration *)configuration
                                  delegate:(id)delegate
                             delegateQueue:(NSOperationQueue *)queue {
    FnDisableHTTP3ForSessionConfiguration(configuration, @"sessionWithConfiguration_delegate");
    return %orig(configuration, delegate, queue);
}

+ (NSURLSession *)sessionWithConfiguration:(NSURLSessionConfiguration *)configuration {
    FnDisableHTTP3ForSessionConfiguration(configuration, @"sessionWithConfiguration");
    return %orig(configuration);
}

- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)request {
    NSURL *url = request.URL;
    NSString *host = url.host ?: @"";
    if ([host containsString:@"epicgames"] ||
        [host containsString:@"egdownload"] ||
        [host containsString:@"fastly"] ||
        [host containsString:@"akamaized"]) {
        NSMutableURLRequest *mutableRequest = [request mutableCopy];
        [mutableRequest setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"downloadTaskWithRequest identity url=%@ headers=%@",
            mutableRequest.URL.absoluteString ?: @"<nil>",
            mutableRequest.allHTTPHeaderFields ?: @{}]);
        return %orig(mutableRequest);
    }
    return %orig;
}

- (NSURLSessionDownloadTask *)downloadTaskWithURL:(NSURL *)url {
    NSString *host = url.host ?: @"";
    if ([host containsString:@"epicgames"] ||
        [host containsString:@"egdownload"] ||
        [host containsString:@"fastly"] ||
        [host containsString:@"akamaized"]) {
        NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:url];
        [request setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
        FnTweakAppendDownloadLine([NSString stringWithFormat:
            @"downloadTaskWithURL redirected_to_request identity url=%@ headers=%@",
            request.URL.absoluteString ?: @"<nil>",
            request.allHTTPHeaderFields ?: @{}]);
        return [self downloadTaskWithRequest:request];
    }
    return %orig;
}

%end

%ctor {
    // Fishhook for device spoofing
    struct rebinding rebindings[] = {
        {"sysctl", (void *)pt_sysctl, (void **)&orig_sysctl},
        {"sysctlbyname", (void *)pt_sysctlbyname, (void **)&orig_sysctlbyname}
    };
    rebind_symbols(rebindings, 2);
    FnServerJoinDiagnosticsInstall();
    FnInstallDownloadDelegateRuntimeHooks();
    FnDumpRuntimeForDownloadClasses(@"ctor");
    FnPatchBackgroundHttpSuccessDecision();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        FnInstallDownloadDelegateRuntimeHooks();
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        FnDumpRuntimeForDownloadClasses(@"delayed");
    });

    NSString* currentVersion = @"3.0.0";
    NSString* lastVersion = [[NSUserDefaults standardUserDefaults] stringForKey:@"fnmactweak.lastSeenVersion"];

    if (!lastVersion || ![lastVersion isEqualToString:currentVersion]) {
        [[NSUserDefaults standardUserDefaults] removeObjectForKey:kKeyRemapKey];
        [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"fnmactweak.welcomeSeenVersion"];
        [[NSUserDefaults standardUserDefaults] removeObjectForKey:@"fnmactweak.welcomeSuppressed"];
        [[NSUserDefaults standardUserDefaults] setObject:currentVersion forKey:@"fnmactweak.lastSeenVersion"];
    }
    [[NSUserDefaults standardUserDefaults] synchronize];

    isBuildModeEnabled = [[NSUserDefaults standardUserDefaults] boolForKey:kBuildModeKey];

    NSData *bookmark = [[NSUserDefaults standardUserDefaults] dataForKey:@"fnmactweak.datafolder"];
    if (bookmark) {
        BOOL stale = NO;
        NSError *error = nil;
        NSURL *url = [NSURL URLByResolvingBookmarkData:bookmark
                                               options:NSURLBookmarkResolutionWithoutUI
                                         relativeToURL:nil
                                   bookmarkDataIsStale:&stale
                                                 error:&error];
        if (url) {
            [url startAccessingSecurityScopedResource];
        }
    }

    TRIGGER_KEY = GCKeyCodeLeftAlt;
    POPUP_KEY = GCKeyCodeKeyP;
    
    NSDictionary *savedSettings = [[NSUserDefaults standardUserDefaults] dictionaryForKey:kSettingsKey];
    if (savedSettings) {
        float v;
        v = [savedSettings[kBaseXYKey] floatValue]; if (v > 0) BASE_XY_SENSITIVITY = v;
        v = [savedSettings[kLookXKey]  floatValue]; if (v > 0) LOOK_SENSITIVITY_X  = v;
        v = [savedSettings[kLookYKey]  floatValue]; if (v > 0) LOOK_SENSITIVITY_Y  = v;
        v = [savedSettings[kScopeXKey] floatValue]; if (v > 0) SCOPE_SENSITIVITY_X = v;
        v = [savedSettings[kScopeYKey] floatValue]; if (v > 0) SCOPE_SENSITIVITY_Y = v;
        v = [savedSettings[kScaleKey]  floatValue]; if (v > 0) MACOS_TO_PC_SCALE   = v;
    }

    recalculateSensitivities();
    loadKeyRemappings();

    // GCVirtualController — create after UIKit is ready (post-launch)
    [[NSNotificationCenter defaultCenter]
        addObserverForName:UIApplicationDidFinishLaunchingNotification
                    object:nil
                     queue:[NSOperationQueue mainQueue]
                usingBlock:^(NSNotification *note) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            if (@available(iOS 15, *)) {
                GCVirtualControllerConfiguration *cfg =
                    [[GCVirtualControllerConfiguration alloc] init];
                cfg.elements = [NSSet setWithObjects:GCInputLeftThumbstick,
                    GCInputButtonA, GCInputButtonB, GCInputButtonX, GCInputButtonY, nil];
                if ([cfg respondsToSelector:@selector(setHidden:)])
                    ((void(*)(id,SEL,BOOL))objc_msgSend)(cfg, @selector(setHidden:), YES);
                g_virtualController =
                    [GCVirtualController virtualControllerWithConfiguration:cfg];
                void (^reply)(NSError *) = ^(NSError *error) {
                    if (error) {
                        NSLog(@"[FnMacTweak] VirtualController error: %@",
                              error.localizedDescription);
                        return;
                    }
                    NSLog(@"[FnMacTweak] VirtualController connected ✓");
                };
                SEL connectSel = NSSelectorFromString(@"connectWithReplyHandler:");
                if ([g_virtualController respondsToSelector:connectSel])
                    ((void(*)(id,SEL,id))objc_msgSend)(g_virtualController, connectSel, reply);
                else
                    NSLog(@"[FnMacTweak] VirtualController: connectWithReplyHandler: not found");
            }
        });
    }];

    showWelcomePopupIfNeeded();

    isBorderlessModeEnabled = [tweakDefaults() boolForKey:kBorderlessWindowKey];
    // The NSWindow hook handles styling before the window appears.
    // For positioning, we listen for the window becoming key — this fires once
    // the window is fully on screen and settled, with no race condition.
    // We unregister immediately after the first fire so it never runs again.
    if (isBorderlessModeEnabled) {
        id __block observer = [[NSNotificationCenter defaultCenter]
            addObserverForName:NSNotificationName(@"NSWindowDidBecomeKeyNotification")
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
                        [[NSNotificationCenter defaultCenter] removeObserver:observer];
                        observer = nil;
                        updateBorderlessMode();
                    }];
    }

    // ─────────────────────────────────────────────────────────────────────
    // Bypasses GCKit entirely to catch true hardware scroll ticks.
    Class nsEventClass = NSClassFromString(@"NSEvent");
    if (nsEventClass) {
        // Use performSelector since we don't have AppKit headers imported.
        // Equivalent to:
        // [NSEvent addLocalMonitorForEventsMatchingMask:NSEventMaskScrollWheel handler:...]
        // NSEventMaskScrollWheel = 1ULL << 22
        unsigned long long scrollMask = 1ULL << 22;
        
        // Cache the SEL once — NSSelectorFromString does a string hash lookup,
        // no need to repeat it on every scroll event.
        static SEL scrollingDeltaYSel = NULL;
        if (!scrollingDeltaYSel) scrollingDeltaYSel = NSSelectorFromString(@"scrollingDeltaY");

        id (^handlerBlock)(id) = ^id (id event) {
            // Use objc_msgSend directly — avoids NSInvocation alloc on every scroll tick.
            if (![event respondsToSelector:scrollingDeltaYSel]) return event;
            CGFloat deltaY = ((CGFloat(*)(id, SEL))objc_msgSend)(event, scrollingDeltaYSel);

            if (deltaY == 0) return event;

            // macOS deltaY is positive for UP, negative for DOWN
            int scrollCode = (deltaY > 0) ? MOUSE_SCROLL_UP : MOUSE_SCROLL_DOWN;
            int idx = scrollCode - MOUSE_SCROLL_UP;

            GCKeyCode kc = (idx >= 0 && idx < MOUSE_SCROLL_COUNT) ? mouseScrollRemapArray[idx] : 0;

            // PRIORITY 1: Handle User UI overrides (Capture Mode)
            // Even if the mouse is unlocked (we are in the Tweak Settings Menu),
            // this needs to be able to catch the scroll direction!
            if (mouseButtonCaptureCallback != nil) {
                mouseButtonCaptureCallback(scrollCode);
                return nil;
            }

            // If a keybind is mapped for this scroll direction, consume the event.
            // Exception: if the P settings panel is open, let scroll through so the
            // user can scroll inside the popup normally.
            if (kc != 0 && !isPopupVisible) {
                return nil; // consume — no raw scroll bleed-through
            }

            // No keybind — normal scroll behavior requires mouse lock
            if (!isMouseLocked) return event;

            // PRIORITY 3: Handle Raw Unmapped Game Scroll (Zero Delay)
            // Only reached when kc == 0 for this direction.
            // Check only this direction — don't block the other unbound direction.
            if (idx >= 0 && idx < MOUSE_SCROLL_COUNT) {
                if (mouseScrollRemapArray[idx] != 0) return nil;
            }

            GCMouse *currentMouse = GCMouse.current;
            if (currentMouse && currentMouse.mouseInput) {
                GCControllerDirectionPad *scrollPad = currentMouse.mouseInput.scroll;
                if (scrollPad && scrollPad.valueChangedHandler) {
                    float yVal = (deltaY > 0) ? 1.0f : -1.0f;
                    
                    // Dispatch directly to the game synchronously
                    scrollPad.valueChangedHandler(scrollPad, 0.0f, yVal);
                    
                    // Reset internal state to ensure game logic doesn't drop it internally
                    if ([scrollPad.yAxis respondsToSelector:@selector(setValue:)]) {
                        [scrollPad.yAxis setValue:0.0f];
                    }
                    
                    // Send an immediate center (0.0) tick so the game engine recognizes
                    // it as a distinct discrete toggle rather than a held input.
                    scrollPad.valueChangedHandler(scrollPad, 0.0f, 0.0f);
                }
            }

            // Consume the original GCKit event off the native layer so we don't double-fire
            return nil;
        };
        
        SEL addMonitorSel = NSSelectorFromString(@"addLocalMonitorForEventsMatchingMask:handler:");
        if ([nsEventClass respondsToSelector:addMonitorSel]) {
            NSInvocation *inv = [NSInvocation invocationWithMethodSignature:[nsEventClass methodSignatureForSelector:addMonitorSel]];
            [inv setSelector:addMonitorSel];
            [inv setTarget:nsEventClass];

            [inv setArgument:&scrollMask atIndex:2];

            id blockArg = [handlerBlock copy];
            [inv setArgument:&blockArg atIndex:3];

            [inv invoke];
        }

        // ─────────────────────────────────────────────────────────────────────
        // NSEvent keyboard monitor — FlagsChanged for Option key detection,
        // KeyDown/KeyUp for P key popup, key remapping, and WASD thumbstick.
        // NSEventMaskKeyDown=1<<10, NSEventMaskKeyUp=1<<11, FlagsChanged=1<<12
        // ─────────────────────────────────────────────────────────────────────
        unsigned long long keyMask = (1ULL << 10) | (1ULL << 11) | (1ULL << 12);

        // macOS VK → GCKeyCode map (USB HID)
        // VK codes: kVK_ANSI_* from Carbon Events / HIToolbox
        static const GCKeyCode nsVKToGC[128] = {
            // ANSI alpha (VK 0–17): A S D F H G Z X C V § B Q W E R Y T
            [0]=4,  [1]=22, [2]=7,  [3]=9,  [4]=11, [5]=10, [6]=29, [7]=27,
            [8]=6,  [9]=25, [10]=0, [11]=5, [12]=20,[13]=26,[14]=8, [15]=21,
            [16]=28,[17]=23,
            // Number row (VK 18–29): 1 2 3 4 6 5 = 9 7 - 8 0
            [18]=30,[19]=31,[20]=32,[21]=33,[22]=35,[23]=34,
            [24]=46,[25]=38,[26]=36,[27]=45,[28]=37,[29]=39,
            // Brackets, punctuation, special (VK 30–53)
            // ] O U [ I P Return L J ' K ; \ , / N M . Tab Space ` Backspace - Escape
            [30]=48,[31]=18,[32]=24,[33]=47,[34]=12,[35]=19,
            [36]=40,[37]=15,[38]=13,[39]=52,[40]=14,[41]=51,
            [42]=49,[43]=54,[44]=56,[45]=17,[46]=16,[47]=55,
            [48]=43,[49]=44,[50]=53,[51]=42,[52]=0, [53]=41,
            // Modifiers (VK 54–64): RCmd Cmd LShift CapsLock LAlt LCtrl RShift RAlt RCtrl Fn -
            [54]=231,[55]=227,[56]=225,[57]=57,
            [58]=226,[59]=224,[60]=229,[61]=230,[62]=228,[63]=0,[64]=0,
            // Numpad / function keys (VK 65+)
            [65]=99,[66]=0, [67]=85,[69]=83,[70]=0, [71]=71,[72]=0,
            [75]=84,[76]=88,[77]=0, [78]=87,[79]=79,[80]=80,[81]=81,
            [82]=82,[83]=98,[84]=89,[85]=90,[86]=91,[87]=92,[88]=93,
            [89]=94,[90]=95,[91]=96,[92]=97,[96]=62,[97]=63,[98]=64,
            [99]=65,[100]=66,[101]=67,[102]=68,[103]=69,[104]=70,
            [105]=71,[106]=77,[107]=86,[108]=0, [109]=78,[110]=76,
            [111]=69,[112]=0, [113]=0, [114]=73,[115]=74,[116]=75,
            [117]=76,[118]=61,[119]=77,[120]=59,[121]=78,[122]=58,
            [123]=80,[124]=79,[125]=81,[126]=82,
        };

        static SEL keyCodeSel  = NULL;
        static SEL modFlagsSel = NULL;
        static SEL typeSel2    = NULL;
        if (!keyCodeSel)  keyCodeSel  = NSSelectorFromString(@"keyCode");
        if (!modFlagsSel) modFlagsSel = NSSelectorFromString(@"modifierFlags");
        if (!typeSel2)    typeSel2    = NSSelectorFromString(@"type");

        static BOOL prevOptionHeld = NO;

        id (^kbMonitor)(id) = ^id(id event) {
            NSUInteger evType = ((NSUInteger(*)(id,SEL))objc_msgSend)(event, typeSel2);

            // ── FlagsChanged (12): Option key → isTriggerHeld ─────────────
            if (evType == 12) {
                NSUInteger flags = ((NSUInteger(*)(id,SEL))objc_msgSend)(event, modFlagsSel);
                BOOL optNow = (flags & 0x80000) != 0; // NSEventModifierFlagOption
                if (optNow == prevOptionHeld) return event;
                prevOptionHeld = optNow;

                if (optNow) {
                    if (isPopupVisible) return event;
                    UIApplication *app = [UIApplication sharedApplication];
                    if ([app respondsToSelector:@selector(_cancelAllTouches)])
                        [app performSelector:@selector(_cancelAllTouches)];
                    isTriggerHeld        = YES;
                    lockClickConsumed    = NO;
                    unlockingWhileFiring = isMouseLocked;
                } else {
                    isTriggerHeld        = NO;
                    unlockingWhileFiring = NO;
                    lockClickConsumed    = NO;
                }
                return event;
            }

            // ── KeyDown (10) / KeyUp (11) ──────────────────────────────────
            BOOL pressed = (evType == 10);
            unsigned short nsVK = ((unsigned short(*)(id,SEL))objc_msgSend)(event, keyCodeSel);
            if (nsVK >= 128) return event;

            GCKeyCode keyCode = nsVKToGC[nsVK];
            if (keyCode == 0) return event;

            // Consume Option key events — handled entirely via FlagsChanged
            if (keyCode == TRIGGER_KEY) return nil;

            // WASD → GCVirtualController left thumbstick (Fortnite movement)
            // Drive movement via virtual controller so Fortnite's GCController
            // input path handles it, regardless of whether PlayTools is loaded.
            {
                int idx = -1;
                if (keyCode == 26) idx = 0;       // W
                else if (keyCode == 4)  idx = 1;  // A
                else if (keyCode == 22) idx = 2;  // S
                else if (keyCode == 7)  idx = 3;  // D
                if (idx >= 0) {
                    wasdState[idx] = pressed;
                    updateJoystickFromWASD();
                    // Don't return — let the event pass through too
                }
            }


            // R → virtual controller Button X (reload in controller HUD mode)
            if (keyCode == 21) setVirtualButton(GCInputButtonX, pressed);

            // Key capture for popup remapping UI
            if (keyCaptureCallback != nil && pressed) {
                keyCaptureCallback(keyCode);
                return nil;
            }

            // P key → show/hide settings popup (always on main thread via NSEvent monitor)
            if (pressed && keyCode == POPUP_KEY) {
                if (!popupWindow) createPopup();
                if (isPopupVisible) {
                    popupViewController *vc = (popupViewController *)popupWindow.rootViewController;
                    if ([vc respondsToSelector:@selector(closeButtonTapped)])
                        [vc performSelector:@selector(closeButtonTapped)];
                    else { isPopupVisible = NO; popupWindow.hidden = YES; updateRedDotVisibility(); }
                } else {
                    isPopupVisible = YES; popupWindow.hidden = NO;
                }
                isMouseLocked = NO;
                updateMouseLock(NO);
                return nil;
            }

            // Key remapping — check advanced remaps.
            if (keyCode < 256) {
                GCKeyCode customRemap = keyRemapArray[keyCode];
                if (customRemap == (GCKeyCode)-1) return nil; // blocked

                GCKeyCode finalKey = 0;
                if (customRemap != 0) {
                    finalKey = customRemap;
                }

                if (finalKey != 0 && finalKey < 256) {
                    // Find the NS VK for the remapped GCKeyCode
                    unsigned short remappedVK = 0;
                    for (int i = 0; i < 128; i++) {
                        if (nsVKToGC[i] == finalKey) { remappedVK = (unsigned short)i; break; }
                    }
                    if (remappedVK > 0) {
                        // Build a new NSEvent with the remapped keyCode via factory method.
                        static SEL createKeySel = NULL;
                        if (!createKeySel) createKeySel = NSSelectorFromString(
                            @"keyEventWithType:location:modifierFlags:timestamp:"
                            @"windowNumber:context:characters:charactersIgnoringModifiers:"
                            @"isARepeat:keyCode:");
                        NSMethodSignature *sig = [nsEventClass methodSignatureForSelector:createKeySel];
                        if (sig) {
                            NSInvocation *inv2 = [NSInvocation invocationWithMethodSignature:sig];
                            [inv2 setTarget:nsEventClass];
                            [inv2 setSelector:createKeySel];
                            [inv2 setArgument:&evType   atIndex:2];
                            CGPoint loc = CGPointZero;
                            [inv2 setArgument:&loc      atIndex:3];
                            NSUInteger origFlags = ((NSUInteger(*)(id,SEL))objc_msgSend)(event, modFlagsSel);
                            [inv2 setArgument:&origFlags atIndex:4];
                            static SEL tsSel = NULL;
                            static SEL wNumSel = NULL;
                            static SEL isRepSel = NULL;
                            if (!tsSel)    tsSel    = NSSelectorFromString(@"timestamp");
                            if (!wNumSel)  wNumSel  = NSSelectorFromString(@"windowNumber");
                            if (!isRepSel) isRepSel = NSSelectorFromString(@"isARepeat");
                            NSTimeInterval ts = ((NSTimeInterval(*)(id,SEL))objc_msgSend)(event, tsSel);
                            NSInteger wNum = ((NSInteger(*)(id,SEL))objc_msgSend)(event, wNumSel);
                            BOOL isRepeat = ((BOOL(*)(id,SEL))objc_msgSend)(event, isRepSel);
                            [inv2 setArgument:&ts       atIndex:5];
                            [inv2 setArgument:&wNum     atIndex:6];
                            id ctx = nil;
                            [inv2 setArgument:&ctx      atIndex:7];
                            NSString *chars = @"";
                            [inv2 setArgument:&chars    atIndex:8];
                            [inv2 setArgument:&chars    atIndex:9];
                            [inv2 setArgument:&isRepeat atIndex:10];
                            [inv2 setArgument:&remappedVK atIndex:11];
                            [inv2 invoke];
                            id __unsafe_unretained remapped = nil;
                            [inv2 getReturnValue:&remapped];
                            if (remapped) return remapped;
                        }
                    }
                }
            }

            return event;
        };

        if ([nsEventClass respondsToSelector:addMonitorSel]) {
            NSInvocation *kbInv = [NSInvocation invocationWithMethodSignature:
                [nsEventClass methodSignatureForSelector:addMonitorSel]];
            [kbInv setSelector:addMonitorSel];
            [kbInv setTarget:nsEventClass];
            [kbInv setArgument:&keyMask atIndex:2];
            id kbBlock = [kbMonitor copy];
            [kbInv setArgument:&kbBlock atIndex:3];
            [kbInv invoke];
        }
    }
}

// --------- HELPER FUNCTIONS ---------

static inline CGFloat PixelAlign(CGFloat value) {
    UIWindowScene *scene = (UIWindowScene *)[[UIApplication sharedApplication].connectedScenes anyObject];
    CGFloat scale = scene.screen.scale ?: 2.0;
    return round(value * scale) / scale;
}

static void createPopup() {
    UIWindowScene *scene = (UIWindowScene *)[[UIApplication sharedApplication] connectedScenes].anyObject;
    popupWindow = [[UIWindow alloc] initWithWindowScene:scene];

    CGFloat popupW = PixelAlign(330.0);
    CGFloat popupH = PixelAlign(600.0);
    CGRect screen = scene ? scene.screen.bounds : CGRectMake(0, 0, 390, 844);
    CGFloat centeredY = PixelAlign((screen.size.height - popupH) / 2.0);

    popupWindow.frame = CGRectMake(PixelAlign(100.0), centeredY, popupW, popupH);
    popupWindow.windowLevel = UIWindowLevelAlert + 1;
    popupWindow.backgroundColor = [UIColor clearColor];
    
    popupViewController *popupVC = [popupViewController new];
    popupWindow.rootViewController = popupVC;
}

void showPopupOnQuickStartTab(void) {
    if (!popupWindow) createPopup();
    isPopupVisible = YES;
    popupWindow.hidden = NO;
    popupViewController *vc = (popupViewController *)popupWindow.rootViewController;
    if ([vc respondsToSelector:@selector(switchToQuickStartTab)]) {
        [vc switchToQuickStartTab];
    }
}

void createRedDotIndicator() {
    if (redDotIndicator) return;
    
    UIWindowScene *scene = (UIWindowScene *)[[UIApplication sharedApplication] connectedScenes].anyObject;
    if (!scene) return;
    
    redDotIndicator = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 20, 20)];
    redDotIndicator.backgroundColor = [UIColor colorWithRed:1.0 green:0.0 blue:0.0 alpha:0.8];
    redDotIndicator.layer.cornerRadius = 10;
    redDotIndicator.layer.borderWidth = 2;
    redDotIndicator.layer.borderColor = [UIColor whiteColor].CGColor;
    redDotIndicator.hidden = YES;
    redDotIndicator.userInteractionEnabled = YES;
    
    UIPanGestureRecognizer *panGesture = [[UIPanGestureRecognizer alloc] initWithTarget:redDotIndicator action:nil];
    __weak UIView *weakDot = redDotIndicator;
    [panGesture addTarget:weakDot action:@selector(handlePan:)];
    [redDotIndicator addGestureRecognizer:panGesture];
    
    UIWindow *keyWindow = scene.keyWindow ?: scene.windows.firstObject;
    if (keyWindow) {
        [keyWindow addSubview:redDotIndicator];
        
        CGRect screenBounds = keyWindow.bounds;
        NSDictionary *savedPosition = [[NSUserDefaults standardUserDefaults] dictionaryForKey:kRedDotPositionKey];
        
        if (savedPosition) {
            CGFloat x = [savedPosition[@"x"] floatValue];
            CGFloat y = [savedPosition[@"y"] floatValue];
            x = MAX(10, MIN(screenBounds.size.width - 10, x));
            y = MAX(10, MIN(screenBounds.size.height - 10, y));
            redDotTargetPosition = CGPointMake(x, y);
        } else {
            redDotTargetPosition = CGPointMake(screenBounds.size.width / 2, screenBounds.size.height / 2);
        }
        
        redDotIndicator.center = redDotTargetPosition;
    }
}

void resetRedDotPosition(void) {
    if (!redDotIndicator) createRedDotIndicator();
    
    if (redDotIndicator && redDotIndicator.superview) {
        CGRect screenBounds = redDotIndicator.superview.bounds;
        CGPoint centerPosition = CGPointMake(screenBounds.size.width / 2, screenBounds.size.height / 2);
        redDotTargetPosition = centerPosition;
        redDotIndicator.center = centerPosition;
        
        NSDictionary *positionDict = @{@"x": @(centerPosition.x), @"y": @(centerPosition.y)};
        [[NSUserDefaults standardUserDefaults] setObject:positionDict forKey:kRedDotPositionKey];
        [[NSUserDefaults standardUserDefaults] synchronize];
    }
}

void updateRedDotVisibility(void) {
    if (!redDotIndicator) createRedDotIndicator();
    BOOL shouldShow = isBuildModeEnabled && isPopupVisible;
    redDotIndicator.hidden = !shouldShow;
}

// --------- BUTTON STATE (must be before updateMouseLock) ---------
static BOOL leftButtonIsPressed  = NO;
static BOOL rightButtonIsPressed = NO;
static BOOL leftClickSentToGame  = NO;
static GCControllerButtonValueChangedHandler leftButtonGameHandler = nil;
static GCControllerButtonValueChangedHandler leftButtonRawHandler  = nil; // raw game handler, never the wrapper
static GCControllerButtonInput *leftButtonInput = nil;
static UIView  *lastCheckedView     = nil;
static BOOL     lastViewWasUIElement = NO;
static UIWindow *cachedKeyWindow    = nil;

static void updateMouseLock(BOOL value) {
    UIWindowScene *scene = (UIWindowScene *)[[[UIApplication sharedApplication].connectedScenes allObjects] firstObject];
    if (!scene) return;

    UIWindow *keyWindow = scene.keyWindow ?: scene.windows.firstObject;
    if (!keyWindow) return;

    UIViewController *mainViewController = keyWindow.rootViewController;
    [mainViewController setNeedsUpdateOfPrefersPointerLocked];

    if (value) {
        // LOCKING — cancel any in-flight click before the lock gesture takes hold.
        // UITouch clicks (leftButtonIsPressed && !leftClickSentToGame) only need
        // _cancelAllTouches — no GC release since no GC press was sent.
        // GC clicks (leftClickSentToGame) need both _cancelAllTouches and GC release.
        BOOL hadGCPress = leftClickSentToGame;  // GC press was actually sent to game
        GCControllerButtonValueChangedHandler gcHandler = leftButtonGameHandler;
        GCControllerButtonInput *gcInput = leftButtonInput;

        leftButtonIsPressed  = NO;
        leftClickSentToGame  = NO;
        lastCheckedView      = nil;
        lastViewWasUIElement = NO;

        // Cancel all touches synchronously on the main thread — async dispatch
        // allows new touches from the lock gesture itself to land before cancel runs.
        void (^cancelBlock)(void) = ^{
            UIApplication *app = [UIApplication sharedApplication];
            static IMP cancelAllTouchesIMP = NULL;
            if (!cancelAllTouchesIMP)
                cancelAllTouchesIMP = [app methodForSelector:@selector(_cancelAllTouches)];
            if (cancelAllTouchesIMP)
                ((void (*)(id, SEL))cancelAllTouchesIMP)(app, @selector(_cancelAllTouches));
            // Only send GC release if a GC press was actually sent.
            if (hadGCPress && gcHandler && gcInput)
                gcHandler(gcInput, 0.0, NO);
        };
        if ([NSThread isMainThread]) cancelBlock();
        else dispatch_sync(dispatch_get_main_queue(), cancelBlock);
    } else {
        // UNLOCKING — full state wipe and cancel everything.
        mouseAccumX = 0.0;
        mouseAccumY = 0.0;
        wasADSInitialized = NO;

        GCControllerButtonValueChangedHandler gcHandler = leftButtonGameHandler;
        GCControllerButtonInput *gcInput = leftButtonInput;
        BOOL hadUITouch = leftButtonIsPressed;
        BOOL hadGCPress = leftClickSentToGame;

        leftButtonIsPressed  = NO;
        rightButtonIsPressed = NO;
        leftClickSentToGame  = NO;
        lockClickConsumed    = YES; // block any further clicks while Option is still held
        unlockingWhileFiring = NO;
        leftButtonRawHandler = nil;
        cachedKeyWindow      = nil;
        lastCheckedView      = nil;
        lastViewWasUIElement = NO;

        if (hadUITouch || hadGCPress) {
            dispatch_async(dispatch_get_main_queue(), ^{
                UIApplication *app = [UIApplication sharedApplication];
                static IMP cancelAllTouchesIMP = NULL;
                if (!cancelAllTouchesIMP)
                    cancelAllTouchesIMP = [app methodForSelector:@selector(_cancelAllTouches)];
                if (cancelAllTouchesIMP)
                    ((void (*)(id, SEL))cancelAllTouchesIMP)(app, @selector(_cancelAllTouches));
                // Only send GC release if a GC press was actually sent.
                if (hadGCPress && gcHandler && gcInput)
                    gcHandler(gcInput, 0.0, NO);
            });
        }
    }

    updateRedDotVisibility();
}

// --------- THEOS HOOKS ---------





// ─────────────────────────────────────────────────────────────────────
// Mouse movement — PC-accurate sensitivity
// ─────────────────────────────────────────────────────────────────────
// ─────────────────────────────────────────────────────────────────────
// installMouseButtonHandlers
// Called from setMouseMovedHandler — guaranteed to fire because Fortnite
// always calls it. At this point self is the fully connected GCMouseInput
// and all button objects exist. We use valueChangedHandler on middle and
// all aux buttons — it's a separate property from pressedChangedHandler,
// so Fortnite's own handler setup can never overwrite ours.
// ─────────────────────────────────────────────────────────────────────
static void installMouseButtonHandlers(GCMouseInput *mi) {
    void (^installFor)(GCControllerButtonInput*, int) =
        ^(GCControllerButtonInput *btn, int buttonCode) {
            if (!btn) return;
            btn.valueChangedHandler = ^(GCControllerButtonInput *b, float value, BOOL pressed) {
                if (pressed && mouseButtonCaptureCallback) {
                    mouseButtonCaptureCallback(buttonCode);
                    return;
                }
                if (!isMouseLocked) return;

                int idx = buttonCode - MOUSE_BUTTON_MIDDLE;
                if (idx < 0 || idx >= MOUSE_REMAP_COUNT) return;

                GCKeyCode kc = mouseButtonRemapArray[idx];
                if (kc == 0) return;
                // Mouse button key synthesis requires GCKeyboardInput handler
                // (storedKeyboardHandler), which is nil because Fortnite no longer
                // uses GCKeyboard. Left as-is — UI kept, functionality broken.
            };
        };

    installFor(mi.middleButton, MOUSE_BUTTON_MIDDLE);
    NSArray<GCControllerButtonInput *> *aux = mi.auxiliaryButtons;
    for (NSInteger i = 0; i < (NSInteger)aux.count; i++) {
        installFor(aux[i], (int)(MOUSE_BUTTON_AUX_BASE + i));
    }
}

// ─────────────────────────────────────────────────────────────────────
// NSWindow hook — apply borderless state the instant the window is about
// to appear on screen, before any pixels are drawn. This eliminates the
// visible shift/flash on launch.
// ─────────────────────────────────────────────────────────────────────
%hook NSWindow

- (void)makeKeyAndOrderFront:(id)sender {
    if (isBorderlessModeEnabled) {
        id win = self;
        NSUInteger currentMask = [[win valueForKey:@"styleMask"] unsignedIntegerValue];
        NSUInteger fullSizeMask = (1ULL << 15);
        [win setValue:@(currentMask | fullSizeMask) forKey:@"styleMask"];
        [win setValue:@YES forKey:@"titlebarAppearsTransparent"];
        [win setValue:@(1) forKey:@"titleVisibility"];

        SEL buttonSel = NSSelectorFromString(@"standardWindowButton:");
        typedef id (*ButtonFunc)(id, SEL, NSInteger);
        for (NSInteger i = 0; i <= 2; i++) {
            id btn = ((ButtonFunc)objc_msgSend)(win, buttonSel, i);
            if (btn) [btn setValue:@YES forKey:@"hidden"];
        }
        id closeBtn = ((ButtonFunc)objc_msgSend)(win, buttonSel, 0);
        if (closeBtn) {
            id container = [closeBtn valueForKey:@"superview"];
            if (container) [container setValue:@YES forKey:@"hidden"];
        }
    }
    %orig;
}

%end

%hook GCMouseInput

- (void)setMouseMovedHandler:(GCMouseMoved)handler {
    if (!handler) { %orig; return; }

    // GCKit can call setMouseMovedHandler: from a background thread.
    // handlerQueue and installMouseButtonHandlers both touch GCKit internals that
    // may post notifications picked up by UIKit-Mac bridge — must be on main thread.
    GCMouseInput *capturedSelf = self;
    void (^setup)(void) = ^{
        GCMouse *currentMouse = GCMouse.current;
        if (currentMouse && currentMouse.handlerQueue != dispatch_get_main_queue())
            currentMouse.handlerQueue = dispatch_get_main_queue();
        installMouseButtonHandlers(capturedSelf);
    };
    if ([NSThread isMainThread]) setup();
    else dispatch_async(dispatch_get_main_queue(), setup);

    // Fix #2: reset accumulator state whenever the game re-registers its handler
    // (e.g. on respawn, menu transitions). Prevents stale ADS/hip state from
    // injecting a wrong-mode remainder into the first event after re-registration.
    mouseAccumX = 0.0;
    mouseAccumY = 0.0;
    wasADSInitialized = NO;

    GCMouseMoved customHandler = ^(GCMouseInput *eventMouse, float deltaX, float deltaY) {
        if (!isMouseLocked) return;

        BOOL isADS = (eventMouse.rightButton.value == 1.0);
        if (!wasADSInitialized) { wasADS = isADS; wasADSInitialized = YES; }
        if (isADS != wasADS) { mouseAccumX = 0.0; mouseAccumY = 0.0; wasADS = isADS; }

        mouseAccumX += deltaX * (isADS ? adsSensitivityX : hipSensitivityX);
        mouseAccumY += deltaY * (isADS ? adsSensitivityY : hipSensitivityY);

        // Fix #1: use double-precision round() instead of roundf() so the
        // remainder carried back into the double accum is never degraded by
        // a float cast before subtraction. Cast to float only at dispatch.
        double outX = round(mouseAccumX);
        double outY = round(mouseAccumY);
        mouseAccumX -= outX;
        mouseAccumY -= outY;

        if (outX != 0.0 || outY != 0.0) handler(eventMouse, (float)outX, (float)outY);
    };
    %orig(customHandler);
}

%end

// ─────────────────────────────────────────────────────────────────────
// GCMouse hook — ensure callbacks fire on main queue.
// ─────────────────────────────────────────────────────────────────────
%hook GCMouse

- (GCMouseInput *)mouseInput {
    GCMouseInput *mi = %orig;
    if (!mi) return mi;
    // If the aux button array grew since last check, reinstall valueChangedHandlers.
    // Must be dispatched to main thread — setting btn.valueChangedHandler can trigger
    // GCKit-internal notifications that UIKit-Mac bridge picks up, crashing off-thread.
    static NSUInteger lastAuxCount = 0;
    NSUInteger currentCount = mi.auxiliaryButtons.count;
    if (currentCount > lastAuxCount) {
        lastAuxCount = currentCount;
        // handlerQueue must also be set on main thread for the same reason.
        static BOOL handlerQueueSet = NO;
        GCMouse *mouse = self;
        GCMouseInput *capturedMi = mi;
        void (^setup)(void) = ^{
            if (!handlerQueueSet && mouse.handlerQueue != dispatch_get_main_queue()) {
                mouse.handlerQueue = dispatch_get_main_queue();
                handlerQueueSet = YES;
            }
            installMouseButtonHandlers(capturedMi);
        };
        if ([NSThread isMainThread]) setup();
        else dispatch_async(dispatch_get_main_queue(), setup);
    }
    return mi;
}

%end

// ─────────────────────────────────────────────────────────────────────
// GCKit Scroll direction pad
// ─────────────────────────────────────────────────────────────────────
// Completely disabled and suppressed. All scroll logic is handled natively 
// by AppKit NSEvent monitor at 0ms latency for perfect 1:1 hardware ticks.
%hook GCControllerDirectionPad

- (void)setValueChangedHandler:(void (^)(GCControllerDirectionPad *, float, float))handler {
    GCMouse *currentMouse = GCMouse.current;
    BOOL isScrollPad = NO;
    if (currentMouse && currentMouse.mouseInput) {
        GCMouseInput *mouseInput = currentMouse.mouseInput;
        if ([mouseInput respondsToSelector:@selector(scroll)]) {
            isScrollPad = ([mouseInput scroll] == self);
        } else {
            isScrollPad = (self.xAxis != nil && self.yAxis != nil &&
                           self.up == nil && self.down == nil &&
                           self.left == nil && self.right == nil);
        }
    }
    
    // If it's a regular D-PAD on a controller, let it through normally
    if (!isScrollPad || !handler) { 
        %orig; 
        return; 
    }

    // Wrap the handler: suppress raw scroll if the specific direction scrolled has
    // a keybind assigned, OR if mouse is unlocked. NSEvent monitor handles key firing.
    void (^wrappedHandler)(GCControllerDirectionPad *, float, float) =
        ^(GCControllerDirectionPad *pad, float xValue, float yValue) {
            // Always suppress if mouse is unlocked — game should not receive scroll
            if (!isMouseLocked) return;

            // Suppress per-direction: if the direction being scrolled has a keybind,
            // the NSEvent monitor already fired the key — don't double-fire raw scroll.
            if (yValue > 0) {
                int idx = MOUSE_SCROLL_UP - MOUSE_SCROLL_UP;
                if (mouseScrollRemapArray[idx] != 0) return;
            } else if (yValue < 0) {
                int idx = MOUSE_SCROLL_DOWN - MOUSE_SCROLL_UP;
                if (mouseScrollRemapArray[idx] != 0) return;
            }

            handler(pad, xValue, yValue);
        };
    %orig(wrappedHandler);

    // Nuke the underlying reporting so GCKit stops sending duplicate events
    if ([self.yAxis respondsToSelector:@selector(setValue:)]) {
        [self.yAxis setValue:0.0f];
    }
}

%end
//
// DESIGN: At hook-registration time (setPressedChangedHandler: call), we check
// self against GCMouse.current.mouseInput to classify this button. If the mouse
// isn't ready yet (nil), we install a universal handler that classifies at
// press-time by scanning all mice. This covers every timing scenario.
// ─────────────────────────────────────────────────────────────────────
%hook GCControllerButtonInput

- (void)setPressedChangedHandler:(GCControllerButtonValueChangedHandler)handler {
    if (!handler) { %orig; return; }

    // ── Classify this button at registration time ─────────────────────
    // Check every connected mouse — not just GCMouse.current, because
    // multiple mice may be connected and current may not be set yet.
    typedef enum { kNotMouse, kLeft, kRight, kMiddleOrAux } ButtonRole;
    ButtonRole role = kNotMouse;

    for (GCMouse *mouse in GCMouse.mice) {
        GCMouseInput *mi = mouse.mouseInput;
        if (!mi) continue;
        if (mi.leftButton  == self) { role = kLeft;  break; }
        if (mi.rightButton == self) { role = kRight; break; }
        if (mi.middleButton == self) { role = kMiddleOrAux; break; }
        for (GCControllerButtonInput *btn in mi.auxiliaryButtons) {
            if (btn == self) { role = kMiddleOrAux; break; }
        }
        if (role != kNotMouse) break;
    }

    // ── Not identified as any mouse button — pass through unchanged ───
    if (role == kNotMouse) {
        %orig;
        return;
    }

    // ── Build the custom handler based on role ────────────────────────
    GCControllerButtonValueChangedHandler customHandler = nil;

    if (role == kLeft) {
        customHandler = ^(GCControllerButtonInput *button, float value, BOOL pressed) {
            leftButtonGameHandler = handler; // wrapper — do NOT call from right button
            leftButtonRawHandler  = handler; // raw game handler — safe to call directly
            leftButtonInput = button;

            if (isTriggerHeld) {
                if (!pressed) {
                    // RELEASE while Option held — always clean up any in-flight click
                    // state regardless of lockClickConsumed, so nothing is ever left stuck.
                    BOOL hadGCPress = leftClickSentToGame;
                    leftButtonIsPressed = NO;
                    leftClickSentToGame = NO;
                    if (hadGCPress)
                        handler(button, 0.0, NO); // matched GC release for the prior press
                } else if (!lockClickConsumed) {
                    // PRESS — only act on the first click per Option hold.
                    if (!unlockingWhileFiring) {
                        // Left Option + Left Click while unlocked → LOCK
                        lockClickConsumed = YES; isMouseLocked = YES; updateMouseLock(YES);
                    } else {
                        // Left Option + Left Click while locked → UNLOCK
                        lockClickConsumed = YES; isMouseLocked = NO; updateMouseLock(NO);
                    }
                }
                return;
            }
            if (lockClickConsumed && !pressed) { lockClickConsumed = NO; return; }

            if (isMouseLocked) {
                if (!isBuildModeEnabled) {
                    if (pressed) {
                        leftButtonIsPressed = YES; leftClickSentToGame = YES;
                        handler(button, value, pressed);
                    } else {
                        leftButtonIsPressed = NO;
                        // Only send GC release if we sent the press — never send an
                        // unmatched release (e.g. after lock cleared leftClickSentToGame).
                        if (leftClickSentToGame) { handler(button, value, pressed); leftClickSentToGame = NO; }
                        else { leftClickSentToGame = NO; }
                    }
                } else {
                    if (!cachedKeyWindow) {
                        UIWindowScene *scene = (UIWindowScene *)[[UIApplication sharedApplication].connectedScenes anyObject];
                        cachedKeyWindow = scene.keyWindow ?: scene.windows.firstObject;
                    }
                    if (cachedKeyWindow) {
                        if (pressed) {
                            if (leftButtonIsPressed) return;
                            leftButtonIsPressed = YES;
                            // Invalidate view cache on every new press — Fortnite UI can
                            // change between presses so stale cache causes wrong touch type.
                            lastCheckedView = nil;
                            lastViewWasUIElement = NO;
                            if (rightButtonIsPressed) { handler(button, value, pressed); leftClickSentToGame = YES; }
                            else { leftClickSentToGame = NO; }
                        } else {
                            if (!leftButtonIsPressed) return;
                            leftButtonIsPressed = NO;
                            // Always send release if we sent a press — even if state changed
                            // mid-hold (build mode toggle, window change). Prevents stuck clicks.
                            if (leftClickSentToGame) { handler(button, value, pressed); leftClickSentToGame = NO; }
                        }
                    } else {
                        if (pressed) { leftButtonIsPressed = YES; leftClickSentToGame = YES; lastCheckedView = nil; lastViewWasUIElement = NO; }
                        else         { leftButtonIsPressed = NO;  if (leftClickSentToGame) { handler(button, value, pressed); } leftClickSentToGame = NO; }
                    }
                }
            } else {
                leftButtonIsPressed = NO; leftClickSentToGame = NO;
            }
        };

    } else if (role == kRight) {
        customHandler = ^(GCControllerButtonInput *button, float value, BOOL pressed) {
            if (isBuildModeEnabled) {
                if (pressed && !rightButtonIsPressed) {
                    if (leftButtonIsPressed && !leftClickSentToGame) {
                        UIApplication *app = [UIApplication sharedApplication];
                        if ([app respondsToSelector:@selector(_cancelAllTouches)])
                            [app performSelector:@selector(_cancelAllTouches)];
                        leftClickSentToGame = YES;
                        // Call the RAW handler directly — leftButtonGameHandler is the
                        // wrapper and would re-enter with stale state, never reaching
                        // the game. leftButtonRawHandler is the game's own handler.
                        if (leftButtonRawHandler && leftButtonInput)
                            leftButtonRawHandler(leftButtonInput, 1.0, YES);
                    }
                } else if (!pressed && rightButtonIsPressed) {
                    // Right click released — if left is still physically held,
                    // keep the GC left click active (don't cancel it).
                    // leftClickSentToGame stays YES so release fires correctly later.
                    // If left was NOT held, nothing to clean up.
                }
            }
            rightButtonIsPressed = pressed;
            if (isMouseLocked) handler(button, value, pressed);
        };

    } else {
        // Middle or aux — figure out this button's code so we can check for remaps.
        int buttonCode = MOUSE_BUTTON_MIDDLE;
        for (GCMouse *mouse in GCMouse.mice) {
            GCMouseInput *mi = mouse.mouseInput;
            if (!mi) continue;
            if (mi.middleButton == self) { buttonCode = MOUSE_BUTTON_MIDDLE; break; }
            NSArray *aux = mi.auxiliaryButtons;
            for (NSInteger i = 0; i < (NSInteger)aux.count; i++) {
                if (aux[i] == self) { buttonCode = (int)(MOUSE_BUTTON_AUX_BASE + i); break; }
            }
        }
        // Wrap Fortnite's handler: suppress it whenever a remap is assigned for this
        // button, so only our valueChangedHandler fires (sending the remapped key).
        int capturedCode = buttonCode;
        GCControllerButtonValueChangedHandler suppressingHandler =
            ^(GCControllerButtonInput *button, float value, BOOL pressed) {
                // Suppress Fortnite's default action if either array has a binding — zero latency pure C
                int idx = capturedCode - MOUSE_BUTTON_MIDDLE;
                if (idx >= 0 && idx < MOUSE_REMAP_COUNT && mouseButtonRemapArray[idx] != 0) return;
                handler(button, value, pressed);
            };
        %orig(suppressingHandler);
        return;
    }

    %orig(customHandler);
}

%end


// Disable pointer "locking" mechanism
%hook IOSViewController

- (BOOL)prefersPointerLocked {
    return isMouseLocked;
}

%end

// Enable 120 FPS on any screen
%hook UIScreen

- (NSInteger)maximumFramesPerSecond {
    return 120;
}

%end

// Trick the game into thinking mouse clicks are touchscreen clicks
%hook UITouch

- (UITouchType)type {
    UITouchType _original = %orig;
    
    // FAST PATH: If not indirect pointer, return immediately
    if (_original != UITouchTypeIndirectPointer) {
        return _original;
    }

    // Suppress touch if this is a lock gesture (Option held while unlocked),
    // BUT only if no left click is already in flight — if it is, we must let
    // the touch complete with the same type it started with to avoid a stuck touch.
    if (isTriggerHeld && !unlockingWhileFiring && !leftButtonIsPressed) {
        return _original;
    }

    // FAST PATH: Mouse unlocked - always convert to direct touch
    if (!isMouseLocked) {
        return UITouchTypeDirect;
    }
    
    // FAST PATH: Build mode disabled OR right-click held - no conversion needed
    if (!isBuildModeEnabled || rightButtonIsPressed) {
        return _original;
    }
    
    // BUILD MODE ONLY: Check if over UI element (only when needed)
    UIView *view = self.view;
    
    // OPTIMIZATION: Cache check for same view (saves ~400ns on repeated touches)
    if (view == lastCheckedView) {
        return lastViewWasUIElement ? UITouchTypeDirect : _original;
    }
    
    // Walk up view hierarchy checking for UI elements
    // Optimized check order: gestureRecognizers (fastest) → UIButton (specific) → UIControl (broad)
    UIView *checkView = view;
    while (checkView != nil) {
        // Check 1: Gesture recognizers (fastest - just array count)
        if ([checkView.gestureRecognizers count] > 0) {
            lastCheckedView = view;
            lastViewWasUIElement = YES;
            return UITouchTypeDirect;
        }
        // Check 2: UIButton (more specific, faster than UIControl)
        if ([checkView isKindOfClass:[UIButton class]]) {
            lastCheckedView = view;
            lastViewWasUIElement = YES;
            return UITouchTypeDirect;
        }
        // Check 3: UIControl (broader check)
        if ([checkView isKindOfClass:[UIControl class]]) {
            lastCheckedView = view;
            lastViewWasUIElement = YES;
            return UITouchTypeDirect;
        }
        checkView = checkView.superview;
    }
    
    // Not a UI element - cache and return
    lastCheckedView = view;
    lastViewWasUIElement = NO;
    return _original;
}

// Override touch location in BUILD mode to use red dot position
- (CGPoint)locationInView:(UIView *)view {
    CGPoint originalLocation = %orig;
    
    // FAST PATH: Early exit if conditions aren't met
    if (!isBuildModeEnabled || !isMouseLocked || rightButtonIsPressed) {
        return originalLocation;
    }
    
    // BUILD MODE ONLY: Check if this touch is over a UI element
    UIView *touchView = self.view;
    
    // OPTIMIZATION: Use cached result if same view (saves ~400ns)
    BOOL isUIElement = NO;
    if (touchView == lastCheckedView) {
        isUIElement = lastViewWasUIElement;
    } else {
        // Walk up view hierarchy with optimized check order
        UIView *checkView = touchView;
        while (checkView != nil) {
            if ([checkView.gestureRecognizers count] > 0 ||
                [checkView isKindOfClass:[UIButton class]] ||
                [checkView isKindOfClass:[UIControl class]]) {
                isUIElement = YES;
                break;
            }
            checkView = checkView.superview;
        }
        // Cache result
        lastCheckedView = touchView;
        lastViewWasUIElement = isUIElement;
    }
    
    if (isUIElement) {
        // Over UI - use red dot position
        if (!view) {
            return redDotTargetPosition;
        }
        
        // Use cached keyWindow — avoids connectedScenes alloc per touch event
        if (!cachedKeyWindow) {
            UIWindowScene *scene = (UIWindowScene *)[[UIApplication sharedApplication].connectedScenes anyObject];
            cachedKeyWindow = scene.keyWindow ?: scene.windows.firstObject;
        }
        if (cachedKeyWindow) {
            return [view convertPoint:redDotTargetPosition fromView:cachedKeyWindow];
        }
        return redDotTargetPosition;
    }
    
    return originalLocation;
}

- (CGPoint)previousLocationInView:(UIView *)view {
    CGPoint originalLocation = %orig;
    
    // FAST PATH: Early exit if conditions aren't met
    if (!isBuildModeEnabled || !isMouseLocked || rightButtonIsPressed) {
        return originalLocation;
    }
    
    // BUILD MODE ONLY: Check if this touch is over a UI element
    UIView *touchView = self.view;
    
    // OPTIMIZATION: Use cached result (same view means same result)
    BOOL isUIElement = (touchView == lastCheckedView) ? lastViewWasUIElement : NO;
    
    if (!isUIElement) {
        // Need to check - walk hierarchy
        UIView *checkView = touchView;
        while (checkView != nil) {
            if ([checkView.gestureRecognizers count] > 0 ||
                [checkView isKindOfClass:[UIButton class]] ||
                [checkView isKindOfClass:[UIControl class]]) {
                isUIElement = YES;
                break;
            }
            checkView = checkView.superview;
        }
    }
    
    if (isUIElement) {
        // Over UI - use red dot position
        if (!view) {
            return redDotTargetPosition;
        }
        
        // Use cached keyWindow — avoids connectedScenes alloc per touch event
        if (!cachedKeyWindow) {
            UIWindowScene *scene = (UIWindowScene *)[[UIApplication sharedApplication].connectedScenes anyObject];
            cachedKeyWindow = scene.keyWindow ?: scene.windows.firstObject;
        }
        if (cachedKeyWindow) {
            return [view convertPoint:redDotTargetPosition fromView:cachedKeyWindow];
        }
        return redDotTargetPosition;
    }
    
    return originalLocation;
}

%end
