#import "ServerJoinDiagnostics.h"

#ifndef FNM_SERVER_JOIN_DIAGNOSTICS
#define FNM_SERVER_JOIN_DIAGNOSTICS 0
#endif

#if FNM_SERVER_JOIN_DIAGNOSTICS

#import "../lib/fishhook.h"
#import <Foundation/Foundation.h>
#import <arpa/inet.h>
#import <ctype.h>
#import <dispatch/dispatch.h>
#import <errno.h>
#import <execinfo.h>
#import <fcntl.h>
#import <limits.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <netinet/in.h>
#import <objc/runtime.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdbool.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import <sys/mman.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/types.h>
#import <time.h>
#import <unistd.h>

#ifndef FNM_SERVER_JOIN_FUNCTION_PROBES
#define FNM_SERVER_JOIN_FUNCTION_PROBES 0
#endif

extern void MSHookFunction(void *symbol, void *replace, void **result)
    __attribute__((weak_import));

typedef struct {
    const char *label;
    uint64_t imageOffset;
} FnOffsetCandidate;

typedef struct {
    const char *label;
    uint64_t imageOffset;
    const char *source;
} FnDataProbe;

static const FnOffsetCandidate kMainCandidates[] = {
    {"FName length guard A", 0x006e89a4},
    {"FName length guard B", 0x006e8b0c},
    {"FUObjectHashTables compaction", 0x007b8e80},
    {"UChannel::CleanUp close ch0", 0x00c97344},
    {"UChannel::ReceivedSequencedBunch close", 0x00c975a0},
    {"PacketHandler processing", 0x0d70a10},
    {"UChannel::Close send close bunch", 0x034f2eec},
    {"UChannel::SendBunch candidate", 0x034f3554},
    {"UControlChannel::ReceivedBunch close reason caller", 0x034f4270},
    {"BroadcastNetworkFailure caller net driver", 0x0360bd0c},
    {"BroadcastNetworkFailure caller version mismatch", 0x036641cc},
    {"Stateless Handshake / NetDriver", 0x03697208},
    {"PendingNetDriver init failure path", 0x036d5470},
    {"UPendingNetGame::SetEncryptionKey", 0x036d6834},
    {"UNetConnection::SendCloseReason", 0x036647f8},
    {"NMT_CloseReason handler", 0x03664d1c},
    {"UWorld::SendChallengeControlMessage", 0x03668a78},
    {"BroadcastNetworkFailure caller close path", 0x03667734},
    {"NetConnection::Close / NMT_Failure", 0x036d5b44},
    {"PlayerController channel close context", 0x038ef8f8},
    {"BroadcastNetworkFailure main", 0x038f4940},
    {"NetworkFailure log path", 0x038f56e0},
    {"Invalid AssetRegistry in pak caller A", 0x1cf3840},
    {"Invalid AssetRegistry in pak logger", 0x1cf3cd8},
    {"Invalid AssetRegistry in pak caller B", 0x1cfba0c},
    {"IoStore container signature error", 0x00801420},
    {"IoStore container signature caller A", 0x008018f4},
    {"IoStore container signature caller B", 0x0080dec0},
    {"AsyncLoading skipped-package reporter", 0x007dc06c},
    {"AsyncLoading failed-read reporter", 0x007dce28},
    {"AsyncLoading failed-read callback registrar", 0x007c9a7c},
    {"AsyncLoading ImportPackages / skipped-package registrar", 0x007cb620},
    {"AsyncLoading skipped-package registrar caller", 0x007cbf14},
    {"AsyncLoading failed-read registrar caller", 0x007c9240},
    {"Pak chunk signature error", 0x02b580a8},
    {"Pak chunk signature caller", 0x02b6a648},
    {"Pak signing mismatch A", 0x02b59a28},
    {"Pak signing mismatch A caller", 0x02b6bcc0},
    {"Pak signing mismatch B", 0x02b6109c},
    {"Pak hash mismatch", 0x02b5ac14},
    {"Pak hash mismatch caller A", 0x0080f79c},
    {"Pak hash mismatch caller B", 0x0081020c},
    {"Pak hash mismatch caller C", 0x00810a48},
    {"Pak hash mismatch caller D", 0x00810f3c},
    {"StaticFindObject/Fast", 0x02b34dfc},
    {"FNameTokenStore::ResolveToken", 0x031ddcfc},
    {"ProcessEventListeners stat", 0x014d6310},
    {"ProcessEventQueue main", 0x06dfa2ec},
    {"ProcessEventQueue get next", 0x06dfa680},
    {"ProcessEventQueue pop current", 0x06dfa884},
    {"JoinSessionImpl candidate A", 0x044b0570},
    {"JoinSessionImpl candidate B", 0x05ce2ff4},
    {"UObjectArray string context", 0x0a4838e4},
};

static const FnOffsetCandidate kEOSCandidates[] = {
    {"EOS_Auth_Login", 0x06fc6bc},
    {"EOS_Connect_Login", 0x06fce1c},
    {"EOS_EResult_ToString", 0x06320b0},
};

typedef struct {
    const char *label;
    uint64_t imageOffset;
    uint64_t windowSize;
} FnKnownStackFrame;

static const FnKnownStackFrame kKnownSocketStackFrames[] = {
    {"socket_path:Destination protocol check", 0x02b4f5dc, 0x200},
    {"socket_path:IpConnection::SendToSocket", 0x042ed290, 0x400},
    {"socket_path:UNetConnection::FlushNet", 0x0366610c, 0x600},
    {"socket_path:UChannel::SendBunch", 0x034f3554, 0x1000},
    {"socket_path:UChannel::Close", 0x034f2eec, 0x300},
    {"socket_path:UControlChannel::ReceivedBunch", 0x034f4270, 0x1000},
    {"socket_path:UNetConnection::Tick", 0x00d734b8, 0xc00},
    {"socket_path:NetDriver::TickFlush", 0x00d7aa44, 0x600},
    {"socket_path:WorldTick", 0x00d38e30, 0x1400},
    {"socket_path:GameEngineTick", 0x00cd2aec, 0x1000},
    {"socket_path:IOSMainThread", 0x0081bd30, 0x800},
};

static const FnDataProbe kMainDataProbes[] = {
    {"StaticFindObject/FUObjectHashTables bss", 0x13aa4af0, "StaticFindObject and FUObjectHashTables"},
    {"GEngine candidate common A", 0x13ce3bb4, "GEngine string xref"},
    {"GEngine candidate common B", 0x13cd9990, "GEngine string xref"},
    {"GEngine candidate common C", 0x13cd8e20, "GEngine string xref"},
    {"GEngine candidate store", 0x13d37c70, "GEngine string xref"},
    {"FName length common", 0x13ce3b3c, "FName length guard"},
    {"FNameTokenStore common", 0x13d29458, "FNameTokenStore::ResolveToken"},
    {"FNameTokenStore data", 0x0f9c9f10, "FNameTokenStore::ResolveToken"},
    {"ProcessEventQueue common", 0x13ce3b78, "ProcessEventQueue stat"},
    {"ProcessEventQueue bss", 0x13be4208, "ProcessEventQueue state"},
    {"ProcessEventQueue data A", 0x11044f78, "ProcessEventQueue state"},
    {"ProcessEventQueue data B", 0x11044f7c, "ProcessEventQueue state"},
    {"Network log/category common", 0x13d2e57c, "network functions"},
    {"ControlChannel close common A", 0x13d2eb18, "UChannel::ReceivedSequencedBunch"},
    {"ControlChannel close common B", 0x13d2e59c, "UChannel::ReceivedSequencedBunch"},
    {"PlayerController channel close common", 0x13d37c60, "PlayerController channel close context"},
    {"UWorld challenge data ptr", 0x13d2e2d8, "UWorld::SendChallengeControlMessage"},
    {"NetConnection close data A", 0x13d2e1b0, "NetConnection::Close"},
    {"NetConnection close data B", 0x13d2e100, "NetConnection::Close"},
    {"NetConnection close data C", 0x13d2e068, "NetConnection::Close"},
    {"NetConnection close data D", 0x13d2e290, "NetConnection::Close"},
    {"BroadcastNetworkFailure bss delegate", 0x13affac0, "BroadcastNetworkFailure"},
    {"BroadcastNetworkFailure common A", 0x13d2eeac, "BroadcastNetworkFailure"},
    {"BroadcastNetworkFailure common B", 0x13d2fbe0, "BroadcastNetworkFailure"},
    {"PendingNetGame data base", 0x13d31ea8, "UPendingNetGame::SetEncryptionKey"},
    {"PendingNetGame qword A", 0x13d31010, "UPendingNetGame::SetEncryptionKey"},
    {"PendingNetGame qword B", 0x13d31100, "UPendingNetGame::SetEncryptionKey"},
    {"StatelessHandshake data A", 0x13ce3a18, "Stateless Handshake"},
    {"StatelessHandshake byte flag", 0x13d31fd8, "Stateless Handshake"},
    {"NetConnection bss base", 0x13aeced0, "NetConnection candidate"},
    {"NetConnection bss qword", 0x13aed390, "NetConnection candidate"},
    {"NetConnection bss array", 0x13aed238, "NetConnection candidate"},
};

static const uint64_t kBroadcastNetworkFailureDelegateOffset = 0x13affac0;
static const uint64_t kBroadcastProbeWindowStartOffset = 0x13aff800;
#define kBroadcastProbeWindowQwordCount 256

static NSLock *gFnDiagLock;
static NSMutableArray<NSString *> *gFnDiagRing;
static NSMutableDictionary<NSNumber *, NSString *> *gFnSocketPeers;
static NSMutableDictionary<NSNumber *, NSString *> *gFnFilePaths;
static NSString *gFnLatestEOSResult;
static NSString *gFnLatestSocketEvent;
static int gFnLatestSocketErrno;
static volatile int gFnDiagInstalled;
static int gFnObjCRuntimeDumpCount;
static BOOL gFnServerSnapshotDone;
static BOOL gFnPostKickSnapshotDone;
static uint64_t gFnJoinAttempt;
static uint64_t gFnSocketPayloadSeq;
static volatile int gFnBroadcastProbeSamplerActive;
static volatile int gFnPackageMemoryScanStarted;
static dispatch_source_t gFnBroadcastProbeTimer;
static uint64_t gFnBroadcastProbeLastValue64 = UINT64_MAX;
static uint32_t gFnBroadcastProbeLastValue32 = UINT32_MAX;
static uint64_t gFnBroadcastProbeWindowLast[kBroadcastProbeWindowQwordCount];
static __thread int gFnInWriteHook;

static int (*orig_connect_fn)(int, const struct sockaddr *, socklen_t);
static ssize_t (*orig_send_fn)(int, const void *, size_t, int);
static ssize_t (*orig_sendto_fn)(int, const void *, size_t, int,
                                 const struct sockaddr *, socklen_t);
static ssize_t (*orig_recv_fn)(int, void *, size_t, int);
static ssize_t (*orig_recvfrom_fn)(int, void *, size_t, int,
                                   struct sockaddr *, socklen_t *);
static int (*orig_open_fn)(const char *, int, ...);
static int (*orig_openat_fn)(int, const char *, int, ...);
static int (*orig_stat_fn)(const char *, struct stat *);
static int (*orig_lstat_fn)(const char *, struct stat *);
static int (*orig_access_fn)(const char *, int);
static int (*orig_rename_fn)(const char *, const char *);
static int (*orig_unlink_fn)(const char *);
static void *(*orig_mmap_fn)(void *, size_t, int, int, int, off_t);
static ssize_t (*orig_write_fn)(int, const void *, size_t);

typedef void (*FnEOSLoginFn)(void *, const void *, void *, const void *);
typedef const char *(*FnEOSToStringFn)(int32_t);

static FnEOSLoginFn orig_EOS_Auth_Login_fn;
static FnEOSLoginFn orig_EOS_Connect_Login_fn;
static FnEOSToStringFn orig_EOS_EResult_ToString_fn;

typedef uintptr_t (*FnProbeFn)(uintptr_t, uintptr_t, uintptr_t, uintptr_t,
                               uintptr_t, uintptr_t, uintptr_t, uintptr_t);

static FnProbeFn orig_probe_UControlChannel_ReceivedBunch;
static FnProbeFn orig_probe_NMT_CloseReason;
static FnProbeFn orig_probe_UNetConnection_SendCloseReason;
static FnProbeFn orig_probe_UEngine_BroadcastNetworkFailure;
static FnProbeFn orig_probe_BackgroundHttp_DownloadComplete;
static FnProbeFn orig_probe_UChannel_SendBunch;
static FnProbeFn orig_probe_AsyncLoading_SkippedPackageReporter;
static FnProbeFn orig_probe_AsyncLoading_FailedReadReporter;
static FnProbeFn orig_probe_AsyncLoading_ImportPackagesRegistrar;
static FnProbeFn orig_probe_AsyncLoading_ImportPackagesCaller;
static FnProbeFn orig_probe_AsyncLoading_FailedReadRegistrar;
static __thread int gFnFunctionProbeDepth;

static void FnDiagInitState(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gFnDiagLock = [[NSLock alloc] init];
        gFnDiagRing = [[NSMutableArray alloc] initWithCapacity:200];
        gFnSocketPeers = [[NSMutableDictionary alloc] init];
        gFnFilePaths = [[NSMutableDictionary alloc] init];
    });
}

static NSString *FnDocumentsDirectory(void) {
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *documents = paths.firstObject;
    if (documents.length > 0) {
        return documents;
    }
    return NSTemporaryDirectory();
}

static NSString *FnDiagLogPath(void) {
    static NSString *path;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        path = [FnDocumentsDirectory()
            stringByAppendingPathComponent:@"FnMacTweak-server-join.log"];
    });
    return path;
}

static NSString *FnFortniteLogPath(void) {
    static NSString *path;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        path = [FnDocumentsDirectory() stringByAppendingPathComponent:
            @"FortniteGame/Saved/Logs/FortniteGame.log"];
    });
    return path;
}

static NSString *FnTimestamp(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);

    struct tm localTime;
    localtime_r(&ts.tv_sec, &localTime);

    char buffer[64];
    strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%S", &localTime);
    return [NSString stringWithFormat:@"%s.%03ld", buffer, ts.tv_nsec / 1000000];
}

static void FnDiagWriteLine(NSString *line, BOOL storeInRing) {
    FnDiagInitState();
    NSString *fullLine = [NSString stringWithFormat:@"%@ %@", FnTimestamp(), line];

    if (storeInRing) {
        [gFnDiagLock lock];
        [gFnDiagRing addObject:fullLine];
        while (gFnDiagRing.count > 200) {
            [gFnDiagRing removeObjectAtIndex:0];
        }
        [gFnDiagLock unlock];
    }

    NSData *data = [[fullLine stringByAppendingString:@"\n"]
        dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) {
        return;
    }

    const char *path = [FnDiagLogPath() fileSystemRepresentation];
    int fd = open(path, O_CREAT | O_APPEND | O_WRONLY, 0644);
    if (fd < 0) {
        return;
    }
    const uint8_t *bytes = data.bytes;
    size_t remaining = data.length;
    while (remaining > 0) {
        ssize_t written = orig_write_fn
            ? orig_write_fn(fd, bytes, remaining)
            : write(fd, bytes, remaining);
        if (written <= 0) {
            break;
        }
        bytes += written;
        remaining -= (size_t)written;
    }
    close(fd);
}

static void FnDiagLog(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));

static void FnDiagLog(const char *fmt, ...) {
    char buffer[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, ap);
    va_end(ap);
    FnDiagWriteLine([NSString stringWithUTF8String:buffer] ?: @"<format error>",
                    YES);
}

static NSArray<NSString *> *FnCopyDiagRing(void) {
    FnDiagInitState();
    [gFnDiagLock lock];
    NSArray<NSString *> *copy = [gFnDiagRing copy];
    [gFnDiagLock unlock];
    return copy;
}

static BOOL FnCStringContainsAnyCase(const char *text, const char **terms) {
    if (!text || !terms) {
        return NO;
    }
    for (NSUInteger index = 0; terms[index]; index++) {
        if (strcasestr(text, terms[index])) {
            return YES;
        }
    }
    return NO;
}

static BOOL FnShouldDumpServerJoinClass(Class cls) {
    const char *name = class_getName(cls);
    static const char *terms[] = {
        "Beacon",
        "Content",
        "InstallBundle",
        "Pak",
        "Net",
        "Channel",
        "Download",
        "Background",
        "Http",
        "HTTP",
        NULL,
    };
    return FnCStringContainsAnyCase(name, terms);
}

static BOOL FnShouldHighlightServerJoinSelector(const char *name) {
    static const char *terms[] = {
        "beacon",
        "content",
        "bundle",
        "pak",
        "net",
        "channel",
        "ready",
        "join",
        "request",
        "response",
        "complete",
        "status",
        "result",
        "error",
        "download",
        "path",
        "url",
        NULL,
    };
    return FnCStringContainsAnyCase(name, terms);
}

static void FnDumpObjCRuntimeServerJoinClasses(NSString *phase) {
    if (gFnObjCRuntimeDumpCount >= 2) {
        return;
    }
    gFnObjCRuntimeDumpCount++;

    int classCount = objc_getClassList(NULL, 0);
    if (classCount <= 0) {
        FnDiagLog("objc_runtime_dump phase=%s skipped reason=no_classes",
                  phase.UTF8String);
        return;
    }

    Class *classes = (Class *)calloc((size_t)classCount, sizeof(Class));
    if (!classes) {
        FnDiagLog("objc_runtime_dump phase=%s skipped reason=calloc_failed",
                  phase.UTF8String);
        return;
    }

    classCount = objc_getClassList(classes, classCount);
    FnDiagLog("objc_runtime_dump phase=%s begin classCount=%d",
              phase.UTF8String,
              classCount);

    int dumped = 0;
    for (int index = 0; index < classCount && dumped < 140; index++) {
        Class cls = classes[index];
        if (!FnShouldDumpServerJoinClass(cls)) {
            continue;
        }

        unsigned int methodCount = 0;
        Method *methods = class_copyMethodList(cls, &methodCount);
        NSMutableArray<NSString *> *interesting = [NSMutableArray array];
        NSMutableArray<NSString *> *allFirst = [NSMutableArray array];
        for (unsigned int methodIndex = 0; methods && methodIndex < methodCount;
             methodIndex++) {
            SEL selector = method_getName(methods[methodIndex]);
            const char *selectorName = sel_getName(selector);
            const char *types = method_getTypeEncoding(methods[methodIndex]);
            NSString *entry = [NSString stringWithFormat:@"%s|%s",
                                                         selectorName ?: "<nil>",
                                                         types ?: "<nil>"];
            if (FnShouldHighlightServerJoinSelector(selectorName) &&
                interesting.count < 80) {
                [interesting addObject:entry];
            }
            if (allFirst.count < 80) {
                [allFirst addObject:entry];
            }
        }

        unsigned int ivarCount = 0;
        Ivar *ivars = class_copyIvarList(cls, &ivarCount);
        NSMutableArray<NSString *> *ivarFirst = [NSMutableArray array];
        for (unsigned int ivarIndex = 0; ivars && ivarIndex < ivarCount &&
             ivarFirst.count < 60; ivarIndex++) {
            const char *ivarName = ivar_getName(ivars[ivarIndex]);
            const char *ivarType = ivar_getTypeEncoding(ivars[ivarIndex]);
            [ivarFirst addObject:[NSString stringWithFormat:@"%s|%s",
                                                            ivarName ?: "<nil>",
                                                            ivarType ?: "<nil>"]];
        }

        FnDiagLog("objc_runtime_dump phase=%s class=%s super=%s methods=%u interesting=[%s] all_first=[%s] ivars=[%s]",
                  phase.UTF8String,
                  class_getName(cls) ?: "<nil>",
                  class_getSuperclass(cls) ? class_getName(class_getSuperclass(cls)) : "<nil>",
                  methodCount,
                  [interesting componentsJoinedByString:@"; "].UTF8String,
                  [allFirst componentsJoinedByString:@"; "].UTF8String,
                  [ivarFirst componentsJoinedByString:@"; "].UTF8String);

        if (methods) {
            free(methods);
        }
        if (ivars) {
            free(ivars);
        }
        dumped++;
    }

    free(classes);
    FnDiagLog("objc_runtime_dump phase=%s end dumpedClasses=%d",
              phase.UTF8String,
              dumped);
}

static NSString *FnUUIDForHeader(const struct mach_header *header) {
    if (!header || header->magic != MH_MAGIC_64) {
        return @"unknown";
    }

    const struct mach_header_64 *header64 = (const struct mach_header_64 *)header;
    const uint8_t *cursor = (const uint8_t *)(header64 + 1);
    for (uint32_t index = 0; index < header64->ncmds; index++) {
        const struct load_command *command = (const struct load_command *)cursor;
        if (command->cmd == LC_UUID) {
            const struct uuid_command *uuidCommand =
                (const struct uuid_command *)cursor;
            NSUUID *uuid = [[NSUUID alloc] initWithUUIDBytes:uuidCommand->uuid];
            return uuid.UUIDString ?: @"unknown";
        }
        cursor += command->cmdsize;
    }
    return @"unknown";
}

static const struct mach_header *FnFindImage(const char *needle,
                                             intptr_t *outSlide,
                                             const char **outName) {
    uint32_t count = _dyld_image_count();
    for (uint32_t index = 0; index < count; index++) {
        const char *name = _dyld_get_image_name(index);
        if (name && strstr(name, needle)) {
            if (outSlide) {
                *outSlide = _dyld_get_image_vmaddr_slide(index);
            }
            if (outName) {
                *outName = name;
            }
            return _dyld_get_image_header(index);
        }
    }
    return NULL;
}

static void FnDiagLogRuntimeAddresses(void) {
    const struct mach_header *mainHeader = _dyld_get_image_header(0);
    intptr_t mainSlide = _dyld_get_image_vmaddr_slide(0);
    FnDiagLog("runtime main_header=%p main_slide=0x%llx uuid=%s",
              mainHeader,
              (unsigned long long)mainSlide,
              [FnUUIDForHeader(mainHeader) UTF8String]);

    uintptr_t mainBase = (uintptr_t)mainHeader;
    for (size_t i = 0; i < sizeof(kMainCandidates) / sizeof(kMainCandidates[0]); i++) {
        uintptr_t runtime = mainBase + (uintptr_t)kMainCandidates[i].imageOffset;
        FnDiagLog("runtime candidate image=main label=\"%s\" offset=0x%llx address=%p",
                  kMainCandidates[i].label,
                  (unsigned long long)kMainCandidates[i].imageOffset,
                  (void *)runtime);
    }

    intptr_t eosSlide = 0;
    const char *eosName = NULL;
    const struct mach_header *eosHeader = FnFindImage("EOSSDK.framework/EOSSDK",
                                                      &eosSlide,
                                                      &eosName);
    FnDiagLog("runtime eossdk_header=%p eossdk_slide=0x%llx uuid=%s path=%s",
              eosHeader,
              (unsigned long long)eosSlide,
              [FnUUIDForHeader(eosHeader) UTF8String],
              eosName ?: "<not loaded>");
    if (eosHeader) {
        uintptr_t eosBase = (uintptr_t)eosHeader;
        for (size_t i = 0; i < sizeof(kEOSCandidates) / sizeof(kEOSCandidates[0]); i++) {
            uintptr_t runtime = eosBase + (uintptr_t)kEOSCandidates[i].imageOffset;
            FnDiagLog("runtime candidate image=EOSSDK label=\"%s\" offset=0x%llx address=%p",
                      kEOSCandidates[i].label,
                      (unsigned long long)kEOSCandidates[i].imageOffset,
                      (void *)runtime);
        }
    }
}

static void FnDiagLogDyldInventory(void) {
    uint32_t count = _dyld_image_count();
    FnDiagLog("dyld inventory begin count=%u", count);
    for (uint32_t index = 0; index < count; index++) {
        const struct mach_header *header = _dyld_get_image_header(index);
        intptr_t slide = _dyld_get_image_vmaddr_slide(index);
        const char *name = _dyld_get_image_name(index);
        FnDiagLog("dyld image index=%u header=%p slide=0x%llx uuid=%s path=%s",
                  index,
                  header,
                  (unsigned long long)slide,
                  [FnUUIDForHeader(header) UTF8String],
                  name ?: "<null>");
    }
    FnDiagLog("dyld inventory end");
}

static NSString *FnImageNameForAddress(uintptr_t address) {
    uint32_t count = _dyld_image_count();
    for (uint32_t index = 0; index < count; index++) {
        const struct mach_header *header = _dyld_get_image_header(index);
        if (!header || header->magic != MH_MAGIC_64) {
            continue;
        }

        intptr_t slide = _dyld_get_image_vmaddr_slide(index);
        const struct mach_header_64 *header64 =
            (const struct mach_header_64 *)header;
        const uint8_t *cursor = (const uint8_t *)(header64 + 1);
        for (uint32_t commandIndex = 0; commandIndex < header64->ncmds; commandIndex++) {
            const struct load_command *command =
                (const struct load_command *)cursor;
            if (command->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *segment =
                    (const struct segment_command_64 *)cursor;
                uintptr_t start = (uintptr_t)(segment->vmaddr + slide);
                uintptr_t end = start + (uintptr_t)segment->vmsize;
                if (address >= start && address < end) {
                    const char *name = _dyld_get_image_name(index);
                    NSString *path = name ? [NSString stringWithUTF8String:name] : @"<unknown>";
                    return [NSString stringWithFormat:@"%@:%s", path.lastPathComponent, segment->segname];
                }
            }
            cursor += command->cmdsize;
        }
    }
    return @"<non-image-or-heap>";
}

static BOOL FnSafeCopyMemory(uintptr_t address, void *outBuffer, size_t size) {
    if (!address || !outBuffer || size == 0) {
        return NO;
    }

    vm_size_t copied = 0;
    kern_return_t result =
        vm_read_overwrite(mach_task_self(),
                          (vm_address_t)address,
                          (vm_size_t)size,
                          (vm_address_t)outBuffer,
                          &copied);
    return result == KERN_SUCCESS && copied == size;
}

static NSString *FnHexForMemory(uintptr_t address, size_t size)
    __attribute__((unused));
static NSString *FnHexForMemory(uintptr_t address, size_t size) {
    if (size == 0 || size > 64) {
        size = MIN(size, 64);
    }
    uint8_t bytes[64] = {0};
    if (!FnSafeCopyMemory(address, bytes, size)) {
        return @"<unreadable>";
    }

    NSMutableString *hex = [NSMutableString stringWithCapacity:size * 2];
    for (size_t index = 0; index < size; index++) {
        [hex appendFormat:@"%02x", bytes[index]];
    }
    return hex;
}

static NSString *FnSanitizePreviewString(NSString *value);
static BOOL FnIsPrintableASCII(uint8_t value);

static NSString *FnHexForBytes(const uint8_t *bytes, size_t size) {
    if (!bytes || size == 0) {
        return @"";
    }
    NSMutableString *hex = [NSMutableString stringWithCapacity:size * 2];
    for (size_t index = 0; index < size; index++) {
        [hex appendFormat:@"%02x", bytes[index]];
    }
    return hex;
}

static NSString *FnASCIIForBytes(const uint8_t *bytes, size_t size) {
    if (!bytes || size == 0) {
        return @"";
    }
    NSMutableString *text = [NSMutableString stringWithCapacity:size];
    for (size_t index = 0; index < size; index++) {
        uint8_t value = bytes[index];
        [text appendFormat:@"%c", FnIsPrintableASCII(value) ? value : '.'];
    }
    return FnSanitizePreviewString(text) ?: @"";
}

static NSString *FnSanitizePreviewString(NSString *value) {
    if (value.length == 0) {
        return nil;
    }

    NSString *limited = value.length > 96
        ? [[value substringToIndex:96] stringByAppendingString:@"..."]
        : value;
    NSMutableString *sanitized = [limited mutableCopy];
    [sanitized replaceOccurrencesOfString:@"\n"
                               withString:@"\\n"
                                  options:0
                                    range:NSMakeRange(0, sanitized.length)];
    [sanitized replaceOccurrencesOfString:@"\r"
                               withString:@"\\r"
                                  options:0
                                    range:NSMakeRange(0, sanitized.length)];
    [sanitized replaceOccurrencesOfString:@"\t"
                               withString:@"\\t"
                                  options:0
                                    range:NSMakeRange(0, sanitized.length)];
    [sanitized replaceOccurrencesOfString:@"\""
                               withString:@"\\\""
                                  options:0
                                    range:NSMakeRange(0, sanitized.length)];
    return sanitized;
}

static BOOL FnIsPrintableASCII(uint8_t value) {
    return value >= 0x20 && value <= 0x7e;
}

static NSString *FnPreviewCString(uintptr_t address) {
    uint8_t bytes[80] = {0};
    if (!FnSafeCopyMemory(address, bytes, sizeof(bytes))) {
        return nil;
    }

    size_t length = 0;
    while (length < sizeof(bytes) && bytes[length] != 0) {
        if (!FnIsPrintableASCII(bytes[length])) {
            return nil;
        }
        length++;
    }
    if (length < 3 || length == sizeof(bytes)) {
        return nil;
    }

    NSString *text = [[NSString alloc] initWithBytes:bytes
                                             length:length
                                           encoding:NSUTF8StringEncoding];
    return FnSanitizePreviewString(text);
}

static NSString *FnPreviewUTF16String(uintptr_t address, size_t maxChars) {
    unichar chars[64] = {0};
    size_t limit = MIN(maxChars, sizeof(chars) / sizeof(chars[0]));
    if (limit == 0 ||
        !FnSafeCopyMemory(address, chars, limit * sizeof(chars[0]))) {
        return nil;
    }

    size_t length = 0;
    while (length < limit && chars[length] != 0) {
        if (chars[length] < 0x20 || chars[length] > 0x7e) {
            return nil;
        }
        length++;
    }
    if (length < 3 || length == limit) {
        return nil;
    }

    NSString *text = [NSString stringWithCharacters:chars length:length];
    return FnSanitizePreviewString(text);
}

typedef struct {
    uintptr_t data;
    int32_t count;
    int32_t max;
} FnMaybeFString;

static NSString *FnPreviewFString(uintptr_t address) {
    FnMaybeFString header = {0};
    if (!FnSafeCopyMemory(address, &header, sizeof(header))) {
        return nil;
    }
    if (!header.data ||
        header.count <= 0 ||
        header.count > 256 ||
        header.max < header.count ||
        header.max > 4096) {
        return nil;
    }

    NSString *utf16 = FnPreviewUTF16String(header.data,
                                          (size_t)MIN(header.count, 64));
    if (utf16.length > 0) {
        return [NSString stringWithFormat:@"fstring16=\"%@\"", utf16];
    }

    NSString *cstr = FnPreviewCString(header.data);
    if (cstr.length > 0) {
        return [NSString stringWithFormat:@"fstring8=\"%@\"", cstr];
    }

    return nil;
}

static NSString *FnProbeArgumentPreview(uintptr_t value) {
    NSMutableArray<NSString *> *parts = [[NSMutableArray alloc] init];
    [parts addObject:[NSString stringWithFormat:@"ptr=0x%llx",
                                                (unsigned long long)value]];
    [parts addObject:[NSString stringWithFormat:@"region=%@",
                                                FnImageNameForAddress(value)]];

    NSString *fstring = FnPreviewFString(value);
    if (fstring.length > 0) {
        [parts addObject:fstring];
    }

    NSString *cstr = FnPreviewCString(value);
    if (cstr.length > 0) {
        [parts addObject:[NSString stringWithFormat:@"cstr=\"%@\"", cstr]];
    }

    NSString *u16 = FnPreviewUTF16String(value, 64);
    if (u16.length > 0) {
        [parts addObject:[NSString stringWithFormat:@"u16=\"%@\"", u16]];
    }

    return [parts componentsJoinedByString:@" "];
}

typedef struct {
    const char *label;
    uint64_t value;
    uint8_t littleEndian[8];
    uint8_t bigEndian[8];
} FnPackageIdNeedle;

static void FnWritePackageNeedleBytes(FnPackageIdNeedle *needle) {
    if (!needle) {
        return;
    }
    for (size_t index = 0; index < 8; index++) {
        needle->littleEndian[index] =
            (uint8_t)((needle->value >> (index * 8)) & 0xff);
        needle->bigEndian[7 - index] = needle->littleEndian[index];
    }
}

static void FnLogPackageMemoryHit(const FnPackageIdNeedle *needle,
                                  const char *byteOrder,
                                  uintptr_t hitAddress,
                                  const uint8_t *window,
                                  size_t windowSize,
                                  size_t hitOffsetInWindow) {
    NSString *region = FnImageNameForAddress(hitAddress);
    NSString *hex = FnHexForBytes(window, windowSize);
    NSString *ascii = FnASCIIForBytes(window, windowSize);
    FnDiagLog("package_memory_hit id=%s order=%s address=%p region=%s window_start_delta=-%zu hit_delta=%zu hex=%s ascii=\"%s\"",
              needle->label,
              byteOrder,
              (void *)hitAddress,
              region.UTF8String,
              hitOffsetInWindow,
              hitOffsetInWindow,
              hex.UTF8String,
              ascii.UTF8String);

    for (NSInteger rel = -32; rel <= 48; rel += 8) {
        if ((NSInteger)hitOffsetInWindow + rel < 0 ||
            (size_t)((NSInteger)hitOffsetInWindow + rel + 8) > windowSize) {
            continue;
        }
        uintptr_t slotAddress = hitAddress + (uintptr_t)rel;
        uint64_t qword = 0;
        memcpy(&qword, window + hitOffsetInWindow + rel, sizeof(qword));
        NSString *preview = FnProbeArgumentPreview((uintptr_t)qword);
        FnDiagLog("package_memory_neighbor id=%s address=%p rel=%ld qword=0x%016llx preview=%s",
                  needle->label,
                  (void *)slotAddress,
                  (long)rel,
                  (unsigned long long)qword,
                  preview.UTF8String);
    }
}

static void FnScanBufferForPackageNeedle(const FnPackageIdNeedle *needle,
                                         const uint8_t *bytes,
                                         size_t size,
                                         uintptr_t regionStart,
                                         const char *byteOrder,
                                         const uint8_t pattern[8],
                                         int *hitCount,
                                         int maxHits) {
    if (!needle || !bytes || size < 8 || !hitCount || *hitCount >= maxHits) {
        return;
    }

    for (size_t index = 0; index + 8 <= size && *hitCount < maxHits; index++) {
        if (memcmp(bytes + index, pattern, 8) != 0) {
            continue;
        }
        size_t windowStart = index > 96 ? index - 96 : 0;
        size_t windowEnd = MIN(size, index + 8 + 160);
        FnLogPackageMemoryHit(needle,
                              byteOrder,
                              regionStart + index,
                              bytes + windowStart,
                              windowEnd - windowStart,
                              index - windowStart);
        (*hitCount)++;
    }
}

static BOOL FnShouldScanMappedPackagePath(NSString *path) {
    if (path.length == 0) {
        return NO;
    }
    NSString *lower = [path lowercaseString];
    if (!([lower containsString:@".ucas"] ||
          [lower containsString:@".utoc"] ||
          [lower containsString:@".uondemandtoc"] ||
          [lower containsString:@".umeta"])) {
        return NO;
    }
    if ([lower containsString:@".utoc"] ||
        [lower containsString:@".uondemandtoc"]) {
        return YES;
    }
    return [lower containsString:@"pakchunk30-iosclient"] ||
           [lower containsString:@"pakchunk13-iosclient"] ||
           [lower containsString:@"global.umeta"];
}

static void FnLogMappedPackageHit(const FnPackageIdNeedle *needle,
                                  const char *byteOrder,
                                  NSString *path,
                                  off_t fileOffset,
                                  uintptr_t hitAddress,
                                  const uint8_t *window,
                                  size_t windowSize,
                                  size_t hitOffsetInWindow) {
    NSString *hex = FnHexForBytes(window, windowSize);
    NSString *ascii = FnASCIIForBytes(window, windowSize);
    off_t hitFileOffset = fileOffset + (off_t)hitOffsetInWindow;
    FnDiagLog("mmap_package_hit id=%s order=%s file_offset=%lld address=%p path=\"%s\" window_start_delta=-%zu hit_delta=%zu hex=%s ascii=\"%s\"",
              needle->label,
              byteOrder,
              (long long)hitFileOffset,
              (void *)hitAddress,
              path.UTF8String ?: "<unknown>",
              hitOffsetInWindow,
              hitOffsetInWindow,
              hex.UTF8String,
              ascii.UTF8String);
}

static void FnScanMappedPackageForNeedle(const FnPackageIdNeedle *needle,
                                         const uint8_t *bytes,
                                         size_t size,
                                         uintptr_t mappedStart,
                                         off_t fileOffset,
                                         NSString *path,
                                         const char *byteOrder,
                                         const uint8_t pattern[8],
                                         int *hitCount,
                                         int maxHits) {
    if (!needle || !bytes || size < 8 || !hitCount || *hitCount >= maxHits) {
        return;
    }

    for (size_t index = 0; index + 8 <= size && *hitCount < maxHits; index++) {
        if (memcmp(bytes + index, pattern, 8) != 0) {
            continue;
        }
        size_t windowStart = index > 96 ? index - 96 : 0;
        size_t windowEnd = MIN(size, index + 8 + 160);
        FnLogMappedPackageHit(needle,
                              byteOrder,
                              path,
                              fileOffset + (off_t)windowStart,
                              mappedStart + index,
                              bytes + windowStart,
                              windowEnd - windowStart,
                              index - windowStart);
        (*hitCount)++;
    }
}

static void FnScanMappedPackageForPackageIds(void *mapped,
                                             size_t len,
                                             int prot,
                                             NSString *path,
                                             off_t offset) {
    if (mapped == MAP_FAILED ||
        !mapped ||
        len < 8 ||
        !(prot & PROT_READ) ||
        !FnShouldScanMappedPackagePath(path)) {
        return;
    }

    const size_t maxMappedScanBytes = 256ULL * 1024ULL * 1024ULL;
    size_t scanSize = MIN(len, maxMappedScanBytes);
    FnPackageIdNeedle needles[] = {
        {"7E28834A4FFA6658", 0x7E28834A4FFA6658ULL, {0}, {0}},
        {"EDCF033E3E527418", 0xEDCF033E3E527418ULL, {0}, {0}},
        {"26EFC9FE072D05C", 0x26EFC9FE072D05CULL, {0}, {0}},
    };
    for (size_t index = 0; index < sizeof(needles) / sizeof(needles[0]); index++) {
        FnWritePackageNeedleBytes(&needles[index]);
    }

    int hits[sizeof(needles) / sizeof(needles[0])] = {0};
    const int maxHitsPerNeedle = 12;
    const uint8_t *bytes = (const uint8_t *)mapped;
    for (size_t index = 0; index < sizeof(needles) / sizeof(needles[0]); index++) {
        FnScanMappedPackageForNeedle(&needles[index],
                                     bytes,
                                     scanSize,
                                     (uintptr_t)mapped,
                                     offset,
                                     path,
                                     "le",
                                     needles[index].littleEndian,
                                     &hits[index],
                                     maxHitsPerNeedle);
        FnScanMappedPackageForNeedle(&needles[index],
                                     bytes,
                                     scanSize,
                                     (uintptr_t)mapped,
                                     offset,
                                     path,
                                     "be",
                                     needles[index].bigEndian,
                                     &hits[index],
                                     maxHitsPerNeedle);
    }

    if (hits[0] || hits[1] || hits[2]) {
        FnDiagLog("mmap_package_scan path=\"%s\" offset=%lld len=%zu scanned=%zu hits_7e=%d hits_ed=%d hits_26=%d",
                  path.UTF8String ?: "<unknown>",
                  (long long)offset,
                  len,
                  scanSize,
                  hits[0],
                  hits[1],
                  hits[2]);
    }
}

static void FnScanMemoryForPackageIds(void) {
    FnPackageIdNeedle needles[] = {
        {"7E28834A4FFA6658", 0x7E28834A4FFA6658ULL, {0}, {0}},
        {"EDCF033E3E527418", 0xEDCF033E3E527418ULL, {0}, {0}},
        {"26EFC9FE072D05C", 0x26EFC9FE072D05CULL, {0}, {0}},
    };
    for (size_t index = 0; index < sizeof(needles) / sizeof(needles[0]); index++) {
        FnWritePackageNeedleBytes(&needles[index]);
    }

    FnDiagLog("package_memory_scan begin");
    mach_port_t task = mach_task_self();
    vm_address_t address = 1;
    uint32_t depth = 0;
    uintptr_t stackMarker = (uintptr_t)&task;
    uint64_t scannedBytes = 0;
    uint32_t visitedRegions = 0;
    uint32_t scannedRegions = 0;
    int hits[sizeof(needles) / sizeof(needles[0])] = {0};
    const int maxHitsPerNeedle = 24;
    const uint64_t maxTotalScanBytes = 2048ULL * 1024ULL * 1024ULL;
    const uint64_t maxRegionBytes = 256ULL * 1024ULL * 1024ULL;
    const uint32_t maxVisitedRegions = 32000;

    while (address != 0 &&
           scannedBytes < maxTotalScanBytes &&
           visitedRegions < maxVisitedRegions) {
        vm_size_t size = 0;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = vm_region_recurse_64(task,
                                                &address,
                                                &size,
                                                &depth,
                                                (vm_region_recurse_info_t)&info,
                                                &count);
        if (kr != KERN_SUCCESS || size == 0) {
            break;
        }
        visitedRegions++;

        if (info.is_submap) {
            depth++;
            continue;
        }

        BOOL readable = (info.protection & VM_PROT_READ) != 0;
        BOOL executable = (info.protection & VM_PROT_EXECUTE) != 0;
        BOOL reasonableSize = size <= maxRegionBytes;
        BOOL containsScannerStack =
            stackMarker >= (uintptr_t)address &&
            stackMarker < (uintptr_t)(address + size);
        NSString *regionName = FnImageNameForAddress((uintptr_t)address);
        BOOL isOwnImage = [regionName containsString:@"FnMacTweak.dylib"];
        if (readable &&
            !executable &&
            reasonableSize &&
            !containsScannerStack &&
            !isOwnImage) {
            vm_size_t copied = 0;
            void *buffer = malloc((size_t)size);
            if (buffer) {
                kern_return_t readResult =
                    vm_read_overwrite(task,
                                      (vm_address_t)address,
                                      (vm_size_t)size,
                                      (vm_address_t)buffer,
                                      &copied);
                if (readResult == KERN_SUCCESS && copied >= 8) {
                    scannedRegions++;
                    scannedBytes += copied;
                    for (size_t index = 0; index < sizeof(needles) / sizeof(needles[0]); index++) {
                        FnScanBufferForPackageNeedle(&needles[index],
                                                     (const uint8_t *)buffer,
                                                     (size_t)copied,
                                                     (uintptr_t)address,
                                                     "le",
                                                     needles[index].littleEndian,
                                                     &hits[index],
                                                     maxHitsPerNeedle);
                        FnScanBufferForPackageNeedle(&needles[index],
                                                     (const uint8_t *)buffer,
                                                     (size_t)copied,
                                                     (uintptr_t)address,
                                                     "be",
                                                     needles[index].bigEndian,
                                                     &hits[index],
                                                     maxHitsPerNeedle);
                    }
                }
                free(buffer);
            }
        }

        vm_address_t next = address + size;
        if (next <= address) {
            break;
        }
        address = next;
    }

    FnDiagLog("package_memory_scan end visited=%u scanned_regions=%u bytes=%llu hits_7e=%d hits_ed=%d hits_26=%d address=%p depth=%u",
              visitedRegions,
              scannedRegions,
              (unsigned long long)scannedBytes,
              hits[0],
              hits[1],
              hits[2],
              (void *)address,
              depth);
    __sync_lock_release(&gFnPackageMemoryScanStarted);
}

static void FnStartPackageMemoryScanIfNeeded(const char *sample) {
    if (!sample ||
        !strstr(sample, "LoadErrors") ||
        !(strstr(sample, "7E28834A4FFA6658") ||
          strstr(sample, "EDCF033E3E527418") ||
          strstr(sample, "26EFC9FE072D05C"))) {
        return;
    }
    if (__sync_lock_test_and_set(&gFnPackageMemoryScanStarted, 1)) {
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        FnScanMemoryForPackageIds();
    });
}

static void FnLogFunctionProbeBacktrace(const char *label, void *lr) {
    NSString *lrRegion = FnImageNameForAddress((uintptr_t)lr);
    void *frames[12] = {0};
    int frameCount = backtrace(frames, (int)(sizeof(frames) / sizeof(frames[0])));
    FnDiagLog("function_probe backtrace label=\"%s\" lr=%p lr_region=%s frames=%d",
              label ?: "<null>",
              lr,
              lrRegion.UTF8String,
              frameCount);
    for (int index = 0; index < frameCount; index++) {
        NSString *region = FnImageNameForAddress((uintptr_t)frames[index]);
        FnDiagLog("function_probe frame label=\"%s\" index=%d address=%p region=%s",
                  label ?: "<null>",
                  index,
                  frames[index],
                  region.UTF8String);
    }
}

static void FnLogFunctionProbe(const char *label,
                               uint64_t imageOffset,
                               void *lr,
                               uintptr_t x0,
                               uintptr_t x1,
                               uintptr_t x2,
                               uintptr_t x3,
                               uintptr_t x4,
                               uintptr_t x5,
                               uintptr_t x6,
                               uintptr_t x7) {
    uint64_t threadID = 0;
    pthread_threadid_np(NULL, &threadID);
    uintptr_t target = (uintptr_t)_dyld_get_image_header(0) +
        (uintptr_t)imageOffset;
    uintptr_t args[] = {x0, x1, x2, x3, x4, x5, x6, x7};

    FnDiagLog("function_probe hit label=\"%s\" offset=0x%llx target=%p lr=%p lr_region=%s tid=%llu attempt=%llu x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx x4=0x%llx x5=0x%llx x6=0x%llx x7=0x%llx",
              label ?: "<null>",
              (unsigned long long)imageOffset,
              (void *)target,
              lr,
              FnImageNameForAddress((uintptr_t)lr).UTF8String,
              (unsigned long long)threadID,
              (unsigned long long)gFnJoinAttempt,
              (unsigned long long)x0,
              (unsigned long long)x1,
              (unsigned long long)x2,
              (unsigned long long)x3,
              (unsigned long long)x4,
              (unsigned long long)x5,
              (unsigned long long)x6,
              (unsigned long long)x7);

    for (size_t index = 0; index < 4; index++) {
        NSString *preview = FnProbeArgumentPreview(args[index]);
        FnDiagLog("function_probe arg label=\"%s\" index=%lu %s",
                  label ?: "<null>",
                  (unsigned long)index,
                  preview.UTF8String);
    }
    FnLogFunctionProbeBacktrace(label, lr);
}

static uintptr_t FnProbeCallOriginal(const char *label,
                                     uint64_t imageOffset,
                                     void *lr,
                                     FnProbeFn original,
                                     uintptr_t x0,
                                     uintptr_t x1,
                                     uintptr_t x2,
                                     uintptr_t x3,
                                     uintptr_t x4,
                                     uintptr_t x5,
                                     uintptr_t x6,
                                     uintptr_t x7) {
    if (!gFnFunctionProbeDepth) {
        gFnFunctionProbeDepth++;
        FnLogFunctionProbe(label,
                           imageOffset,
                           lr,
                           x0,
                           x1,
                           x2,
                           x3,
                           x4,
                           x5,
                           x6,
                           x7);
        gFnFunctionProbeDepth--;
    }

    if (original) {
        uintptr_t result = original(x0, x1, x2, x3, x4, x5, x6, x7);
        if (!gFnFunctionProbeDepth) {
            FnDiagLog("function_probe return label=\"%s\" result=0x%llx preview=%s",
                      label ?: "<null>",
                      (unsigned long long)result,
                      FnProbeArgumentPreview(result).UTF8String);
        }
        return result;
    }
    return 0;
}

static void FnDiagLogDataProbes(void) {
    const struct mach_header *mainHeader = _dyld_get_image_header(0);
    uintptr_t mainBase = (uintptr_t)mainHeader;
    FnDiagLog("data_probe begin count=%lu", sizeof(kMainDataProbes) / sizeof(kMainDataProbes[0]));

    for (size_t i = 0; i < sizeof(kMainDataProbes) / sizeof(kMainDataProbes[0]); i++) {
        const FnDataProbe probe = kMainDataProbes[i];
        uintptr_t address = mainBase + (uintptr_t)probe.imageOffset;
        volatile uint64_t *slot64 = (volatile uint64_t *)address;
        volatile uint32_t *slot32 = (volatile uint32_t *)address;
        uint64_t value64 = *slot64;
        uint32_t value32 = *slot32;
        NSString *valueRegion = FnImageNameForAddress((uintptr_t)value64);
        FnDiagLog("data_probe label=\"%s\" source=\"%s\" offset=0x%llx address=%p value64=0x%llx value32=0x%x value_region=%s",
                  probe.label,
                  probe.source,
                  (unsigned long long)probe.imageOffset,
                  (void *)address,
                  (unsigned long long)value64,
                  value32,
                  valueRegion.UTF8String);
    }

    FnDiagLog("data_probe end");
}

typedef struct {
    uint64_t imageOffset;
    uintptr_t address;
    uint64_t value64;
    uint32_t value32;
    BOOL truncated;
} FnBroadcastWindowChange;

static void FnLogBroadcastProbeSample(const char *reason, BOOL force) {
    const struct mach_header *mainHeader = _dyld_get_image_header(0);
    uintptr_t mainBase = (uintptr_t)mainHeader;
    uintptr_t address =
        mainBase + (uintptr_t)kBroadcastNetworkFailureDelegateOffset;
    volatile uint64_t *slot64 = (volatile uint64_t *)address;
    volatile uint32_t *slot32 = (volatile uint32_t *)address;
    uint64_t value64 = *slot64;
    uint32_t value32 = *slot32;
    NSString *valueRegion = FnImageNameForAddress((uintptr_t)value64);

    FnDiagInitState();
    BOOL shouldLog = force;
    [gFnDiagLock lock];
    if (value64 != gFnBroadcastProbeLastValue64 ||
        value32 != gFnBroadcastProbeLastValue32) {
        shouldLog = YES;
        gFnBroadcastProbeLastValue64 = value64;
        gFnBroadcastProbeLastValue32 = value32;
    }
    [gFnDiagLock unlock];

    if (!shouldLog) {
        return;
    }

    FnDiagLog("broadcast_probe reason=%s offset=0x%llx address=%p value64=0x%llx value32=0x%x value_region=%s",
              reason ?: "<none>",
              (unsigned long long)kBroadcastNetworkFailureDelegateOffset,
              (void *)address,
              (unsigned long long)value64,
              value32,
              valueRegion.UTF8String);
}

static void FnResetBroadcastProbeWindow(void) {
    FnDiagInitState();
    [gFnDiagLock lock];
    for (size_t index = 0; index < kBroadcastProbeWindowQwordCount; index++) {
        gFnBroadcastProbeWindowLast[index] = UINT64_MAX;
    }
    [gFnDiagLock unlock];
}

static void FnLogBroadcastProbeWindow(const char *reason, BOOL force) {
    const struct mach_header *mainHeader = _dyld_get_image_header(0);
    uintptr_t mainBase = (uintptr_t)mainHeader;
    FnBroadcastWindowChange changes[96];
    size_t changeCount = 0;
    size_t skippedCount = 0;
    size_t nonZeroCount = 0;

    FnDiagInitState();
    [gFnDiagLock lock];
    for (size_t index = 0; index < kBroadcastProbeWindowQwordCount; index++) {
        uint64_t imageOffset = kBroadcastProbeWindowStartOffset + index * 8;
        uintptr_t address = mainBase + (uintptr_t)imageOffset;
        volatile uint64_t *slot64 = (volatile uint64_t *)address;
        uint64_t value64 = *slot64;
        uint32_t value32 = *(volatile uint32_t *)address;
        uint64_t oldValue = gFnBroadcastProbeWindowLast[index];
        BOOL isTarget = imageOffset == kBroadcastNetworkFailureDelegateOffset;
        BOOL shouldLog = value64 != oldValue;

        if (value64 != 0) {
            nonZeroCount++;
        }
        if (force && value64 == 0 && !isTarget && oldValue == UINT64_MAX) {
            shouldLog = NO;
        }

        gFnBroadcastProbeWindowLast[index] = value64;
        if (!shouldLog) {
            continue;
        }

        if (changeCount < sizeof(changes) / sizeof(changes[0])) {
            changes[changeCount].imageOffset = imageOffset;
            changes[changeCount].address = address;
            changes[changeCount].value64 = value64;
            changes[changeCount].value32 = value32;
            changes[changeCount].truncated = NO;
            changeCount++;
        } else {
            skippedCount++;
        }
    }
    [gFnDiagLock unlock];

    if (changeCount == 0 && skippedCount == 0 && !force) {
        return;
    }

    FnDiagLog("broadcast_window reason=%s start=0x%llx qwords=%u changes=%lu skipped=%lu nonzero=%lu",
              reason ?: "<none>",
              (unsigned long long)kBroadcastProbeWindowStartOffset,
              (unsigned int)kBroadcastProbeWindowQwordCount,
              (unsigned long)changeCount,
              (unsigned long)skippedCount,
              (unsigned long)nonZeroCount);

    for (size_t index = 0; index < changeCount; index++) {
        NSString *valueRegion =
            FnImageNameForAddress((uintptr_t)changes[index].value64);
        FnDiagLog("broadcast_window_change reason=%s offset=0x%llx address=%p value64=0x%llx value32=0x%x value_region=%s",
                  reason ?: "<none>",
                  (unsigned long long)changes[index].imageOffset,
                  (void *)changes[index].address,
                  (unsigned long long)changes[index].value64,
                  changes[index].value32,
                  valueRegion.UTF8String);
    }
}

static void FnStartBroadcastProbeSampler(void) {
    if (__sync_lock_test_and_set(&gFnBroadcastProbeSamplerActive, 1)) {
        FnLogBroadcastProbeSample("sampler_already_active", YES);
        return;
    }

    FnDiagInitState();
    [gFnDiagLock lock];
    gFnBroadcastProbeLastValue64 = UINT64_MAX;
    gFnBroadcastProbeLastValue32 = UINT32_MAX;
    [gFnDiagLock unlock];
    FnResetBroadcastProbeWindow();

    dispatch_queue_t queue =
        dispatch_queue_create("com.fnmactweak.broadcast-probe-sampler",
                              DISPATCH_QUEUE_SERIAL);
    dispatch_source_t timer =
        dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    gFnBroadcastProbeTimer = timer;
    dispatch_source_set_timer(timer,
                              dispatch_time(DISPATCH_TIME_NOW, 0),
                              150 * NSEC_PER_MSEC,
                              25 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{
        if (!gFnBroadcastProbeSamplerActive) {
            return;
        }
        FnLogBroadcastProbeSample("sampler_tick", NO);
        FnLogBroadcastProbeWindow("sampler_tick", NO);
    });

    FnDiagLog("broadcast_probe sampler_start offset=0x%llx interval_ms=150",
              (unsigned long long)kBroadcastNetworkFailureDelegateOffset);
    FnLogBroadcastProbeSample("sampler_start", YES);
    FnLogBroadcastProbeWindow("sampler_start", YES);
    dispatch_resume(timer);
}

static void FnStopBroadcastProbeSampler(const char *reason) {
    if (!__sync_lock_test_and_set(&gFnBroadcastProbeSamplerActive, 0)) {
        FnLogBroadcastProbeSample(reason ?: "sampler_stop_inactive", YES);
        return;
    }

    FnLogBroadcastProbeSample(reason ?: "sampler_stop", YES);
    FnLogBroadcastProbeWindow(reason ?: "sampler_stop", YES);
    dispatch_source_t timer = gFnBroadcastProbeTimer;
    gFnBroadcastProbeTimer = NULL;
    if (timer) {
        dispatch_source_cancel(timer);
    }
    FnDiagLog("broadcast_probe sampler_stop reason=%s",
              reason ?: "<none>");
}

static NSString *FnSockaddrDescription(const struct sockaddr *addr,
                                       socklen_t len) {
    if (!addr || len == 0) {
        return @"<none>";
    }

    char host[INET6_ADDRSTRLEN] = {0};
    uint16_t port = 0;
    if (addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        inet_ntop(AF_INET, &sin->sin_addr, host, sizeof(host));
        port = ntohs(sin->sin_port);
        return [NSString stringWithFormat:@"%s:%u", host, port];
    }

    if (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        inet_ntop(AF_INET6, &sin6->sin6_addr, host, sizeof(host));
        port = ntohs(sin6->sin6_port);
        return [NSString stringWithFormat:@"[%s]:%u", host, port];
    }

    return [NSString stringWithFormat:@"family:%d len:%u",
                                      addr->sa_family,
                                      (unsigned int)len];
}

static void FnSetSocketPeer(int fd, NSString *peer) {
    FnDiagInitState();
    if (!peer) {
        return;
    }
    [gFnDiagLock lock];
    gFnSocketPeers[@(fd)] = peer;
    [gFnDiagLock unlock];
}

static NSString *FnSocketPeer(int fd) {
    FnDiagInitState();
    [gFnDiagLock lock];
    NSString *peer = gFnSocketPeers[@(fd)];
    [gFnDiagLock unlock];
    return peer ?: @"<unknown>";
}

static void FnSetLatestSocket(NSString *event, int err) {
    FnDiagInitState();
    [gFnDiagLock lock];
    gFnLatestSocketEvent = event;
    gFnLatestSocketErrno = err;
    [gFnDiagLock unlock];
}

static void FnSetLatestEOS(NSString *event) {
    FnDiagInitState();
    [gFnDiagLock lock];
    gFnLatestEOSResult = event;
    [gFnDiagLock unlock];
}

static void FnLogSocketEvent(const char *event,
                             int fd,
                             ssize_t result,
                             size_t requested,
                             int err,
                             NSString *peer) {
    NSString *line = [NSString stringWithFormat:
        @"socket event=%s fd=%d requested=%zu result=%zd errno=%d peer=%@",
        event,
        fd,
        requested,
        result,
        err,
        peer ?: @"<unknown>"];
    FnSetLatestSocket(line, err);
    FnDiagLog("%s", line.UTF8String);
}

static BOOL FnShouldHexdumpSocketPeer(NSString *peer) {
    if (peer.length == 0 || [peer isEqualToString:@"<unknown>"]) {
        return NO;
    }

    NSRange colon = [peer rangeOfString:@":" options:NSBackwardsSearch];
    if (colon.location == NSNotFound || colon.location + 1 >= peer.length) {
        return NO;
    }

    NSInteger port = [[peer substringFromIndex:colon.location + 1] integerValue];
    return (port >= 9000 && port <= 9200) ||
           (port >= 15000 && port <= 15200);
}

static BOOL FnSocketPeerPortInRange(NSString *peer,
                                    NSInteger minPort,
                                    NSInteger maxPort) {
    if (peer.length == 0 || [peer isEqualToString:@"<unknown>"]) {
        return NO;
    }

    NSRange colon = [peer rangeOfString:@":" options:NSBackwardsSearch];
    if (colon.location == NSNotFound || colon.location + 1 >= peer.length) {
        return NO;
    }

    NSInteger port = [[peer substringFromIndex:colon.location + 1] integerValue];
    return port >= minPort && port <= maxPort;
}

static NSArray<NSString *> *FnKnownSocketStackLabels(void **frames, int frameCount) {
    const struct mach_header *mainHeader = _dyld_get_image_header(0);
    if (!mainHeader || !frames || frameCount <= 0) {
        return @[];
    }

    uintptr_t mainBase = (uintptr_t)mainHeader;
    NSMutableArray<NSString *> *labels = [[NSMutableArray alloc] init];
    for (int frameIndex = 0; frameIndex < frameCount; frameIndex++) {
        uintptr_t address = (uintptr_t)frames[frameIndex];
        if (address < mainBase) {
            continue;
        }
        uint64_t imageOffset = (uint64_t)(address - mainBase);
        for (size_t knownIndex = 0;
             knownIndex < sizeof(kKnownSocketStackFrames) / sizeof(kKnownSocketStackFrames[0]);
             knownIndex++) {
            const FnKnownStackFrame known = kKnownSocketStackFrames[knownIndex];
            if (imageOffset >= known.imageOffset &&
                imageOffset < known.imageOffset + known.windowSize) {
                NSString *label = [NSString stringWithFormat:
                    @"%s@frame%d+0x%llx",
                    known.label,
                    frameIndex,
                    (unsigned long long)(imageOffset - known.imageOffset)];
                if (![labels containsObject:label]) {
                    [labels addObject:label];
                }
            }
        }
    }
    return labels;
}

static void FnLogSocketPayload(const char *event,
                               int fd,
                               const void *buf,
                               ssize_t result,
                               NSString *peer) {
    if (!buf || result <= 0 || result > 1400 || !FnShouldHexdumpSocketPeer(peer)) {
        return;
    }

    BOOL outbound = event &&
        (strcmp(event, "send") == 0 || strcmp(event, "sendto") == 0);
    BOOL gamePeer = FnSocketPeerPortInRange(peer, 9000, 9200);
    size_t byteCount = MIN((size_t)result,
                           (outbound && gamePeer) ? (size_t)1400 : (size_t)96);
    NSMutableString *hex = [NSMutableString stringWithCapacity:byteCount * 2];
    const uint8_t *bytes = (const uint8_t *)buf;
    for (size_t index = 0; index < byteCount; index++) {
        [hex appendFormat:@"%02x", bytes[index]];
    }

    uint64_t seq = __sync_add_and_fetch(&gFnSocketPayloadSeq, 1);
    const char *payloadKind = (outbound && gamePeer)
        ? "outbound_game_full"
        : "sample";
    FnDiagLog("socket_payload seq=%llu kind=%s event=%s fd=%d result=%zd peer=%s hex_len=%zu hex=%s",
              (unsigned long long)seq,
              payloadKind,
              event ?: "<null>",
              fd,
              result,
              (peer ?: @"<unknown>").UTF8String,
              byteCount,
              hex.UTF8String);

    if (outbound && gamePeer && result >= 200) {
        void *frames[18] = {0};
        int frameCount = backtrace(frames, (int)(sizeof(frames) / sizeof(frames[0])));
        NSArray<NSString *> *knownLabels = FnKnownSocketStackLabels(frames, frameCount);
        FnDiagLog("socket_payload_bt seq=%llu event=%s fd=%d result=%zd peer=%s frames=%d known_path=\"%s\"",
                  (unsigned long long)seq,
                  event ?: "<null>",
                  fd,
                  result,
                  (peer ?: @"<unknown>").UTF8String,
                  frameCount,
                  knownLabels.count > 0
                      ? [knownLabels componentsJoinedByString:@","].UTF8String
                      : "<none>");
        for (int index = 0; index < frameCount; index++) {
            NSString *region = FnImageNameForAddress((uintptr_t)frames[index]);
            FnDiagLog("socket_payload_bt_frame seq=%llu index=%d address=%p region=%s",
                      (unsigned long long)seq,
                      index,
                      frames[index],
                      region.UTF8String);
        }
    }
}

static BOOL FnShouldTraceFilePath(const char *path) {
    if (!path || !*path) {
        return NO;
    }
    return strstr(path, "GFP_BRRoot") ||
           strstr(path, "ChunkDownload") ||
           strstr(path, "BackgroundHttp") ||
           strstr(path, "pakchunk") ||
           strstr(path, "pakchunk50") ||
           strstr(path, ".udi") ||
           strstr(path, "AssetRegistry") ||
           strstr(path, "ManifestArchive") ||
           strstr(path, "Full.ini") ||
           strstr(path, "FortniteGame/Saved/Logs/FortniteGame.log");
}

static BOOL FnShouldTraceFortniteLogWrite(NSString *path) {
    return [path hasSuffix:@"FortniteGame/Saved/Logs/FortniteGame.log"];
}

static const char *FnMatchedKickLogTerm(const char *text) {
    static const char *terms[] = {
        "LoadErrors",
        "dependent package None",
        "7E28834A4FFA6658",
        "EDCF033E3E527418",
        "26EFC9FE072D05C",
        "LogFilePackageStore",
        "ImportPackages: SkipPackage",
        "StartBundleIoRequests: FailedRead",
        "GetExplanationForUnavailablePackage",
        "AsyncLoading_SkippedPackage",
        "Invalid AssetRegistry",
        "MissingObject",
        "StreamableManager.AsyncLoadFailed",
        "StreamableManager.PackageLoadFailed",
        "DeserializeWithObject::Skipping RPC",
        "Rejected RPC",
        "ClientWasKicked",
        "KickPlayerPakFileViolation",
        "NMT_CloseReason",
        "ControlChannelClose",
        "ServerOnClientError",
        "ClientNotifyDisconnect",
        "ClientSetClientReadiness",
        "ReasonKey",
        "NetworkErrors_KickPlayerPakFileViolation",
        NULL,
    };
    if (!text) {
        return NULL;
    }
    for (NSUInteger index = 0; terms[index]; index++) {
        if (strstr(text, terms[index])) {
            return terms[index];
        }
    }
    return NULL;
}

static void FnLogFortniteLogWriteBacktrace(int fd,
                                           NSString *path,
                                           const char *term,
                                           const char *sample,
                                           size_t byteCount) {
    if (!term || !sample) {
        return;
    }
    FnDiagLog("fortnite_log_write term=\"%s\" fd=%d bytes=%zu path=\"%s\" sample=\"%s\"",
              term,
              fd,
              byteCount,
              path.UTF8String ?: "<unknown>",
              sample);
    FnStartPackageMemoryScanIfNeeded(sample);

    void *frames[24] = {0};
    int frameCount = backtrace(frames, (int)(sizeof(frames) / sizeof(frames[0])));
    const struct mach_header *mainHeader = _dyld_get_image_header(0);
    uintptr_t mainBase = (uintptr_t)mainHeader;
    FnDiagLog("fortnite_log_write_bt term=\"%s\" frames=%d main_base=%p",
              term,
              frameCount,
              (void *)mainBase);
    for (int index = 0; index < frameCount; index++) {
        uintptr_t address = (uintptr_t)frames[index];
        uint64_t mainOffset =
            (mainBase && address >= mainBase) ? (uint64_t)(address - mainBase) : 0;
        NSString *region = FnImageNameForAddress(address);
        FnDiagLog("fortnite_log_write_bt_frame term=\"%s\" index=%d address=%p main_offset=%s0x%llx region=%s",
                  term,
                  index,
                  frames[index],
                  mainOffset ? "" : "<none>:",
                  (unsigned long long)mainOffset,
                  region.UTF8String);
    }
}

static BOOL FnNormalizeDuplicatedAbsolutePath(const char *path,
                                              char *outPath,
                                              size_t outPathSize) {
    if (!path || !outPath || outPathSize == 0) {
        return NO;
    }

    const char *embeddedAbsolute = NULL;
    const char *cursor = path + 1;
    while ((cursor = strstr(cursor, "/Users/")) != NULL) {
        if (strstr(cursor, "/Data/Documents/FortniteGame/") ||
            strstr(cursor, "/Data/tmp/")) {
            embeddedAbsolute = cursor;
        }
        cursor += 1;
    }
    if (!embeddedAbsolute) {
        return NO;
    }

    size_t length = strnlen(embeddedAbsolute, outPathSize);
    if (length == 0 || length >= outPathSize) {
        return NO;
    }

    memcpy(outPath, embeddedAbsolute, length);
    outPath[length] = '\0';
    return FnShouldTraceFilePath(outPath);
}

static NSString *FnFilePathForFd(int fd) {
    FnDiagInitState();
    [gFnDiagLock lock];
    NSString *path = gFnFilePaths[@(fd)];
    [gFnDiagLock unlock];
    return path;
}

static void FnSetFilePathForFd(int fd, const char *path) {
    if (fd < 0 || !FnShouldTraceFilePath(path)) {
        return;
    }
    FnDiagInitState();
    NSString *nsPath = [NSString stringWithUTF8String:path] ?: @"<invalid-path>";
    [gFnDiagLock lock];
    gFnFilePaths[@(fd)] = nsPath;
    [gFnDiagLock unlock];
}

static void FnLogFilePathEvent(const char *event,
                               const char *path,
                               int result,
                               int err,
                               const char *detail) {
    if (!FnShouldTraceFilePath(path)) {
        return;
    }
    FnDiagLog("file event=%s result=%d errno=%d path=\"%s\"%s%s",
              event,
              result,
              err,
              path ?: "<null>",
              detail ? " " : "",
              detail ?: "");
}

static void FnLogFileFdEvent(const char *event,
                             int fd,
                             long long result,
                             int err,
                             NSString *path,
                             const char *detail) {
    if (path.length == 0) {
        return;
    }
    FnDiagLog("file event=%s fd=%d result=%lld errno=%d path=\"%s\"%s%s",
              event,
              fd,
              result,
              err,
              path.UTF8String ?: "<invalid-path>",
              detail ? " " : "",
              detail ?: "");
}

static int fn_open(const char *path, int oflag, ...) {
    mode_t mode = 0;
    BOOL hasMode = (oflag & O_CREAT) != 0;
    if (hasMode) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    char normalizedPath[PATH_MAX];
    BOOL normalized = FnNormalizeDuplicatedAbsolutePath(path,
                                                       normalizedPath,
                                                       sizeof(normalizedPath));
    const char *callPath = normalized ? normalizedPath : path;
    int result = hasMode
        ? (orig_open_fn ? orig_open_fn(callPath, oflag, mode) : -1)
        : (orig_open_fn ? orig_open_fn(callPath, oflag) : -1);
    int savedErrno = errno;
    if (result >= 0) {
        FnSetFilePathForFd(result, callPath);
    }
    char detail[PATH_MAX + 128];
    snprintf(detail,
             sizeof(detail),
             "flags=0x%x mode=0%o%s%s%s",
             oflag,
             mode,
             normalized ? " normalized=\"" : "",
             normalized ? callPath : "",
             normalized ? "\"" : "");
    FnLogFilePathEvent("open", path, result, savedErrno, detail);
    errno = savedErrno;
    return result;
}

static int fn_openat(int dirfd, const char *path, int oflag, ...) {
    mode_t mode = 0;
    BOOL hasMode = (oflag & O_CREAT) != 0;
    if (hasMode) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    char normalizedPath[PATH_MAX];
    BOOL normalized = FnNormalizeDuplicatedAbsolutePath(path,
                                                       normalizedPath,
                                                       sizeof(normalizedPath));
    const char *callPath = normalized ? normalizedPath : path;
    int result = hasMode
        ? (orig_openat_fn ? orig_openat_fn(dirfd, callPath, oflag, mode) : -1)
        : (orig_openat_fn ? orig_openat_fn(dirfd, callPath, oflag) : -1);
    int savedErrno = errno;
    if (result >= 0) {
        FnSetFilePathForFd(result, callPath);
    }
    char detail[PATH_MAX + 160];
    snprintf(detail,
             sizeof(detail),
             "dirfd=%d flags=0x%x mode=0%o%s%s%s",
             dirfd,
             oflag,
             mode,
             normalized ? " normalized=\"" : "",
             normalized ? callPath : "",
             normalized ? "\"" : "");
    FnLogFilePathEvent("openat", path, result, savedErrno, detail);
    errno = savedErrno;
    return result;
}

static int fn_stat(const char *path, struct stat *buf) {
    char normalizedPath[PATH_MAX];
    BOOL normalized = FnNormalizeDuplicatedAbsolutePath(path,
                                                       normalizedPath,
                                                       sizeof(normalizedPath));
    const char *callPath = normalized ? normalizedPath : path;
    int result = orig_stat_fn ? orig_stat_fn(callPath, buf) : -1;
    int savedErrno = errno;
    char detail[PATH_MAX + 96];
    if (result == 0 && buf) {
        snprintf(detail,
                 sizeof(detail),
                 "size=%lld%s%s%s",
                 (long long)buf->st_size,
                 normalized ? " normalized=\"" : "",
                 normalized ? callPath : "",
                 normalized ? "\"" : "");
    } else {
        snprintf(detail,
                 sizeof(detail),
                 "size=<none>%s%s%s",
                 normalized ? " normalized=\"" : "",
                 normalized ? callPath : "",
                 normalized ? "\"" : "");
    }
    FnLogFilePathEvent("stat", path, result, savedErrno, detail);
    errno = savedErrno;
    return result;
}

static int fn_lstat(const char *path, struct stat *buf) {
    char normalizedPath[PATH_MAX];
    BOOL normalized = FnNormalizeDuplicatedAbsolutePath(path,
                                                       normalizedPath,
                                                       sizeof(normalizedPath));
    const char *callPath = normalized ? normalizedPath : path;
    int result = orig_lstat_fn ? orig_lstat_fn(callPath, buf) : -1;
    int savedErrno = errno;
    char detail[PATH_MAX + 96];
    if (result == 0 && buf) {
        snprintf(detail,
                 sizeof(detail),
                 "size=%lld%s%s%s",
                 (long long)buf->st_size,
                 normalized ? " normalized=\"" : "",
                 normalized ? callPath : "",
                 normalized ? "\"" : "");
    } else {
        snprintf(detail,
                 sizeof(detail),
                 "size=<none>%s%s%s",
                 normalized ? " normalized=\"" : "",
                 normalized ? callPath : "",
                 normalized ? "\"" : "");
    }
    FnLogFilePathEvent("lstat", path, result, savedErrno, detail);
    errno = savedErrno;
    return result;
}

static int fn_access(const char *path, int mode) {
    char normalizedPath[PATH_MAX];
    BOOL normalized = FnNormalizeDuplicatedAbsolutePath(path,
                                                       normalizedPath,
                                                       sizeof(normalizedPath));
    const char *callPath = normalized ? normalizedPath : path;
    int result = orig_access_fn ? orig_access_fn(callPath, mode) : -1;
    int savedErrno = errno;
    char detail[PATH_MAX + 96];
    snprintf(detail,
             sizeof(detail),
             "mode=0x%x%s%s%s",
             mode,
             normalized ? " normalized=\"" : "",
             normalized ? callPath : "",
             normalized ? "\"" : "");
    FnLogFilePathEvent("access", path, result, savedErrno, detail);
    errno = savedErrno;
    return result;
}

static int fn_rename(const char *oldPath, const char *newPath) {
    char normalizedOldPath[PATH_MAX];
    char normalizedNewPath[PATH_MAX];
    BOOL normalizedOld = FnNormalizeDuplicatedAbsolutePath(oldPath,
                                                          normalizedOldPath,
                                                          sizeof(normalizedOldPath));
    BOOL normalizedNew = FnNormalizeDuplicatedAbsolutePath(newPath,
                                                          normalizedNewPath,
                                                          sizeof(normalizedNewPath));
    const char *callOldPath = normalizedOld ? normalizedOldPath : oldPath;
    const char *callNewPath = normalizedNew ? normalizedNewPath : newPath;
    int result = orig_rename_fn ? orig_rename_fn(callOldPath, callNewPath) : -1;
    int savedErrno = errno;
    if (FnShouldTraceFilePath(oldPath) || FnShouldTraceFilePath(newPath)) {
        FnDiagLog("file event=rename result=%d errno=%d old=\"%s\" new=\"%s\"%s%s%s%s%s%s",
                  result,
                  savedErrno,
                  oldPath ?: "<null>",
                  newPath ?: "<null>",
                  normalizedOld ? " normalized_old=\"" : "",
                  normalizedOld ? callOldPath : "",
                  normalizedOld ? "\"" : "",
                  normalizedNew ? " normalized_new=\"" : "",
                  normalizedNew ? callNewPath : "",
                  normalizedNew ? "\"" : "");
    }
    errno = savedErrno;
    return result;
}

static int fn_unlink(const char *path) {
    char normalizedPath[PATH_MAX];
    BOOL normalized = FnNormalizeDuplicatedAbsolutePath(path,
                                                       normalizedPath,
                                                       sizeof(normalizedPath));
    const char *callPath = normalized ? normalizedPath : path;
    int result = orig_unlink_fn ? orig_unlink_fn(callPath) : -1;
    int savedErrno = errno;
    char detail[PATH_MAX + 32];
    snprintf(detail,
             sizeof(detail),
             "%s%s%s",
             normalized ? "normalized=\"" : "",
             normalized ? callPath : "",
             normalized ? "\"" : "");
    FnLogFilePathEvent("unlink",
                       path,
                       result,
                       savedErrno,
                       normalized ? detail : NULL);
    errno = savedErrno;
    return result;
}

static void *fn_mmap(void *addr,
                     size_t len,
                     int prot,
                     int flags,
                     int fd,
                     off_t offset) {
    void *result = orig_mmap_fn
        ? orig_mmap_fn(addr, len, prot, flags, fd, offset)
        : MAP_FAILED;
    int savedErrno = errno;
    NSString *path = FnFilePathForFd(fd);
#ifdef F_GETPATH
    char fdPath[PATH_MAX];
    if (fcntl(fd, F_GETPATH, fdPath) == 0 && FnShouldTraceFilePath(fdPath)) {
        path = [NSString stringWithUTF8String:fdPath] ?: path;
        FnSetFilePathForFd(fd, fdPath);
    }
#endif
    char detail[128];
    snprintf(detail,
             sizeof(detail),
             "len=%zu prot=0x%x flags=0x%x offset=%lld",
             len,
             prot,
             flags,
             (long long)offset);
    FnLogFileFdEvent("mmap", fd, (long long)(intptr_t)result, savedErrno, path, detail);
    FnScanMappedPackageForPackageIds(result, len, prot, path, offset);
    errno = savedErrno;
    return result;
}

static ssize_t fn_write(int fd, const void *buf, size_t count) {
    ssize_t result = orig_write_fn ? orig_write_fn(fd, buf, count) : -1;
    int savedErrno = errno;

    if (result > 0 && buf && !gFnInWriteHook) {
        NSString *path = FnFilePathForFd(fd);
#ifdef F_GETPATH
        if (!FnShouldTraceFortniteLogWrite(path)) {
            char fdPath[PATH_MAX];
            if (fcntl(fd, F_GETPATH, fdPath) == 0 &&
                FnShouldTraceFortniteLogWrite([NSString stringWithUTF8String:fdPath] ?: @"")) {
                path = [NSString stringWithUTF8String:fdPath] ?: path;
                FnSetFilePathForFd(fd, fdPath);
            }
        }
#endif
        if (FnShouldTraceFortniteLogWrite(path)) {
            size_t sampleLen = MIN((size_t)result, (size_t)4096);
            char sample[4097];
            memcpy(sample, buf, sampleLen);
            sample[sampleLen] = '\0';
            for (size_t index = 0; index < sampleLen; index++) {
                unsigned char ch = (unsigned char)sample[index];
                if (ch == '\n' || ch == '\r' || ch == '\t') {
                    sample[index] = ' ';
                } else if (ch < 0x20 || ch == 0x7f) {
                    sample[index] = '.';
                }
            }

            const char *term = FnMatchedKickLogTerm(sample);
            if (term) {
                gFnInWriteHook++;
                FnLogFortniteLogWriteBacktrace(fd,
                                               path ?: @"<unknown>",
                                               term,
                                               sample,
                                               (size_t)result);
                gFnInWriteHook--;
            }
        }
    }

    errno = savedErrno;
    return result;
}

static int fn_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    int result = orig_connect_fn ? orig_connect_fn(fd, addr, len) : -1;
    int savedErrno = errno;
    NSString *peer = FnSockaddrDescription(addr, len);
    if (result == 0) {
        FnSetSocketPeer(fd, peer);
    }
    FnLogSocketEvent("connect", fd, result, 0, savedErrno, peer);
    errno = savedErrno;
    return result;
}

static ssize_t fn_send(int fd, const void *buf, size_t len, int flags) {
    ssize_t result = orig_send_fn ? orig_send_fn(fd, buf, len, flags) : -1;
    int savedErrno = errno;
    NSString *peer = FnSocketPeer(fd);
    FnLogSocketEvent("send", fd, result, len, savedErrno, peer);
    FnLogSocketPayload("send", fd, buf, result, peer);
    errno = savedErrno;
    return result;
}

static ssize_t fn_sendto(int fd,
                         const void *buf,
                         size_t len,
                         int flags,
                         const struct sockaddr *addr,
                         socklen_t addrLen) {
    ssize_t result = orig_sendto_fn
        ? orig_sendto_fn(fd, buf, len, flags, addr, addrLen)
        : -1;
    int savedErrno = errno;
    NSString *peer = addr ? FnSockaddrDescription(addr, addrLen) : FnSocketPeer(fd);
    if (addr) {
        FnSetSocketPeer(fd, peer);
    }
    FnLogSocketEvent("sendto", fd, result, len, savedErrno, peer);
    FnLogSocketPayload("sendto", fd, buf, result, peer);
    errno = savedErrno;
    return result;
}

static ssize_t fn_recv(int fd, void *buf, size_t len, int flags) {
    ssize_t result = orig_recv_fn ? orig_recv_fn(fd, buf, len, flags) : -1;
    int savedErrno = errno;
    NSString *peer = FnSocketPeer(fd);
    FnLogSocketEvent("recv", fd, result, len, savedErrno, peer);
    FnLogSocketPayload("recv", fd, buf, result, peer);
    errno = savedErrno;
    return result;
}

static ssize_t fn_recvfrom(int fd,
                           void *buf,
                           size_t len,
                           int flags,
                           struct sockaddr *addr,
                           socklen_t *addrLen) {
    ssize_t result = orig_recvfrom_fn
        ? orig_recvfrom_fn(fd, buf, len, flags, addr, addrLen)
        : -1;
    int savedErrno = errno;
    NSString *peer = (addr && addrLen)
        ? FnSockaddrDescription(addr, *addrLen)
        : FnSocketPeer(fd);
    if (addr && addrLen && result >= 0) {
        FnSetSocketPeer(fd, peer);
    }
    FnLogSocketEvent("recvfrom", fd, result, len, savedErrno, peer);
    FnLogSocketPayload("recvfrom", fd, buf, result, peer);
    errno = savedErrno;
    return result;
}

static void fn_EOS_Auth_Login(void *handle,
                              const void *options,
                              void *clientData,
                              const void *completionDelegate) {
    NSString *line = [NSString stringWithFormat:
        @"eos call=EOS_Auth_Login handle=%p options=%p client=%p callback=%p",
        handle,
        options,
        clientData,
        completionDelegate];
    FnSetLatestEOS(line);
    FnDiagLog("%s", line.UTF8String);
    if (orig_EOS_Auth_Login_fn) {
        orig_EOS_Auth_Login_fn(handle, options, clientData, completionDelegate);
    }
}

static void fn_EOS_Connect_Login(void *handle,
                                 const void *options,
                                 void *clientData,
                                 const void *completionDelegate) {
    NSString *line = [NSString stringWithFormat:
        @"eos call=EOS_Connect_Login handle=%p options=%p client=%p callback=%p",
        handle,
        options,
        clientData,
        completionDelegate];
    FnSetLatestEOS(line);
    FnDiagLog("%s", line.UTF8String);
    if (orig_EOS_Connect_Login_fn) {
        orig_EOS_Connect_Login_fn(handle, options, clientData, completionDelegate);
    }
}

static const char *fn_EOS_EResult_ToString(int32_t result) {
    const char *text = orig_EOS_EResult_ToString_fn
        ? orig_EOS_EResult_ToString_fn(result)
        : NULL;
    NSString *line = [NSString stringWithFormat:
        @"eos call=EOS_EResult_ToString result=%d text=%s",
        result,
        text ?: "<null>"];
    FnSetLatestEOS(line);
    FnDiagLog("%s", line.UTF8String);
    return text;
}

#define FN_OFF_UCONTROLCHANNEL_RECEIVEDBUNCH 0x034f4270
#define FN_OFF_NMT_CLOSEREASON 0x03664d1c
#define FN_OFF_UNETCONNECTION_SENDCLOSEREASON 0x036647f8
#define FN_OFF_UENGINE_BROADCASTNETWORKFAILURE 0x038f4940
#define FN_OFF_BACKGROUNDHTTP_DOWNLOADCOMPLETE 0x0199ae5c
#define FN_OFF_UCHANNEL_SENDBUNCH 0x034f3554
#define FN_OFF_ASYNC_SKIPPED_PACKAGE_REPORTER 0x007dc06c
#define FN_OFF_ASYNC_FAILED_READ_REPORTER 0x007dce28
#define FN_OFF_ASYNC_IMPORT_PACKAGES_REGISTRAR 0x007cb620
#define FN_OFF_ASYNC_IMPORT_PACKAGES_CALLER 0x007cbf14
#define FN_OFF_ASYNC_FAILED_READ_REGISTRAR 0x007c9a7c

static uintptr_t __attribute__((unused))
fn_probe_UControlChannel_ReceivedBunch(uintptr_t x0,
                                       uintptr_t x1,
                                       uintptr_t x2,
                                       uintptr_t x3,
                                       uintptr_t x4,
                                       uintptr_t x5,
                                       uintptr_t x6,
                                       uintptr_t x7) {
    return FnProbeCallOriginal("UControlChannel::ReceivedBunch close reason caller",
                               FN_OFF_UCONTROLCHANNEL_RECEIVEDBUNCH,
                               __builtin_return_address(0),
                               orig_probe_UControlChannel_ReceivedBunch,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_NMT_CloseReason(uintptr_t x0,
                         uintptr_t x1,
                         uintptr_t x2,
                         uintptr_t x3,
                         uintptr_t x4,
                         uintptr_t x5,
                         uintptr_t x6,
                         uintptr_t x7) {
    return FnProbeCallOriginal("NMT_CloseReason handler",
                               FN_OFF_NMT_CLOSEREASON,
                               __builtin_return_address(0),
                               orig_probe_NMT_CloseReason,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_UNetConnection_SendCloseReason(uintptr_t x0,
                                        uintptr_t x1,
                                        uintptr_t x2,
                                        uintptr_t x3,
                                        uintptr_t x4,
                                        uintptr_t x5,
                                        uintptr_t x6,
                                        uintptr_t x7) {
    return FnProbeCallOriginal("UNetConnection::SendCloseReason",
                               FN_OFF_UNETCONNECTION_SENDCLOSEREASON,
                               __builtin_return_address(0),
                               orig_probe_UNetConnection_SendCloseReason,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_UEngine_BroadcastNetworkFailure(uintptr_t x0,
                                         uintptr_t x1,
                                         uintptr_t x2,
                                         uintptr_t x3,
                                         uintptr_t x4,
                                         uintptr_t x5,
                                         uintptr_t x6,
                                         uintptr_t x7) {
    return FnProbeCallOriginal("UEngine::BroadcastNetworkFailure",
                               FN_OFF_UENGINE_BROADCASTNETWORKFAILURE,
                               __builtin_return_address(0),
                               orig_probe_UEngine_BroadcastNetworkFailure,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_BackgroundHttp_DownloadComplete(uintptr_t x0,
                                         uintptr_t x1,
                                         uintptr_t x2,
                                         uintptr_t x3,
                                         uintptr_t x4,
                                         uintptr_t x5,
                                         uintptr_t x6,
                                         uintptr_t x7) {
    return FnProbeCallOriginal("BackgroundHttp download complete",
                               FN_OFF_BACKGROUNDHTTP_DOWNLOADCOMPLETE,
                               __builtin_return_address(0),
                               orig_probe_BackgroundHttp_DownloadComplete,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_UChannel_SendBunch(uintptr_t x0,
                            uintptr_t x1,
                            uintptr_t x2,
                            uintptr_t x3,
                            uintptr_t x4,
                            uintptr_t x5,
                            uintptr_t x6,
                            uintptr_t x7) {
    return FnProbeCallOriginal("UChannel::SendBunch candidate",
                               FN_OFF_UCHANNEL_SENDBUNCH,
                               __builtin_return_address(0),
                               orig_probe_UChannel_SendBunch,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_AsyncLoading_SkippedPackageReporter(uintptr_t x0,
                                             uintptr_t x1,
                                             uintptr_t x2,
                                             uintptr_t x3,
                                             uintptr_t x4,
                                             uintptr_t x5,
                                             uintptr_t x6,
                                             uintptr_t x7) {
    return FnProbeCallOriginal("AsyncLoading skipped-package reporter",
                               FN_OFF_ASYNC_SKIPPED_PACKAGE_REPORTER,
                               __builtin_return_address(0),
                               orig_probe_AsyncLoading_SkippedPackageReporter,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_AsyncLoading_FailedReadReporter(uintptr_t x0,
                                         uintptr_t x1,
                                         uintptr_t x2,
                                         uintptr_t x3,
                                         uintptr_t x4,
                                         uintptr_t x5,
                                         uintptr_t x6,
                                         uintptr_t x7) {
    return FnProbeCallOriginal("AsyncLoading failed-read reporter",
                               FN_OFF_ASYNC_FAILED_READ_REPORTER,
                               __builtin_return_address(0),
                               orig_probe_AsyncLoading_FailedReadReporter,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_AsyncLoading_ImportPackagesRegistrar(uintptr_t x0,
                                              uintptr_t x1,
                                              uintptr_t x2,
                                              uintptr_t x3,
                                              uintptr_t x4,
                                              uintptr_t x5,
                                              uintptr_t x6,
                                              uintptr_t x7) {
    return FnProbeCallOriginal("AsyncLoading ImportPackages registrar",
                               FN_OFF_ASYNC_IMPORT_PACKAGES_REGISTRAR,
                               __builtin_return_address(0),
                               orig_probe_AsyncLoading_ImportPackagesRegistrar,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_AsyncLoading_ImportPackagesCaller(uintptr_t x0,
                                           uintptr_t x1,
                                           uintptr_t x2,
                                           uintptr_t x3,
                                           uintptr_t x4,
                                           uintptr_t x5,
                                           uintptr_t x6,
                                           uintptr_t x7) {
    return FnProbeCallOriginal("AsyncLoading ImportPackages caller",
                               FN_OFF_ASYNC_IMPORT_PACKAGES_CALLER,
                               __builtin_return_address(0),
                               orig_probe_AsyncLoading_ImportPackagesCaller,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

static uintptr_t __attribute__((unused))
fn_probe_AsyncLoading_FailedReadRegistrar(uintptr_t x0,
                                          uintptr_t x1,
                                          uintptr_t x2,
                                          uintptr_t x3,
                                          uintptr_t x4,
                                          uintptr_t x5,
                                          uintptr_t x6,
                                          uintptr_t x7) {
    return FnProbeCallOriginal("AsyncLoading failed-read registrar",
                               FN_OFF_ASYNC_FAILED_READ_REGISTRAR,
                               __builtin_return_address(0),
                               orig_probe_AsyncLoading_FailedReadRegistrar,
                               x0,
                               x1,
                               x2,
                               x3,
                               x4,
                               x5,
                               x6,
                               x7);
}

typedef struct {
    const char *label;
    uint64_t imageOffset;
    void *replacement;
    void **original;
} FnFunctionProbe;

static void FnInstallFunctionProbes(void) {
#if FNM_SERVER_JOIN_FUNCTION_PROBES
    if (!MSHookFunction) {
        FnDiagLog("function_probe skipped reason=MSHookFunction_unavailable");
        return;
    }

    const struct mach_header *mainHeader = _dyld_get_image_header(0);
    if (!mainHeader) {
        FnDiagLog("function_probe skipped reason=main_header_unavailable");
        return;
    }

    uintptr_t mainBase = (uintptr_t)mainHeader;
    const FnFunctionProbe probes[] = {
        {"AsyncLoading skipped-package reporter",
         FN_OFF_ASYNC_SKIPPED_PACKAGE_REPORTER,
         (void *)fn_probe_AsyncLoading_SkippedPackageReporter,
         (void **)&orig_probe_AsyncLoading_SkippedPackageReporter},
        {"AsyncLoading failed-read reporter",
         FN_OFF_ASYNC_FAILED_READ_REPORTER,
         (void *)fn_probe_AsyncLoading_FailedReadReporter,
         (void **)&orig_probe_AsyncLoading_FailedReadReporter},
        {"AsyncLoading ImportPackages registrar",
         FN_OFF_ASYNC_IMPORT_PACKAGES_REGISTRAR,
         (void *)fn_probe_AsyncLoading_ImportPackagesRegistrar,
         (void **)&orig_probe_AsyncLoading_ImportPackagesRegistrar},
        {"AsyncLoading ImportPackages caller",
         FN_OFF_ASYNC_IMPORT_PACKAGES_CALLER,
         (void *)fn_probe_AsyncLoading_ImportPackagesCaller,
         (void **)&orig_probe_AsyncLoading_ImportPackagesCaller},
        {"AsyncLoading failed-read registrar",
         FN_OFF_ASYNC_FAILED_READ_REGISTRAR,
         (void *)fn_probe_AsyncLoading_FailedReadRegistrar,
         (void **)&orig_probe_AsyncLoading_FailedReadRegistrar},
    };

    for (size_t index = 0; index < sizeof(probes) / sizeof(probes[0]); index++) {
        const FnFunctionProbe probe = probes[index];
        void *target = (void *)(mainBase + (uintptr_t)probe.imageOffset);
        NSString *beforeHex = FnHexForMemory((uintptr_t)target, 16);
        MSHookFunction(target, probe.replacement, probe.original);
        NSString *afterHex = FnHexForMemory((uintptr_t)target, 16);
        BOOL targetChanged = ![beforeHex isEqualToString:afterHex];
        BOOL hasOriginal = probe.original && *probe.original;
        FnDiagLog("function_probe installed label=\"%s\" offset=0x%llx target=%p replacement=%p original=%p changed=%d before=%s after=%s",
                  probe.label,
                  (unsigned long long)probe.imageOffset,
                  target,
                  probe.replacement,
                  probe.original ? *probe.original : NULL,
                  targetChanged ? 1 : 0,
                  beforeHex.UTF8String,
                  afterHex.UTF8String);
        if (!targetChanged || !hasOriginal) {
            FnDiagLog("function_probe warning label=\"%s\" reason=%s%s",
                      probe.label,
                      targetChanged ? "" : "target_bytes_unchanged",
                      hasOriginal ? "" : (targetChanged ? "missing_original" : "|missing_original"));
        }
    }
#else
    FnDiagLog("function_probe disabled compile_time=1");
#endif
}

static NSArray<NSString *> *FnTailLines(NSString *path, NSUInteger maxLines) {
    NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!handle) {
        return @[];
    }

    unsigned long long size = [handle seekToEndOfFile];
    unsigned long long readSize = MIN(size, 256 * 1024);
    [handle seekToFileOffset:size - readSize];
    NSData *data = [handle readDataToEndOfFile];
    [handle closeFile];

    NSString *text = [[NSString alloc] initWithData:data
                                           encoding:NSUTF8StringEncoding];
    if (!text) {
        return @[];
    }

    NSArray<NSString *> *parts =
        [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    NSMutableArray<NSString *> *lines = [[NSMutableArray alloc] init];
    for (NSString *line in parts) {
        if (line.length > 0) {
            [lines addObject:line];
        }
    }
    if (lines.count <= maxLines) {
        return lines;
    }
    return [lines subarrayWithRange:NSMakeRange(lines.count - maxLines, maxLines)];
}

static void FnDiagDumpSocketPeers(void) {
    FnDiagInitState();
    [gFnDiagLock lock];
    NSDictionary<NSNumber *, NSString *> *copy = [gFnSocketPeers copy];
    NSString *latestEOS = gFnLatestEOSResult ?: @"<none>";
    NSString *latestSocket = gFnLatestSocketEvent ?: @"<none>";
    int latestErrno = gFnLatestSocketErrno;
    [gFnDiagLock unlock];

    FnDiagLog("snapshot socket_peers count=%lu",
              (unsigned long)copy.count);
    for (NSNumber *fd in copy) {
        NSString *peer = copy[fd] ?: @"<unknown>";
        FnDiagLog("snapshot socket_peer fd=%d peer=%s",
                  fd.intValue,
                  peer.UTF8String);
    }
    FnDiagLog("snapshot latest_socket errno=%d event=%s",
              latestErrno,
              latestSocket.UTF8String);
    FnDiagLog("snapshot latest_eos event=%s", latestEOS.UTF8String);
}

static void FnWriteSnapshot(NSString *marker) {
    FnDiagLog("snapshot begin marker=%s", marker.UTF8String);
    FnDiagLogRuntimeAddresses();
    FnDiagLogDataProbes();
    FnDiagDumpSocketPeers();
    FnDiagLog("snapshot ue_sanity skipped reason=no-final-ue-global-offsets");

    NSArray<NSString *> *ring = FnCopyDiagRing();
    FnDiagWriteLine([NSString stringWithFormat:
        @"snapshot diagnostics_ring begin count=%lu",
        (unsigned long)ring.count], NO);
    for (NSString *line in ring) {
        FnDiagWriteLine([NSString stringWithFormat:@"snapshot diagnostics_ring %@",
                                                   line], NO);
    }
    FnDiagWriteLine(@"snapshot diagnostics_ring end", NO);

    NSArray<NSString *> *fortniteTail = FnTailLines(FnFortniteLogPath(), 200);
    FnDiagWriteLine([NSString stringWithFormat:
        @"snapshot fortnite_log_tail begin count=%lu path=%@",
        (unsigned long)fortniteTail.count,
        FnFortniteLogPath()], NO);
    for (NSString *line in fortniteTail) {
        FnDiagWriteLine([NSString stringWithFormat:@"snapshot fortnite_log %@", line],
                        NO);
    }
    FnDiagWriteLine(@"snapshot fortnite_log_tail end", NO);
    FnDiagLog("snapshot end marker=%s", marker.UTF8String);
}

static void FnWriteLightSnapshot(NSString *marker) {
    FnDiagLog("light_snapshot begin marker=%s", marker.UTF8String);
    FnDiagDumpSocketPeers();

    NSArray<NSString *> *fortniteTail = FnTailLines(FnFortniteLogPath(), 80);
    FnDiagWriteLine([NSString stringWithFormat:
        @"light_snapshot fortnite_log_tail begin count=%lu path=%@",
        (unsigned long)fortniteTail.count,
        FnFortniteLogPath()], NO);
    for (NSString *line in fortniteTail) {
        FnDiagWriteLine([NSString stringWithFormat:@"light_snapshot fortnite_log %@",
                                                   line], NO);
    }
    FnDiagWriteLine(@"light_snapshot fortnite_log_tail end", NO);
    FnLogBroadcastProbeSample(marker.UTF8String, NO);
    FnDiagLog("light_snapshot end marker=%s", marker.UTF8String);
}

static NSString *FnJoinSnapshotMarker(NSString *base) {
    return [NSString stringWithFormat:@"%@_attempt_%llu",
                                      base,
                                      (unsigned long long)gFnJoinAttempt];
}

static void FnScheduleJoinCheckpoints(uint64_t attempt) {
    const int seconds[] = {5, 12, 18};
    for (size_t index = 0; index < sizeof(seconds) / sizeof(seconds[0]); index++) {
        int delay = seconds[index];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                     (int64_t)delay * NSEC_PER_SEC),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
                       ^{
            if (gFnJoinAttempt != attempt || gFnPostKickSnapshotDone) {
                return;
            }
            NSString *marker = [NSString stringWithFormat:
                @"pre_kick_checkpoint_%ds_attempt_%llu",
                delay,
                (unsigned long long)attempt];
            FnWriteLightSnapshot(marker);
        });
    }
}

static BOOL FnLineContainsAny(NSString *line,
                              NSArray<NSString *> *patterns,
                              NSString **matched) {
    for (NSString *pattern in patterns) {
        if ([line rangeOfString:pattern].location != NSNotFound) {
            if (matched) {
                *matched = pattern;
            }
            return YES;
        }
    }
    return NO;
}

static void FnProcessFortniteLogLine(NSString *line) {
    static NSArray<NSString *> *secondaryPatterns;
    static NSArray<NSString *> *postFailurePatterns;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        secondaryPatterns = @[
            @"JoinInternetSession",
            @"JoinSessionUrl request complete",
            @"Contentbeacon RequestConnection",
            @"ContentBeacon",
            @"FortContentBeaconClientV2",
            @"ClientSetClientReadiness",
            @"ClientReadiness",
            @"ServerOnClientError",
            @"ServerAckModuleUpdate",
            @"ServerRegisterClient",
            @"AdditionalContent",
            @"PakFile",
            @"OldPhase =",
            @"MatchStartMissedTime",
        ];
        postFailurePatterns = @[
            @"ClientWasKicked",
            @"KickPlayerPakFileViolation",
            @"NMT_CloseReason",
        ];
    });

    if ([line rangeOfString:@"Welcomed by server"].location != NSNotFound) {
        FnDiagLog("fortnite primary_trigger pattern=\"Welcomed by server\" line=%s",
                  line.UTF8String);
        if (!gFnServerSnapshotDone || gFnPostKickSnapshotDone) {
            gFnJoinAttempt++;
            gFnServerSnapshotDone = YES;
            gFnPostKickSnapshotDone = NO;
            FnDiagLog("join_attempt begin attempt=%llu",
                      (unsigned long long)gFnJoinAttempt);
            FnStartBroadcastProbeSampler();
            FnDumpObjCRuntimeServerJoinClasses(@"welcomed_by_server");
            FnWriteSnapshot(FnJoinSnapshotMarker(@"server_connected_detected"));
            FnScheduleJoinCheckpoints(gFnJoinAttempt);
        }
        return;
    }

    NSString *matched = nil;
    if (FnLineContainsAny(line, secondaryPatterns, &matched)) {
        FnDiagLog("fortnite secondary_signal pattern=\"%s\" line=%s",
                  matched.UTF8String,
                  line.UTF8String);
    }

    matched = nil;
    if (FnLineContainsAny(line, postFailurePatterns, &matched)) {
        FnDiagLog("fortnite post_failure_signal pattern=\"%s\" line=%s",
                  matched.UTF8String,
                  line.UTF8String);
        if (!gFnPostKickSnapshotDone) {
            if (!gFnServerSnapshotDone) {
                gFnJoinAttempt++;
                gFnServerSnapshotDone = YES;
                FnDiagLog("join_attempt inferred_from_failure attempt=%llu",
                          (unsigned long long)gFnJoinAttempt);
            }
            gFnPostKickSnapshotDone = YES;
            FnLogBroadcastProbeSample("post_failure_signal", YES);
            FnLogBroadcastProbeWindow("post_failure_signal", YES);
            FnWriteSnapshot(FnJoinSnapshotMarker(@"post_kick_detected"));
            FnStopBroadcastProbeSampler("post_kick_detected");
        }
    }
}

static void FnConsumeFortniteLogData(NSMutableData *pending, NSData *data) {
    if (data.length == 0) {
        return;
    }

    [pending appendData:data];
    NSString *text = [[NSString alloc] initWithData:pending
                                           encoding:NSUTF8StringEncoding];
    if (!text) {
        [pending setLength:0];
        return;
    }

    BOOL complete = [text hasSuffix:@"\n"] || [text hasSuffix:@"\r"];
    NSArray<NSString *> *parts =
        [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    NSUInteger count = parts.count;
    NSUInteger completeCount = complete ? count : (count > 0 ? count - 1 : 0);
    for (NSUInteger index = 0; index < completeCount; index++) {
        NSString *line = parts[index];
        if (line.length > 0) {
            FnProcessFortniteLogLine(line);
        }
    }

    NSString *tail = complete ? @"" : parts.lastObject ?: @"";
    NSData *tailData = [tail dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    [pending setData:tailData];
}

static void FnFortniteLogWatchdog(void) {
    NSString *path = FnFortniteLogPath();
    NSMutableData *pending = [[NSMutableData alloc] init];
    unsigned long long offset = 0;
    BOOL reportedMissing = NO;
    BOOL initializedOffset = NO;

    FnDiagLog("fortnite watchdog start path=%s", path.UTF8String);
    while (true) {
        @autoreleasepool {
            NSDictionary<NSFileAttributeKey, id> *attrs =
                [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
            NSNumber *sizeNumber = attrs[NSFileSize];
            if (!sizeNumber) {
                if (!reportedMissing) {
                    FnDiagLog("fortnite watchdog missing_log path=%s", path.UTF8String);
                    reportedMissing = YES;
                }
                [NSThread sleepForTimeInterval:2.0];
                continue;
            }

            reportedMissing = NO;
            unsigned long long size = sizeNumber.unsignedLongLongValue;
            if (!initializedOffset) {
                offset = size > (256 * 1024) ? size - (256 * 1024) : 0;
                initializedOffset = YES;
                FnDiagLog("fortnite watchdog attached size=%llu initial_offset=%llu",
                          size,
                          offset);
            }
            if (size < offset) {
                FnDiagLog("fortnite watchdog rotated old_offset=%llu new_size=%llu",
                          offset,
                          size);
                offset = 0;
                [pending setLength:0];
            }
            if (size > offset) {
                NSFileHandle *handle =
                    [NSFileHandle fileHandleForReadingAtPath:path];
                if (handle) {
                    [handle seekToFileOffset:offset];
                    NSData *data = [handle readDataToEndOfFile];
                    offset = [handle offsetInFile];
                    [handle closeFile];
                    FnConsumeFortniteLogData(pending, data);
                }
            }
        }
        [NSThread sleepForTimeInterval:1.0];
    }
}

static void FnInstallHooks(void) {
    struct rebinding rebindings[] = {
        {"connect", (void *)fn_connect, (void **)&orig_connect_fn},
        {"send", (void *)fn_send, (void **)&orig_send_fn},
        {"sendto", (void *)fn_sendto, (void **)&orig_sendto_fn},
        {"recv", (void *)fn_recv, (void **)&orig_recv_fn},
        {"recvfrom", (void *)fn_recvfrom, (void **)&orig_recvfrom_fn},
        {"open", (void *)fn_open, (void **)&orig_open_fn},
        {"openat", (void *)fn_openat, (void **)&orig_openat_fn},
        {"stat", (void *)fn_stat, (void **)&orig_stat_fn},
        {"lstat", (void *)fn_lstat, (void **)&orig_lstat_fn},
        {"access", (void *)fn_access, (void **)&orig_access_fn},
        {"rename", (void *)fn_rename, (void **)&orig_rename_fn},
        {"unlink", (void *)fn_unlink, (void **)&orig_unlink_fn},
        {"mmap", (void *)fn_mmap, (void **)&orig_mmap_fn},
        {"write", (void *)fn_write, (void **)&orig_write_fn},
        {"EOS_Auth_Login", (void *)fn_EOS_Auth_Login,
         (void **)&orig_EOS_Auth_Login_fn},
        {"EOS_Connect_Login", (void *)fn_EOS_Connect_Login,
         (void **)&orig_EOS_Connect_Login_fn},
        {"EOS_EResult_ToString", (void *)fn_EOS_EResult_ToString,
         (void **)&orig_EOS_EResult_ToString_fn},
    };
    int result = rebind_symbols(rebindings,
                                sizeof(rebindings) / sizeof(rebindings[0]));
    FnDiagLog("fishhook installed result=%d", result);
    FnInstallFunctionProbes();
}

void FnServerJoinDiagnosticsInstall(void) {
    if (__sync_lock_test_and_set(&gFnDiagInstalled, 1)) {
        return;
    }

    FnDiagInitState();
    FnDiagLog("install begin diagnostics=enabled");
    FnDiagLog("log path=%s", [FnDiagLogPath() UTF8String]);
    FnDiagLogDyldInventory();
    FnDiagLogRuntimeAddresses();
    FnDumpObjCRuntimeServerJoinClasses(@"install");
    FnInstallHooks();

    dispatch_queue_t queue =
        dispatch_queue_create("com.fnmactweak.server-join-watchdog",
                              DISPATCH_QUEUE_SERIAL);
    dispatch_async(queue, ^{
        FnFortniteLogWatchdog();
    });
    FnDiagLog("install end diagnostics=enabled");
}

#else

void FnServerJoinDiagnosticsInstall(void) {
}

#endif
