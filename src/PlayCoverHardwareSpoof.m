#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <errno.h>
#import <sys/sysctl.h>
#import <string.h>

#import "../lib/fishhook.h"

#define DEVICE_MODEL "iPad17,4"
#define OEM_ID "A3361"

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;

static int copy_c_string(void *oldp, size_t *oldlenp, const char *value) {
    size_t needed = strlen(value) + 1;
    if (oldlenp) {
        if (!oldp) {
            *oldlenp = needed;
            return 0;
        }
        if (*oldlenp < needed) {
            errno = ENOMEM;
            return -1;
        }
        memcpy(oldp, value, needed);
        *oldlenp = needed;
    }
    return 0;
}

static int spoofed_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (namelen >= 2 && name && name[0] == CTL_HW) {
        if (name[1] == HW_MACHINE || name[1] == HW_MODEL) {
            return copy_c_string(oldp, oldlenp, DEVICE_MODEL);
        }
#ifdef HW_PRODUCT
        if (name[1] == HW_PRODUCT) {
            return copy_c_string(oldp, oldlenp, DEVICE_MODEL);
        }
#endif
#ifdef HW_TARGET
        if (name[1] == HW_TARGET) {
            return copy_c_string(oldp, oldlenp, OEM_ID);
        }
#endif
    }
    return orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
}

static int spoofed_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (name) {
        if (!strcmp(name, "hw.machine") || !strcmp(name, "hw.model") || !strcmp(name, "hw.product")) {
            return copy_c_string(oldp, oldlenp, DEVICE_MODEL);
        }
        if (!strcmp(name, "hw.target")) {
            return copy_c_string(oldp, oldlenp, OEM_ID);
        }
    }
    return orig_sysctlbyname ? orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
}

static NSString *spoofed_device_model(id self, SEL _cmd) {
    return @"iPad";
}

static NSString *spoofed_device_name(id self, SEL _cmd) {
    return @"iPad";
}

static NSString *spoofed_system_name(id self, SEL _cmd) {
    return @"iPadOS";
}

static NSString *spoofed_system_version(id self, SEL _cmd) {
    return @"26.0";
}

static long long spoofed_user_interface_idiom(id self, SEL _cmd) {
    return 1; // UIUserInterfaceIdiomPad
}

static unsigned long long spoofed_physical_memory(id self, SEL _cmd) {
    return 8ULL * 1024ULL * 1024ULL * 1024ULL;
}

static void replace_instance_method(Class cls, SEL sel, IMP imp, const char *types) {
    if (!cls || !sel || !imp) {
        return;
    }
    Method method = class_getInstanceMethod(cls, sel);
    if (method) {
        method_setImplementation(method, imp);
    } else {
        class_addMethod(cls, sel, imp, types);
    }
}

__attribute__((constructor))
static void install_playcover_hardware_spoof(void) {
    struct rebinding rebindings[] = {
        {"sysctl", (void *)spoofed_sysctl, (void **)&orig_sysctl},
        {"sysctlbyname", (void *)spoofed_sysctlbyname, (void **)&orig_sysctlbyname},
    };
    rebind_symbols(rebindings, 2);

    Class deviceClass = NSClassFromString(@"UIDevice");
    replace_instance_method(deviceClass, @selector(model), (IMP)spoofed_device_model, "@@:");
    replace_instance_method(deviceClass, @selector(localizedModel), (IMP)spoofed_device_model, "@@:");
    replace_instance_method(deviceClass, @selector(name), (IMP)spoofed_device_name, "@@:");
    replace_instance_method(deviceClass, @selector(systemName), (IMP)spoofed_system_name, "@@:");
    replace_instance_method(deviceClass, @selector(systemVersion), (IMP)spoofed_system_version, "@@:");
    replace_instance_method(deviceClass, NSSelectorFromString(@"userInterfaceIdiom"), (IMP)spoofed_user_interface_idiom, "q@:");

    Class processInfoClass = NSClassFromString(@"NSProcessInfo");
    replace_instance_method(processInfoClass, @selector(physicalMemory), (IMP)spoofed_physical_memory, "Q@:");

    NSLog(@"[FnHardwareSpoof] installed model=%s oem=%s", DEVICE_MODEL, OEM_ID);
}
