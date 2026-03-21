// =============================================================================
//  ue_reflection.h — FnMacTweak
//  Unreal Engine 5 reflection layer: access UObjects by class/property NAME,
//  not hardcoded memory offsets. Stable across Fortnite updates.
//
//  HOW IT WORKS:
//  The binary is unencrypted (cryptid=0). We walk __TEXT,__init_offsets to
//  locate UObjectProcessRegistrants → ProcessNewlyLoadedUObjects, then decode
//  ARM64 ADRP+ADD instructions to extract the GUObjectArray pointer.
//  FNamePool is found via the invariant that Blocks[0]+2 == 'N' ("None\0").
//
//  USAGE:
//  Call UERef_Init() after UIApplicationDidFinishLaunchingNotification.
//  Call UERef_LogDiagnostics() to confirm it found everything.
// =============================================================================

#pragma once
#import <Foundation/Foundation.h>

// ── Core UE5 structs (minimal subset needed for reflection) ───────────────────

// One slot in a GUObjectArray chunk (24 bytes in UE5)
typedef struct {
    void    *Object;            // UObject* — offset 0x00
    int32_t  Flags;             // offset 0x08
    int32_t  ClusterRootIndex;  // offset 0x0C
    int32_t  SerialNumber;      // offset 0x10
    int32_t  _pad;              // offset 0x14 (alignment)
} FUObjectItem;

// GUObjectArray — chunked fixed-size object pool (UE5)
#define UOBJECTARRAY_CHUNK_SIZE 65536   // 2^16 objects per chunk
#define UOBJECTARRAY_MAX_CHUNKS  128

typedef struct {
    FUObjectItem **Objects;     // pointer to chunk pointer array — offset 0x00
    FUObjectItem  *PreAlloc;    // internal pre-alloc buffer — offset 0x08
    int32_t        MaxElements; // 2097152 (0x200000) in UE5 — offset 0x10
    int32_t        NumElements; // current live count — offset 0x14
    int32_t        MaxChunks;   // 128 — offset 0x18
    int32_t        NumChunks;   // current chunk count — offset 0x1C
} FChunkedFixedUObjectArray;

// Minimal UObjectBase field layout (UE5 standard offsets)
typedef struct {
    void    *vtable;         // offset 0x00
    int32_t  ObjectFlags;    // offset 0x08  (EObjectFlags)
    int32_t  InternalIndex;  // offset 0x0C  (index in GUObjectArray)
    void    *ClassPrivate;   // offset 0x10  (UClass*)
    uint32_t NameIndex;      // offset 0x18  (FName.ComparisonIndex)
    uint32_t NameDisplayIdx; // offset 0x1C  (FName.DisplayIndex)
    int32_t  NameNumber;     // offset 0x20  (FName.Number)
    void    *OuterPrivate;   // offset 0x24  (UObject* outer)
} UObjectBase_Layout;

// ── Public API ────────────────────────────────────────────────────────────────

#ifdef __cplusplus
extern "C" {
#endif

/// Find GUObjectArray and FNamePool. Call AFTER UIApplicationDidFinishLaunching.
/// Safe to call multiple times — subsequent calls are no-ops.
/// Returns YES on success, NO if the scan fails.
BOOL       UERef_Init(void);

/// Returns YES after a successful UERef_Init().
BOOL       UERef_IsReady(void);

/// Number of live UObjects (GUObjectArray.NumElements).
NSUInteger UERef_ObjectCount(void);

/// Raw UObject* at global index. Returns NULL for invalid/freed slots.
void*      UERef_GetObject(NSUInteger index);

/// Resolve an object's FName to an NSString. Returns nil if FNamePool not found.
NSString*  UERef_GetObjectName(void* uobject);

/// Class name of an object (classPrivate→FName). Returns nil on failure.
NSString*  UERef_GetObjectClassName(void* uobject);

/// Find first object whose class+outer path matches fullPath.
/// Example: "Class /Script/Engine.GameEngine"
/// Returns NULL if not found or if names are unavailable.
void*      UERef_FindObject(const char* fullPath);

/// All objects whose class name (short name, no package path) matches className.
/// Example: "FortGameModeAthena"
/// Returns autoreleased NSArray of raw void* pointers. Returns nil if not ready.
NSArray*   UERef_GetAllObjectsOfClass(const char* className);

/// Log internal state to os_log: pointers, object count, first 10 resolved names.
void       UERef_LogDiagnostics(void);

#ifdef __cplusplus
}
#endif
