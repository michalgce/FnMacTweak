// =============================================================================
//  ue_reflection.m — FnMacTweak
//  Unreal Engine 5 reflection layer implementation.
//
//  DISCOVERY CHAIN (zero hardcoded offsets):
//  1. Walk Mach-O load commands → record section VA/size ranges
//  2. Scan __TEXT,__cstring for "UObjectProcessRegistrants\0"
//  3. Scan __TEXT,__init_offsets entries; decode BL targets; check ADRP vs string VA
//     → finds UObjectProcessRegistrants function
//  4. Scan UObjectProcessRegistrants body for far BL
//     → finds ProcessNewlyLoadedUObjects function
//  5. Scan ProcessNewlyLoadedUObjects body for ADRP+ADD pointing into __DATA
//     → extracts GUObjectArray pointer; validate struct fields
//  6. Scan __DATA near GUObjectArray for FNamePool (validate Blocks[0]+2 == 'N')
// =============================================================================

#import "../lib/ue_reflection.h"
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <os/log.h>
#import <string.h>
#import <stdint.h>
#import <dlfcn.h>

// os_log redacts %p / %d values as <private> in third-party processes.
// NSLog goes through ASL/unified log without redaction.
#define UELog(fmt, ...) NSLog(@"[UERef] " fmt, ##__VA_ARGS__)

// ── Internal state ─────────────────────────────────────────────────────────────
static FChunkedFixedUObjectArray *gObjectArray  = NULL;
static uint8_t                  **gNameBlocks   = NULL;  // FNamePool.Blocks[]
static uint32_t                   gNameBlockCnt = 0;
static BOOL                       gReady        = NO;
static BOOL                       gAttempted    = NO;

// Recorded segment/section ranges (used for bounds-checking all dereferences)
static uintptr_t gText_start   = 0, gText_size   = 0;
static uintptr_t gCstr_start   = 0, gCstr_size   = 0;
static uintptr_t gInitOff_start= 0, gInitOff_size= 0;
static uintptr_t gData_start   = 0, gData_size   = 0;

// ── Bounds helpers ────────────────────────────────────────────────────────────
static inline BOOL in_text(uintptr_t va) {
    return va >= gText_start && va < (gText_start + gText_size);
}
static inline BOOL in_data(uintptr_t va) {
    return va >= gData_start && va < (gData_start + gData_size);
}
static inline BOOL ptr_readable(const void* p, size_t len) {
    uintptr_t va = (uintptr_t)p;
    return (va > 0x1000) && (va + len > va); // basic sanity only
}

// ── ARM64 instruction decoders ────────────────────────────────────────────────

// Returns target VA of a BL at `pc`, or 0 if not a BL.
static uintptr_t decode_bl(const uint32_t *pc) {
    uint32_t w = *pc;
    if ((w & 0xFC000000) != 0x94000000) return 0;
    int32_t imm = (int32_t)(w << 6) >> 6; // sign-extend 26-bit immediate
    return (uintptr_t)pc + (uintptr_t)((intptr_t)imm * 4);
}

// Returns page address of ADRP at `pc` for register Xn, or 0 if not ADRP.
static uintptr_t decode_adrp_page(const uint32_t *pc) {
    uint32_t w = *pc;
    if ((w & 0x9F000000) != 0x90000000) return 0;
    uint32_t immhi = (w >> 5)  & 0x7FFFF;
    uint32_t immlo = (w >> 29) & 0x3;
    int64_t  imm   = (int64_t)((immhi << 2) | immlo);
    if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1); // sign-extend 21 bits
    return ((uintptr_t)pc & ~(uintptr_t)0xFFF) + (uintptr_t)(imm * 4096);
}

// Returns the ADD immediate (#imm12) from an ADD Xd, Xn, #imm instruction,
// or -1 if the word is not an ADD-immediate.
static int32_t decode_add_imm(uint32_t w) {
    // ADD (immediate) 64-bit: sf=1, op=0, S=0 → 0x91000000 mask 0xFFC00000
    if ((w & 0xFFC00000) != 0x91000000) return -1;
    return (int32_t)((w >> 10) & 0xFFF);
}

// Returns Xn register number of an ADRP instruction.
static uint32_t adrp_reg(uint32_t w) { return w & 0x1F; }

// Returns Xn register number (source) of an ADD-immediate.
static uint32_t add_src_reg(uint32_t w) { return (w >> 5) & 0x1F; }

// ── Phase 1: Mach-O section map ───────────────────────────────────────────────
static BOOL build_section_map(void) {
    const struct mach_header_64 *hdr = NULL;
    intptr_t slide = 0;

    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "FortniteClient")) {
            hdr   = (const struct mach_header_64 *)_dyld_get_image_header(i);
            slide = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }
    if (!hdr) { UELog("FAILED phase 1: FortniteClient image not found"); return NO; }

    const struct load_command *lc = (const struct load_command *)((uintptr_t)hdr + sizeof(*hdr));
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            BOOL isText = (strncmp(seg->segname, "__TEXT", 6) == 0);
            BOOL isData = (strncmp(seg->segname, "__DATA", 6) == 0) &&
                          (strncmp(seg->segname, "__DATA_CONST", 12) != 0);

            if (isText) { gText_start = (uintptr_t)(seg->vmaddr + slide); gText_size = seg->vmsize; }
            if (isData) { gData_start = (uintptr_t)(seg->vmaddr + slide); gData_size = seg->vmsize; }

            const struct section_64 *sec = (const struct section_64 *)((uintptr_t)seg + sizeof(*seg));
            for (uint32_t s = 0; s < seg->nsects; s++, sec++) {
                uintptr_t va = (uintptr_t)(sec->addr + slide);
                if (strncmp(sec->sectname, "__cstring",      9)  == 0 && isText)
                    { gCstr_start = va; gCstr_size = sec->size; }
                if (strncmp(sec->sectname, "__init_offsets", 14) == 0 && isText)
                    { gInitOff_start = va; gInitOff_size = sec->size; }
            }
        }
        lc = (const struct load_command *)((uintptr_t)lc + lc->cmdsize);
    }

    if (!gText_start || !gData_start || !gCstr_start || !gInitOff_start) {
        UELog("FAILED phase 1: missing sections (text=%p data=%p cstr=%p init=%p)",
              (void*)gText_start, (void*)gData_start, (void*)gCstr_start, (void*)gInitOff_start);
        return NO;
    }
    UELog("Sections mapped — text=%p data=%p cstr=%p init_offsets=%p",
          (void*)gText_start, (void*)gData_start, (void*)gCstr_start, (void*)gInitOff_start);
    return YES;
}

// ── Phase 2: Find "UObjectProcessRegistrants" string ─────────────────────────
static uintptr_t find_uobjreg_string(void) {
    static const char kTarget[] = "UObjectProcessRegistrants";
    size_t tlen = sizeof(kTarget); // includes null terminator
    const uint8_t *base = (const uint8_t *)gCstr_start;
    for (size_t i = 0; i + tlen <= gCstr_size; i++) {
        if (memcmp(base + i, kTarget, tlen) == 0) {
            uintptr_t va = gCstr_start + i;
            UELog("Found 'UObjectProcessRegistrants' string at %p", (void*)va);
            return va;
        }
    }
    UELog("FAILED phase 2: 'UObjectProcessRegistrants' string not found in __cstring");
    return 0;
}

// ── Phase 3: Find UObjectProcessRegistrants function ─────────────────────────
// Each __init_offsets entry is a self-relative signed 32-bit offset:
//   fn_va = entry_own_va + (int32_t)entry_value
//
// UE5 registration pattern — string is argument in the init function itself:
//   _init_xxxx:
//       ADRP X0, <page of "UObjectProcessRegistrants">
//       ADD  X0, X0, #offset
//       BL   RegisterDeferred
//
// Strategy: for each init fn, check its body directly for ADRP on string page.
// Fallback: also check bodies of BL targets (covers older/variant patterns).
static uintptr_t find_uobjreg_fn(uintptr_t str_va) {
    uintptr_t str_page = str_va & ~(uintptr_t)0xFFF;
    const int32_t *entries = (const int32_t *)gInitOff_start;
    uint32_t count = (uint32_t)(gInitOff_size / sizeof(int32_t));

    for (uint32_t i = 0; i < count; i++) {
        // Self-relative pointer: offset is from the entry's own address
        uintptr_t entry_va = gInitOff_start + i * sizeof(int32_t);
        uintptr_t fn = entry_va + (uintptr_t)(intptr_t)entries[i];
        if (!in_text(fn)) continue;

        const uint32_t *code = (const uint32_t *)fn;

        // Pass 1: scan init function body directly for ADRP on string page
        for (int j = 0; j < 100; j++) {
            if (!ptr_readable(code + j, 4)) break;
            uintptr_t page = decode_adrp_page(code + j);
            if (page == str_page) {
                UELog("UObjectProcessRegistrants found at %p (init_offsets[%u], direct)",
                      (void*)fn, i);
                return fn;
            }
        }

        // Pass 2 (fallback): check BL targets' bodies
        for (int j = 0; j < 100; j++) {
            if (!ptr_readable(code + j, 4)) break;
            uintptr_t bl_target = decode_bl(code + j);
            if (!bl_target || !in_text(bl_target)) continue;
            const uint32_t *inner = (const uint32_t *)bl_target;
            for (int k = 0; k < 100; k++) {
                if (!ptr_readable(inner + k, 4)) break;
                uintptr_t page = decode_adrp_page(inner + k);
                if (page == str_page) {
                    UELog("UObjectProcessRegistrants found at %p (init_offsets[%u], via BL)",
                          (void*)bl_target, i);
                    return bl_target;
                }
            }
        }
    }
    UELog("FAILED phase 3: UObjectProcessRegistrants not found in %u init_offsets entries", count);
    return 0;
}

// ── Phase 4: Find ProcessNewlyLoadedUObjects ──────────────────────────────────
// Scans UObjectProcessRegistrants body for the first far BL (target > fn + 1000)
// that lands in __text. That's ProcessNewlyLoadedUObjects.
static uintptr_t find_process_newly_loaded(uintptr_t uobjreg_fn) {
    const uint32_t *code = (const uint32_t *)uobjreg_fn;
    for (int i = 0; i < 200; i++) {
        if (!ptr_readable(code + i, 4)) break;
        uintptr_t target = decode_bl(code + i);
        if (!target || !in_text(target)) continue;
        // Must be a "far" call — at least 1000 bytes away (skips local helpers)
        intptr_t delta = (intptr_t)target - (intptr_t)uobjreg_fn;
        if (delta < 0) delta = -delta;
        if (delta < 1000) continue;
        UELog("ProcessNewlyLoadedUObjects found at %p", (void*)target);
        return target;
    }
    UELog("FAILED phase 4: ProcessNewlyLoadedUObjects not found");
    return 0;
}

// ── Phase 5: Extract and validate GUObjectArray ───────────────────────────────
static FChunkedFixedUObjectArray* find_gobjectarray(uintptr_t process_fn) {
    const uint32_t *code = (const uint32_t *)process_fn;
    for (int i = 0; i < 80; i++) {
        if (!ptr_readable(code + i, 8)) break;
        uintptr_t page = decode_adrp_page(code + i);
        if (!page || !in_data(page)) continue;

        // The next word should be an ADD using the same register
        uint32_t adrp_w = code[i];
        uint32_t add_w  = code[i + 1];
        if (!ptr_readable(code + i + 1, 4)) break;

        if (adrp_reg(adrp_w) != add_src_reg(add_w)) continue;
        int32_t add_imm = decode_add_imm(add_w);
        if (add_imm < 0) continue;

        uintptr_t candidate = page + (uintptr_t)add_imm;
        if (!in_data(candidate)) continue;

        // Validate as FChunkedFixedUObjectArray
        FChunkedFixedUObjectArray *arr = (FChunkedFixedUObjectArray *)candidate;
        if (!ptr_readable(arr, sizeof(*arr))) continue;
        if (!arr->Objects) continue;
        if (arr->MaxElements != 2097152)  continue;  // UE5 invariant
        if (arr->NumElements < 100)       continue;  // must have loaded objects
        if (arr->NumChunks  < 1 || arr->NumChunks  > UOBJECTARRAY_MAX_CHUNKS) continue;
        if (arr->MaxChunks  < 1 || arr->MaxChunks  > UOBJECTARRAY_MAX_CHUNKS) continue;

        UELog("GUObjectArray VALIDATED at %p — NumElements=%d MaxElements=%d NumChunks=%d",
              (void*)candidate, arr->NumElements, arr->MaxElements, arr->NumChunks);
        return arr;
    }
    UELog("FAILED phase 5: GUObjectArray not found in first 80 words of ProcessNewlyLoadedUObjects");
    return NULL;
}

// ── Phase 6: Find FNamePool ───────────────────────────────────────────────────
// Scans __DATA for a structure matching FNameEntryAllocator:
//   Blocks[0] is a heap pointer, and *(Blocks[0] + 2) == 'N' ("None\0" invariant).
// FNamePool = { RWLock(8) + CurrentBlock(4) + CurrentByteCursor(4) + Blocks[8192] }
// So Blocks array starts at FNamePool + 0x10.
#define FNAMEPOOL_BLOCKS_OFFSET 0x10
#define FNAMEPOOL_MAX_BLOCKS    8192

static BOOL find_fnamepool(void) {
    // Scan __DATA in 8-byte strides looking for the Blocks[0] pointer pattern.
    // We look for a pointer-to-pointer where the pointed-to region has 'N' at +2.
    const uintptr_t *data = (const uintptr_t *)gData_start;
    size_t words = gData_size / sizeof(uintptr_t);

    for (size_t i = 0; i + FNAMEPOOL_MAX_BLOCKS < words; i++) {
        uintptr_t candidate_blocks = gData_start + i * sizeof(uintptr_t);
        uintptr_t block0_ptr = data[i];

        // block0 must be a plausible heap pointer (not in text, not in data, non-null)
        if (!block0_ptr) continue;
        if (block0_ptr < 0x100000000ULL) continue; // arm64 heap is high
        if (in_text(block0_ptr) || in_data(block0_ptr)) continue;
        if (!ptr_readable((void*)block0_ptr, 8)) continue;

        // "None\0" invariant: *(block0 + 2) == 'N'
        const uint8_t *b0 = (const uint8_t *)block0_ptr;
        if (b0[2] != 'N') continue;
        // Extra sanity: check "one" follows
        if (b0[3] != 'o' || b0[4] != 'n' || b0[5] != 'e') continue;

        // Looks good. FNamePool base = candidate_blocks - FNAMEPOOL_BLOCKS_OFFSET
        // Cache the blocks array pointer and count how many non-NULL blocks there are.
        const uintptr_t *blocks = (const uintptr_t *)candidate_blocks;
        uint32_t block_count = 0;
        for (uint32_t b = 0; b < FNAMEPOOL_MAX_BLOCKS; b++) {
            if (!blocks[b]) break;
            block_count++;
        }
        if (block_count == 0) continue;

        // Allocate our cache array
        gNameBlocks = (uint8_t **)malloc(block_count * sizeof(uint8_t*));
        if (!gNameBlocks) continue;
        for (uint32_t b = 0; b < block_count; b++) {
            gNameBlocks[b] = (uint8_t *)blocks[b];
        }
        gNameBlockCnt = block_count;

        UELog("FNamePool found at data+%zu — %u blocks, Names[0]='%.8s'",
              i * sizeof(uintptr_t), block_count, b0 + 2);
        return YES;
    }
    UELog("FNamePool not found — GetObjectName() will return nil (non-fatal)");
    return NO;
}

// ── FName resolution ──────────────────────────────────────────────────────────
static const char* fname_to_cstr(uint32_t comparison_index) {
    if (!gNameBlocks) return NULL;
    uint32_t block_idx    = comparison_index >> 16;
    uint32_t block_offset = (comparison_index & 0xFFFF) << 1;
    if (block_idx >= gNameBlockCnt) return NULL;
    uint8_t *entry = gNameBlocks[block_idx] + block_offset;
    if (!ptr_readable(entry, 4)) return NULL;
    uint16_t header; memcpy(&header, entry, 2);
    if (header & 1) return NULL;  // wide string — skip in V1
    uint32_t len = header >> 6;
    if (len == 0 || len > 1023) return NULL;
    return (const char *)(entry + 2);
}

// ── UObjectBase helpers ───────────────────────────────────────────────────────
static inline UObjectBase_Layout* obj_layout(void* uobject) {
    return (UObjectBase_Layout *)uobject;
}

// ── GUObjectArray iteration helper ───────────────────────────────────────────
// Returns the UObject* at global index `idx`, or NULL.
static void* gobject_at(NSUInteger idx) {
    if (!gObjectArray || !gObjectArray->Objects) return NULL;
    if ((int32_t)idx >= gObjectArray->NumElements) return NULL;
    NSUInteger chunk = idx / UOBJECTARRAY_CHUNK_SIZE;
    NSUInteger slot  = idx % UOBJECTARRAY_CHUNK_SIZE;
    if ((int32_t)chunk >= gObjectArray->NumChunks) return NULL;
    FUObjectItem *ch = gObjectArray->Objects[chunk];
    if (!ch) return NULL;
    return ch[slot].Object;
}

// ── Public API ────────────────────────────────────────────────────────────────

BOOL UERef_Init(void) {
    if (gAttempted) return gReady;
    gAttempted = YES;

    UELog("Starting init...");

    if (!build_section_map())                              return NO;

    uintptr_t str_va     = find_uobjreg_string();
    if (!str_va)                                           return NO;

    uintptr_t uobjreg_fn = find_uobjreg_fn(str_va);
    if (!uobjreg_fn)                                       return NO;

    uintptr_t process_fn = find_process_newly_loaded(uobjreg_fn);
    if (!process_fn)                                       return NO;

    gObjectArray = find_gobjectarray(process_fn);
    if (!gObjectArray)                                     return NO;

    find_fnamepool();  // non-fatal if missing

    gReady = YES;
    UELog("READY — ObjectCount=%d FNamePool=%s",
          gObjectArray->NumElements, gNameBlocks ? "YES" : "NO (names unavailable)");
    return YES;
}

BOOL UERef_IsReady(void) { return gReady; }

NSUInteger UERef_ObjectCount(void) {
    if (!gReady || !gObjectArray) return 0;
    return (NSUInteger)gObjectArray->NumElements;
}

void* UERef_GetObject(NSUInteger index) {
    return gReady ? gobject_at(index) : NULL;
}

NSString* UERef_GetObjectName(void* uobject) {
    if (!uobject || !gNameBlocks) return nil;
    if (!ptr_readable(uobject, sizeof(UObjectBase_Layout))) return nil;
    UObjectBase_Layout *lo = obj_layout(uobject);
    const char *cstr = fname_to_cstr(lo->NameIndex);
    if (!cstr) return nil;
    return [NSString stringWithUTF8String:cstr];
}

NSString* UERef_GetObjectClassName(void* uobject) {
    if (!uobject || !gNameBlocks) return nil;
    if (!ptr_readable(uobject, sizeof(UObjectBase_Layout))) return nil;
    void *cls = obj_layout(uobject)->ClassPrivate;
    if (!cls || !ptr_readable(cls, sizeof(UObjectBase_Layout))) return nil;
    const char *cstr = fname_to_cstr(obj_layout(cls)->NameIndex);
    if (!cstr) return nil;
    return [NSString stringWithUTF8String:cstr];
}

void* UERef_FindObject(const char* fullPath) {
    if (!gReady || !fullPath || !gNameBlocks) return NULL;
    NSString *target = [NSString stringWithUTF8String:fullPath];
    NSUInteger count = (NSUInteger)gObjectArray->NumElements;

    for (NSUInteger i = 0; i < count; i++) {
        void *obj = gobject_at(i);
        if (!obj || !ptr_readable(obj, sizeof(UObjectBase_Layout))) continue;

        NSString *cls  = UERef_GetObjectClassName(obj);
        NSString *name = UERef_GetObjectName(obj);
        if (!cls || !name) continue;

        // Build simple "ClassName ObjectName" path for matching
        NSString *path = [NSString stringWithFormat:@"%@ %@", cls, name];
        if ([target isEqualToString:path] || [target isEqualToString:name]) {
            return obj;
        }
    }
    return NULL;
}

NSArray* UERef_GetAllObjectsOfClass(const char* className) {
    if (!gReady || !className || !gNameBlocks) return nil;
    NSString *target = [NSString stringWithUTF8String:className];
    NSMutableArray *result = [NSMutableArray array];
    NSUInteger count = (NSUInteger)gObjectArray->NumElements;

    @autoreleasepool {
        for (NSUInteger i = 0; i < count; i++) {
            void *obj = gobject_at(i);
            if (!obj || !ptr_readable(obj, sizeof(UObjectBase_Layout))) continue;
            NSString *cls = UERef_GetObjectClassName(obj);
            if (cls && [cls isEqualToString:target]) {
                [result addObject:[NSValue valueWithPointer:obj]];
            }
        }
    }
    return result;
}

void UERef_LogDiagnostics(void) {
    UELog("=== UERef Diagnostics ===");
    UELog("Ready:        %s", gReady ? "YES" : "NO");
    UELog("GUObjectArray: %p", (void*)gObjectArray);
    if (gObjectArray) {
        UELog("  NumElements: %d", gObjectArray->NumElements);
        UELog("  MaxElements: %d", gObjectArray->MaxElements);
        UELog("  NumChunks:   %d", gObjectArray->NumChunks);
    }
    UELog("FNamePool:    %s (%u blocks)", gNameBlocks ? "found" : "NOT found", gNameBlockCnt);

    if (!gReady) { UELog("=== end (not ready) ==="); return; }

    // Log first 10 resolvable object names
    NSUInteger count = (NSUInteger)gObjectArray->NumElements;
    int shown = 0;
    for (NSUInteger i = 0; i < count && shown < 10; i++) {
        void *obj = gobject_at(i);
        if (!obj) continue;
        NSString *cls  = UERef_GetObjectClassName(obj);
        NSString *name = UERef_GetObjectName(obj);
        if (cls && name) {
            UELog("  [%lu] %@ %@", (unsigned long)i, cls, name);
            shown++;
        }
    }

    // Sanity check: find GameEngine
    void *ge = UERef_FindObject("Class GameEngine");
    UELog("FindObject('Class GameEngine'): %s", ge ? "FOUND ✅" : "not found");
    UELog("=== end ===");
}
