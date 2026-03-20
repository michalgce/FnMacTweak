#import "./globals.h"

#import <GameController/GameController.h>
#import <UIKit/UIKit.h>
#import <string.h> // For memset

// Key for hiding/revealing mouse pointer
GCKeyCode TRIGGER_KEY;
GCKeyCode POPUP_KEY;

// Fortnite PC sensitivity settings
// OPTIMAL CONFIGURATION FOR PERFECT PC MATCH + ZERO INPUT LOSS
// Default: 6.4% base × 50% look/scope × 20.0 scale = balanced sensitivity
// These values provide a good starting point for most users
float BASE_XY_SENSITIVITY =
    6.4f; // X/Y-Axis (base) sensitivity (recommended: 6.4)
float LOOK_SENSITIVITY_X =
    50.0f; // Look Sensitivity X (hip-fire) (recommended: 50%)
float LOOK_SENSITIVITY_Y =
    50.0f; // Look Sensitivity Y (hip-fire) (recommended: 50%)
float SCOPE_SENSITIVITY_X =
    50.0f; // Scope Sensitivity X (ADS) (recommended: 50%)
float SCOPE_SENSITIVITY_Y =
    50.0f; // Scope Sensitivity Y (ADS) (recommended: 50%)

// macOS to PC conversion scale
// This factor converts macOS mouse deltas to match PC input scale
// Based on testing with various mice and DPI settings
// Recommended: 20.0 for balanced feel that matches PC Fortnite
float MACOS_TO_PC_SCALE = 20.0f; // Conversion factor (recommended: 20.0)

// Pre-calculated sensitivities for performance optimization
double hipSensitivityX = 0.0;
double hipSensitivityY = 0.0;
double adsSensitivityX = 0.0;
double adsSensitivityY = 0.0;

// Key remapping storage
NSMutableDictionary<NSNumber *, NSNumber *> *keyRemappings = nil;

// ULTRA-PERFORMANCE KEY REMAPPING - INLINE ARRAY LOOKUP
// Using direct array indexing instead of dictionary/function calls
// Overhead: 0 nanoseconds for non-remapped keys, ~2ns for remapped keys

// Advanced Custom Remaps array - indexed by GCKeyCode
// keyRemapArray[sourceKey] = targetKey (0 = no remap, -1 = blocked)
GCKeyCode keyRemapArray[256] = {0};

// Mouse button remap — zero-latency C array.
// Index = buttonCode - MOUSE_BUTTON_MIDDLE  (0=middle, 1=aux0, 2=aux1 ...)
// Value = target GCKeyCode (0 = no remap)
GCKeyCode mouseButtonRemapArray[MOUSE_REMAP_COUNT] = {0}; // Advanced Remaps
GCKeyCode mouseScrollRemapArray[MOUSE_SCROLL_COUNT] = {0}; // Scroll advanced remaps

// Fast cache for last lookup (helps with key repeats)
GCKeyCode lastLookupKey = 0;
GCKeyCode lastRemappedKey = 0;

// Function to recalculate sensitivities (call when settings change)
void recalculateSensitivities() {
  hipSensitivityX = (BASE_XY_SENSITIVITY / 100.0) *
                    (LOOK_SENSITIVITY_X / 100.0) * MACOS_TO_PC_SCALE;
  hipSensitivityY = (BASE_XY_SENSITIVITY / 100.0) *
                    (LOOK_SENSITIVITY_Y / 100.0) * MACOS_TO_PC_SCALE;
  adsSensitivityX = (BASE_XY_SENSITIVITY / 100.0) *
                    (SCOPE_SENSITIVITY_X / 100.0) * MACOS_TO_PC_SCALE;
  adsSensitivityY = (BASE_XY_SENSITIVITY / 100.0) *
                    (SCOPE_SENSITIVITY_Y / 100.0) * MACOS_TO_PC_SCALE;
}

// Load key remappings from persistent storage
void loadKeyRemappings() {
  if (!keyRemappings) {
    keyRemappings = [NSMutableDictionary dictionary];
  }

  // Clear the array first
  memset(keyRemapArray, 0, sizeof(keyRemapArray));
  memset(mouseButtonRemapArray, 0, sizeof(mouseButtonRemapArray));
  memset(mouseScrollRemapArray, 0, sizeof(mouseScrollRemapArray));

  NSDictionary *saved =
      [[NSUserDefaults standardUserDefaults] dictionaryForKey:kKeyRemapKey];
  [keyRemappings removeAllObjects]; // Always clear, even if saved is nil
  if (saved) {

    // Convert string keys back to NSNumber keys and populate array
    for (NSString *keyString in saved) {
      int sourceKey = [keyString intValue];
      NSNumber *targetValue = saved[keyString];
      GCKeyCode targetKey = (GCKeyCode)[targetValue integerValue];

      // Store in dictionary (for UI display)
      NSNumber *key = @(sourceKey);
      keyRemappings[key] = targetValue;

      if (sourceKey < 256) {
        // Keyboard key — fast lookup array
        keyRemapArray[sourceKey] = (targetKey == 0) ? (GCKeyCode)-1 : targetKey;
      } else if (sourceKey >= MOUSE_BUTTON_MIDDLE &&
                 sourceKey < MOUSE_BUTTON_MIDDLE + MOUSE_REMAP_COUNT) {
        // Mouse button — fast lookup array
        int idx = sourceKey - MOUSE_BUTTON_MIDDLE;
        mouseButtonRemapArray[idx] = targetKey;
      } else if (sourceKey >= MOUSE_SCROLL_UP &&
                 sourceKey < MOUSE_SCROLL_UP + MOUSE_SCROLL_COUNT) {
        // Scroll — fast lookup array
        int idx = sourceKey - MOUSE_SCROLL_UP;
        mouseScrollRemapArray[idx] = targetKey;
      }
    }
  }

  // Clear cache when remappings change
  lastLookupKey = 0;
  lastRemappedKey = 0;
}

// Save key remappings to persistent storage
// CRITICAL: This must be called after ANY change to keyRemappings dictionary
// to ensure remappings persist across app restarts
void saveKeyRemappings() {
  // Convert to serializable format
  NSMutableDictionary *serializableDict = [NSMutableDictionary dictionary];

  // Clear the array first
  memset(keyRemapArray, 0, sizeof(keyRemapArray));
  memset(mouseButtonRemapArray, 0, sizeof(mouseButtonRemapArray));
  memset(mouseScrollRemapArray, 0, sizeof(mouseScrollRemapArray));

  for (NSNumber *key in keyRemappings) {
    NSNumber *value = keyRemappings[key];
    NSString *keyString = [key stringValue];
    serializableDict[keyString] = value;

    int sourceKey = [key intValue];
    GCKeyCode targetKey = (GCKeyCode)[value integerValue];

    if (sourceKey < 256) {
      // Keyboard key — fast lookup array
      keyRemapArray[sourceKey] = (targetKey == 0) ? (GCKeyCode)-1 : targetKey;
    } else if (sourceKey >= MOUSE_BUTTON_MIDDLE &&
               sourceKey < MOUSE_BUTTON_MIDDLE + MOUSE_REMAP_COUNT) {
      // Mouse button — fast lookup array
      int idx = sourceKey - MOUSE_BUTTON_MIDDLE;
      mouseButtonRemapArray[idx] = targetKey;
    } else if (sourceKey >= MOUSE_SCROLL_UP &&
               sourceKey < MOUSE_SCROLL_UP + MOUSE_SCROLL_COUNT) {
      // Scroll — fast lookup array
      int idx = sourceKey - MOUSE_SCROLL_UP;
      mouseScrollRemapArray[idx] = targetKey;
    }
  }

  [[NSUserDefaults standardUserDefaults] setObject:serializableDict
                                            forKey:kKeyRemapKey];
  [[NSUserDefaults standardUserDefaults] synchronize]; // Force immediate save

  // Clear cache when remappings change
  lastLookupKey = 0;
  lastRemappedKey = 0;
}

BOOL isMouseLocked = false;

// BUILD mode setting (default: NO = ZERO BUILD mode)
BOOL isBuildModeEnabled = false;
BOOL isBorderlessModeEnabled = false;

// Red dot target indicator for BUILD mode
UIView *redDotIndicator = nil;
CGPoint redDotTargetPosition = {0, 0};
BOOL isRedDotDragging = false;

// UI and popup stuff
UIWindow *popupWindow = nil;
BOOL isPopupVisible = false;

// Key capture callback for popup
void (^keyCaptureCallback)(GCKeyCode keyCode) = nil;

// Mouse button capture callback for popup
void (^mouseButtonCaptureCallback)(int buttonCode) = nil;
