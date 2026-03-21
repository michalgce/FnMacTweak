# Fortnite iOS compat — input research notes

## What works and how

### GCVirtualController — left thumbstick + face buttons

`GCVirtualController` is created with `cfg.hidden = YES` (programmatic/headless mode).
The controller is connected after `UIApplicationDidFinishLaunchingNotification`.

**Thumbstick (movement):** `setPosition:forDirectionPadElement:` with `CGPoint(dx, dy)`
drives WASD movement correctly. Fortnite polls `extendedGamepad.leftThumbstick` every frame.

**Face buttons (reload etc.):** The public API `setValue:forButtonElement:` does NOT work —
it updates GCVirtualController's internal state but never propagates to `extendedGamepad`.
The private `_setValue:` method on `GCControllerButtonInput` must be called directly.
This updates the ivar and fires `valueChangedHandler`, which Fortnite responds to.

Working chain:
```
_setValue:(float) on GCControllerButtonInput
  → ivar updated → valueChangedHandler fires → Fortnite responds ✓
```

### NSEvent local keyboard monitor — keyboard events

Most actions work via keyboard events passed through to Fortnite:

| Key     | Action              | Works?                       |
|---------|---------------------|------------------------------|
| W/A/S/D | Movement (thumbstick) | ✅ via GCVirtualController  |
| Space   | Jump                | ✅ keyboard event            |
| Ctrl    | Crouch              | ✅ keyboard event            |
| E       | Use / Board         | ✅ keyboard event            |
| 1–5     | Weapon slots        | ✅ keyboard event            |
| R       | Reload              | ✅ via virtual ButtonX       |

### Reload — solved

- In **mobile HUD mode** (no controller): keyboard R worked for reload ✅
- After pressing WASD, Fortnite switches to **controller HUD mode**
- In controller HUD mode: keyboard R is not bound to reload — ignored by the game
- Solution: call `_setValue:` on `extendedGamepad.buttonX` (GCInputButtonX) when R is pressed
- `GCVirtualController.setValue:forButtonElement:` (public API) does NOT work — readback shows 0.0
- `GCControllerButtonInput._setValue:` (private) WORKS — updates value and fires handler ✓

## Input pipeline architecture

```
NSEvent monitor (local)
  ├── FlagsChanged (type 12) → Option key → mouse lock toggle
  ├── KeyDown/KeyUp (type 10/11)
  │     ├── nsVKToGC[128] → macOS VK code → GCKeyCode (USB HID)
  │     ├── POPUP_KEY (P) → opens/closes popup
  │     ├── WASD → GCVirtualController.setPosition:forDirectionPadElement:
  │     ├── R → GCControllerButtonInput._setValue: (ButtonX = reload)
  │     ├── Key remapping → synthesized NSEvent with different keyCode
  │     └── pass-through → Fortnite processes keyboard event
  └── (mouse events handled separately via sendEvent hook)

GCVirtualController (cfg.hidden=YES, programmatic mode)
  ├── GCInputLeftThumbstick
  │     └── setPosition:forDirectionPadElement: → works ✅
  └── GCInputButtonA/B/X/Y
        ├── setValue:forButtonElement: (public) → does NOT propagate ❌
        └── extendedGamepad.buttonX._setValue: (private) → works ✅
```

## nsVKToGC table — fixed mappings

The table had ~20 wrong mappings. Key fixes:

| VK | Key  | Was (wrong) | Fixed     |
|----|------|-------------|-----------|
| 23 | **5**    | 19 (P = popup!) | 34 (5) |
| 15 | **R**    | 18 (O)          | 21 (R) |
| 22 | 6    | 34 (5)          | 35 (6) |
| 40 | K    | 53 (`)          | 14 (K) |
| 44 | /    | 44 (Space!)     | 56 (/) |
| 53 | Esc  | 0 (missing)     | 41 (Esc) |

## Key findings about GCKeyboard

`GCKeyboardInput.setKeyChangedHandler:` is **never called** by current Fortnite.
The entire GCKeyboard input path is dead. All keyboard input goes through NSEvent monitors.
This is why the original KohlerVG tweak's WASD broke — it relied on GCKeyboard.
