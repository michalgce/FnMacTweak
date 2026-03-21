# 🎮 FnMacTweak

> **Play Fortnite on Mac the way it was meant to be played.**

FnMacTweak is a [Theos](https://theos.dev) tweak for **Fortnite iOS running on Apple Silicon Macs via Sideloadly**. It bridges the gap between touch-only iOS input and a full keyboard + mouse experience — giving you PC-accurate sensitivity, 120 FPS, proper mouse lock, and remappable controls, all without touching Fortnite's files.

This is a fork of **[@KohlerVG/FnMacTweak](https://github.com/KohlerVG/FnMacTweak)**, itself built on top of the original by **[@rt2746](https://github.com/rt2746)**. This fork fixes WASD movement (broken in recent Fortnite builds), corrects a large number of wrong key mappings, and adds working reload support in controller HUD mode.

---

## ✨ Features

| Feature | Description |
|---|---|
| 🖱️ **FPS Cursor Lock** | Lock/Unlock with **L⌥ + Left Click** for perfect FPS aiming. |
| ⌨️ **Full Keyboard Support** | WASD, reload, jump, crouch, weapon slots — all working, including in controller HUD mode. |
| ⚡ **120 FPS** | Play at up to 120 FPS on supported ProMotion screens. |
| 🎯 **PC-Accurate Sensitivity** | Matches Fortnite PC's nested sensitivity formula exactly. |
| 🏗️ **Build Mode** | Build and aim using a special draggable crosshair. ⚠️ *Work in progress — not fully functional yet.* |
| 🖥️ **Borderless Fullscreen** | Hide the macOS title bar and traffic lights for a clean full-screen view. |
| 🖱️ **Mouse Button Remapping** | Middle click and all auxiliary buttons are fully remappable. |
| 🔄 **Scroll Wheel Remapping** | Map scroll up/down to any key (e.g. weapon slots). |
| 🗂️ **Live Settings** | Press `P` in-game to customize everything on the fly. |

---

## 🚀 Getting Started

### Requirements
- Apple Silicon Mac (M1 or later)
- Fortnite iOS installed via **Sideloadly**
- [Theos](https://theos.dev/docs/installation) (to build from source)

### Installation (Pre-built)
Download the latest `FnMacTweak.dylib` from the [Releases](https://github.com/KohlerVG/FnMacTweak/releases/) page and inject it via Sideloadly → Advanced Options → Tweak Injection.

> **Welcome screen:** A welcome popup appears on first launch. Press **"Don't Show Again"** to dismiss it permanently for that version. It automatically re-appears whenever you install a new version, so you never miss what's changed.

### Building from Source
```bash
git clone https://github.com/YOUR_USERNAME/FnMacTweak.git
cd FnMacTweak
THEOS=~/theos make package FINALPACKAGE=1
```
Requires Theos to be installed and `$THEOS` pointing to your Theos directory.

---

## 🔧 What This Fork Fixes

The upstream [@KohlerVG/FnMacTweak](https://github.com/KohlerVG/FnMacTweak) stopped working correctly after a Fortnite update. This fork addresses three root causes:

### 1. WASD Movement Broken (GCKeyboard path dead)

**Problem:** The original tweak relied on `GCKeyboard.setKeyChangedHandler:` to detect WASD and drive movement. At some point Fortnite stopped calling this method entirely — the handler was never registered and WASD input was silently dropped.

**Fix:** WASD is now handled through `GCVirtualController`. A hidden virtual MFi controller (`cfg.hidden = YES`) is created at launch. W/A/S/D keystrokes update an internal state array and call `setPosition:forDirectionPadElement:` on the controller's left thumbstick in real time. Fortnite polls the thumbstick value every frame and responds correctly.

```
NSEvent KeyDown/Up → wasdState[] → setPosition:forDirectionPadElement: → Fortnite movement ✓
```

### 2. Wrong Key Mappings (nsVKToGC table)

**Problem:** The `nsVKToGC` table that converts macOS virtual key codes (Carbon `kVK_*`) to `GCKeyCode` (USB HID) had approximately 20 incorrect entries. Most notably:
- VK 23 (`5`) was mapped to `19` — the code for `P`, which opens the settings popup. Pressing `5` to switch weapons opened the popup instead.
- VK 15 (`R`) was mapped to `18` — the code for `O`, meaning reload was sending the wrong key.
- VK 44 (`/`) was mapped to `44` — the code for `Space`.

**Fix:** The entire table was audited against the USB HID Usage Tables (page 0x07) and all wrong entries were corrected.

### 3. Reload Not Working in Controller HUD Mode

**Problem:** When WASD is used, Fortnite switches from *mobile HUD mode* to *controller HUD mode*. In controller mode, the keyboard `R` binding for reload is removed — the game only accepts controller button input for reload. The public `GCVirtualController` API (`setValue:forButtonElement:`) appeared to set the button value but the underlying `extendedGamepad` value remained `0.0` — Fortnite never saw the press.

**Root cause:** `GCVirtualController.setValue:forButtonElement:` updates the virtual controller's internal state but does **not** propagate to `GCControllerButtonInput`'s ivar or fire `valueChangedHandler`. This is a limitation (or bug) of the public API.

**Fix:** Bypass the public API and call `_setValue:` directly on the `GCControllerButtonInput` object obtained from `extendedGamepad.buttonX`. This private method updates the ivar and fires `valueChangedHandler`, which Fortnite's input system responds to.

```
R keypress → GCControllerButtonInput._setValue:(1.0) → valueChangedHandler → reload ✓
```

### 4. Fortnite Keybinds System Removed

The popup previously had a "Fortnite Keybinds" tab that mapped actions (Forward, Reload, etc.) to keys. This system depended on the dead `GCKeyboard` path and had no effect. The tab and all associated backend code have been removed to keep the UI clean and the code honest.

---

## 🖱️ Mouse Lock

Mouse locking uses a single deliberate gesture for both lock and unlock:

| Action | Gesture |
|---|---|
| 🔒 **Lock** | Hold **L⌥** → **Left Click** |
| 🔓 **Unlock** | Hold **L⌥** → **Left Click** |

- Only the **first** left click per Option hold counts — extra clicks while Option is held are ignored.
- The lock click is fully suppressed — it will **not** fire a shot, place a build, or interact with the UI.
- Any active UI touches are cleared the moment Left Option is pressed, preventing stuck inputs.
- The `P` key always force-unlocks the mouse when opening the settings panel.

---

## ⌨️ Default Key Bindings

| Key | Action |
|---|---|
| W / A / S / D | Move (left thumbstick) |
| Space | Jump |
| Left Ctrl | Crouch |
| E | Use / Board vehicle |
| R | Reload |
| 1 – 5 | Weapon slots |
| L⌥ + Click | Lock / Unlock mouse |
| P | Open / Close settings |

All keys (except `L⌥` and `P`) are remappable via the **P → Key Remap** tab.

---

## 🎯 Sensitivity System

FnMacTweak replicates the **exact nested sensitivity formula** used by PC Fortnite:

```
effective = (Base ÷ 100) × (Look% ÷ 100) × Scale
```

| Setting | Default | What it does |
|---|---|---|
| `BASE_XY_SENSITIVITY` | 6.4 | Matches Fortnite's X/Y-Axis base sensitivity |
| `LOOK_SENSITIVITY_X/Y` | 50% | Hip-fire horizontal / vertical |
| `SCOPE_SENSITIVITY_X/Y` | 50% | ADS horizontal / vertical |
| `MACOS_TO_PC_SCALE` | 20.0 | Converts macOS mouse delta to PC units |

Sensitivities are **pre-calculated once at startup** and cached — no per-frame math overhead. Sub-pixel movements are accumulated with double precision and never lost.

Press `P` → **Sensitivity** tab to adjust live.

---

## ⌨️ Key Remapping

The **Advanced Custom Remaps** layer maps any key or mouse button to any other key. Remaps use **direct array lookups** (indexed by `GCKeyCode`) for ~2 ns overhead per keypress — effectively zero latency.

Press `P` → **Key Remap** tab to configure. Supports keyboard keys, middle click, auxiliary mouse buttons, and scroll directions.

---

## 🏗️ Build Mode

> ⚠️ **Work in progress** — Build Mode is not fully functional yet and requires further development. Behaviour may be unreliable.

Build Mode lets you use mouse clicks to build and edit just like on PC:

- **Right-Click (Hold)**: Aim down sights normally.
- **Left-Click**: Places builds or selects edits wherever the **Red Dot Crosshair** is placed.
- **Draggable Crosshair**: Open the `P` settings panel while Build Mode is on — the red dot appears on screen. Drag it to align with your crosshair. Position is saved automatically.

Toggle Build Mode in the **P** menu → **Build Mode** tab.

---

## 🗂️ Project Structure

```
FnMacTweak/
├── src/
│   ├── Tweak.xm                   # Entry point: all %hook patches + constructor
│   ├── globals.h                  # Shared constants, extern declarations, inline helpers
│   ├── globals.m                  # Global variable definitions + utility functions
│   └── views/
│       ├── popupViewController.h  # Settings popup public interface + tab enum
│       ├── popupViewController.m  # Settings UI (sensitivity, key remap, build mode, quick start)
│       ├── welcomeViewController.h # Welcome screen public interface
│       └── welcomeViewController.m # First-launch welcome screen (shown once per version)
├── lib/
│   ├── fishhook.{h,c}             # Facebook's fishhook — used for sysctl device spoofing
│   └── ue_reflection.{h,m}        # Unreal Engine 5 reflection layer (GUObjectArray access)
├── docs/
│   └── input-research.md          # Research notes: input pipeline, GCVirtualController findings
├── Makefile                       # Theos build config
├── control                        # Debian package metadata
└── FnMacTweak.plist               # Theos injection filter (targets Fortnite bundle)
```

---

## 📋 Changelog

See [CHANGELOG.md](CHANGELOG.md) for a full version history.

---

## 🏆 Credits

- **[@michalgce](https://github.com/michalgce)** — This fork: fixed WASD movement (GCVirtualController), corrected the nsVKToGC key mapping table, implemented reload via `GCControllerButtonInput._setValue:`, removed dead Fortnite Keybinds system.
- **[@kohlervg](https://github.com/KohlerVG)** — Upstream fork: re-engineered sensitivity system, keymapping, build mode, borderless mode, mouse button/scroll support, zero-lag optimizations, cursor lock system.
- **[@rt2746](https://github.com/rt2746)** — Original author: created the initial [FnMacTweak](https://github.com/rt-someone/FnMacTweak).
- **[Facebook fishhook](https://github.com/facebook/fishhook)** — Used for `sysctl` hooking in a jailed environment.
- **[PlayCover / PlayTools](https://github.com/PlayCover/PlayTools)** — Inspiration for device model spoofing.

---

## ⚖️ License

See [LICENSE](LICENSE) for details.

> **Disclaimer:** This project is not affiliated with or endorsed by Epic Games. Use at your own risk.
