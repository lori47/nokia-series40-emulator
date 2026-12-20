# c3emu evaluation — lead for Nokia X2-01 (RM-709) emulation

Date: 2026-12-16. Method: public web/GitHub page text plus read-only
inspection of a shallow clone of the public GPL source (commit
`9b0d3ae2da326e109428f64d8760ea823ee1b648`, version 0.1.0) in `/tmp`.
No firmware was downloaded, no c3emu code was copied into this project,
and c3emu was **not built or run** for this evaluation. Cross-checks
against RM-709 use only metadata (names, addresses, sizes, header words)
from the user's already-supplied RM-709 08.75 files.

## Verdict

c3emu is real, current, and directly relevant — it changes this project
from "reverse-engineer an undocumented SoC from zero" to "adapt a working
sibling-device emulator and relocate its firmware-specific hooks."
It boots the Nokia C3-00 (RM-614) Series 40 firmware to the home screen
with menus, settings, themes, factory games/apps and sound, on
Linux/Windows and as a WebAssembly browser build. There is no SIM and
no cellular/network emulation; the phone starts "without SIM".
It is explicitly work-in-progress.

It does **not** prove RM-709 boots today. Nobody has run RM-709 firmware
in it (we did not). But every structural fact we could check from
RM-709 08.75 metadata matches what c3emu expects from RM-614, including
exact flash addresses, image names, load bases, and peripheral
addresses our own step-4 trace hit blind. That is unusually strong
evidence that adaptation is a porting task, not a research gamble.

## What c3emu supports (verified from README + source)

- Target: Nokia C3-00 (RM-614) only, stock Series 40 firmware,
  bring-your-own-firmware; no firmware in the repo.
- CPU: ARM926EJ-S interpreter written in Rust (~100 MIPS claimed;
  real CPU is 208 MHz, so under full load sound/clocks stay real-time
  and the display drops frames). Optional Unicorn JIT backend
  (faster, wall-clock, non-deterministic; licensing trap, see below).
- Deterministic exact mode: emulated time = instruction count.
- Devices modelled (source modules): OS timer + interrupt controller,
  general-purpose timer, GPIO interrupts, keypad matrix scanner,
  MIPI-DCS LCD panel behind an LCD controller, PL080-style DMA,
  Broadcom BSC (I2C) controllers with PMU (BCM59036) slave model,
  RTC, SIM interface with **no card inserted**, DSP shared-memory
  protocol HLE (DSP firmware itself is not executed; audio tones/music
  are synthesised host-side), flash storage HLE at the OS XSR device
  layer (no NAND/BML emulation), analog/ADC HLE, boot-ROM
  secure-service HLE, OS debug-log capture, ISI message tracing.
- It is an HLE-heavy design, not cycle-accurate hardware emulation:
  the real bootloader, boot ROM, NAND/XSR layer, DSP core and secure
  world are replaced by host-side handlers and a handful of call-site
  patches (one functional patch: DSP version-wait; plus busy-delay
  skips). The Series 40 OS itself runs unmodified.
- Phone C: drive is exposed as files (desktop folder / web panel);
  Java games install by opening them on the emulated phone.
- Keys: clickable shell + PC keyboard mapping, 300 ms tap/long-press
  distinction, Fn+left-softkey unlock.

## Firmware format it loads

Same three FPSX/BB5 files this project already parses:

| File | Role in c3emu | Required |
|---|---|---|
| `*.mcusw` | OS images (MCUSW + MCUSW1 + boot-info images) | yes |
| `*.ppm_*` | language/UI resources, placed at its VMM window | optional |
| `*.image_*` | factory C: drive content (FAT16 volume) | optional |

Key format facts from its parser (all big-endian): FPSX header `0xB2` +
TLVs; body blocks `0x54` (raw) and `0x5D` (named). **A `0x5D` block is
not a standalone certificate: it carries the first data chunk of the
named image** (SHA-1 + 12-byte name in its header), and following
contiguous `0x54` blocks continue that image. The `.image_*` content
file uses a wider `0x54 01 30 15` block header; its payloads assemble
into a FAT16 "superfloppy" volume written into the storage image once.

Boot is an HLE loader, not the real boot chain: it extracts named
images, places MCUSW whole (BB5 header included) at `0x80130000` and
MCUSW1 at `0x85000000` (an XIP/VMM window, mapped 1:1 on first fault),
PPM at `0x85B00000`, builds the loader hand-over "boot info" tag list
(power-on reason = power key; image table naming MCUSW, PASUBTOC,
PAPUBKEYS, GENIO_INIT; per-device CCC/HWC/NPC data omitted), installs
high-vector stubs at `0xFFFF0000`, banked stacks, MMU/caches off, then
jumps to the OS cold-start entry decoded from the MCUSW BB5 header
(magic `0x809795A3`, vector-table offset at header `+0x1C`, reset
`ldr pc,[pc,#imm]` literal; header `+0x148` holds the same entry
offset). No certificate verification is performed — the emulator
trusts the user's files, which is exactly why bring-your-own-firmware
is the legal model.

## Cross-check against RM-709 08.75 (metadata only)

Re-parsing the user's RM-709 `.mcusw` with named-block semantics walks
to exact EOF and yields the same image set c3emu's loader/boot-info
expects. This also **corrects our step-3 segment naming**, which was
shifted by one image (we labelled each run by the cert block that
*followed* it; the name actually belongs to the run that follows the
named block, whose first chunk we had counted as "cert"):

| Image | Flash addr | Size | Note |
|---|---|---|---|
| (unnamed ×3) | 0x0 / 0x20000 / 0xA0000 | 1K/512/1K | structured data |
| KEYS | 0xA0800 | 1,536 | |
| ADA | 0xA0E00 | 8,704 | BB5 magic; contains the CP15 early code we traced in step 4 (flash 0xA1200) |
| PRIMAPP | 0xA3200 | 2,048 | |
| RAP3NAND | 0xA6000 | 93,696 | BB5 magic; the 0xA6400 CP15 segment |
| PASUBTOC | 0xC0000 | 59,904 | boot-info image in c3emu |
| PAPUBKEYS | 0xDB000 | 1,536 | boot-info image in c3emu |
| UPDAPP | 0xE0000 | 871,424 | BB5 magic; handler pointers into 0x8093xxxx |
| **MCUSW** | **0x420000** | **13,121,024** | BB5 magic; vector table at +0x3D0; **reset entry 0x801305DC** (= 0x80130000 + 0x5DC, header +0x148 agrees) |
| **MCUSW1** | **0x1300000** | **10,461,184** | BB5 magic; literals in 0x85xxxxxx = c3emu's MCUSW1 XIP window (explains our "GENIO base unresolved / 0x85 literals" finding) |
| GENIO_INIT | 0xDC000 | 3,584 | small, as c3emu's boot-info placement assumes |
| ISA+DYNSW | 0x2600000 | 3,260,416 | the 8 embedded ELF dynamic modules |

More exact matches:

- PPM: largest region at flash `0x01E00000` — precisely the address
  c3emu checks for — 6,408,704 B, fits its 0x85B00000–0x86300000 window.
- Content image: 531 blocks, exact EOF, FAT16 boot sector with
  150,656 sectors — the same volume size c3emu documents for RM-614.
- MCUSW entry base `0x80130000` is the base our relocation scan
  independently derived for that segment; MCUSW1 at `0x85000000`
  resolves the overlap paradox in our scan (the two images were never
  both in SDRAM).
- Peripheral addresses from our blind step-4/MMIO work match c3emu's
  device map: general-purpose timer `0x08830100` (our first blocker;
  its polled delay timer is at +0x14/+0x18, ready bit modelled as
  `or:1` at `0x08830114`), the next wait `0x088A0048` is I2C1
  (`0x088A0020`) + 0x28 ISR, LCD controller `0x08030000` (our Tier A
  block), keypad scanner `0x088CE080` inside the `0x088C0000`/
  `0x088CE000` GPIO block we flagged, OS timer `0x08800000`, INTC
  `0x08810000`, DMA `0x08020000`, SIM `0x08860000` (our Tier C block),
  early stack RAM `0x0870xxxx`, high vectors `0xFFFF0000` with the
  handler-pointer table at `+0x20` that step 4 saw being written.
- Display: c3emu's panel model is MIPI-DCS smart panel, 320×240,
  init `0x3A = 6` = 18 bpp, 3 bytes/pixel, window commands
  0x2A/0x2B/0x2C — i.e. Adapter B in
  `docs/display-keypad-stubs.md`, with RGB666 on the wire, not the
  RGB565 we assumed. Panel ID bytes it returns are provisional
  (driver only checks "present").
- Keypad: hardware matrix scanner, 8 rows × 7 cols, active-low state
  bitmap at +0x20/+0x24, IRQ line 5; End/Power is **not** in the
  matrix — it is the PMU PONKEY input over I2C (GPIO 21 interrupt).
  This answers two of our spec's unknowns for the sibling; RM-709
  still needs trace confirmation.

Caveat: c3emu's layout module header says "RAPIDO / RAP3G", Nokia
platform names, while public specs and both service manuals name the
baseband ASIC BCM21351 for RM-614 and RM-709. The register map it
implements is the BCM21351 one our traces see; treat the comment as
platform shorthand, not a different chip.

## C3-00 (RM-614) vs X2-01 (RM-709) differences that matter

Shared: BCM21351 208 MHz ARM926EJ-S-class, 64 MB RAM, 128 MB flash
(~55 MB user), 320×240 TFT, Series 40 6th Edition, QWERTY + Navi +
soft/call/end keys, Bluetooth 2.1, FM radio, microSD, same FPSX
firmware packaging and image names (above).

| Area | C3-00 RM-614 | X2-01 RM-709 | Emulation impact |
|---|---|---|---|
| WLAN | 802.11 b/g (BCM4329 combo with BT/FM); RM-614X variant has none | none | c3emu has no WLAN/network model anyway; RM-709 firmware should not probe for it — adaptation gets *easier*, one less absent device |
| Camera | 2 MP fixed-focus | VGA 0.3 MP, no flash | c3emu has no camera module; camera app presumably fails/black on both. Sensor I2C identity differs if ever modelled |
| Dedicated keys | Contacts (left) + Messaging (right) | Music (left; globe icon on some variants) + Messaging | Same matrix positions almost certainly (c3emu: contacts = key 38, messaging = 52); firmware assigns meaning. Host key labels/skin change, scanner model unchanged — verify by trace |
| Battery | 1320 mAh BL-5J | 1020 mAh BL-5C | PMU/ADC readings are HLE'd; cosmetic unless firmware checks battery ID |
| Body/skin | 115.5×58.1×13.6 mm, 114 g | 119.4×59.8×14.3 mm, 107.5 g | New shell artwork/hotspots for an X2-01 skin; no core impact |
| Firmware | RM-614 builds (e.g. 08.71-era) | RM-709 builds (08.75 here) | **The real work**: c3emu contains many hardcoded RM-614 firmware addresses (below) that will differ in RM-709 code |

## Architecture (for adaptation planning)

Rust workspace, two crates: `c3emu` (core library + desktop binary)
and `c3emu-web` (WebAssembly frontend, depends on core with
`default-features = false`). Core dependencies are minimal: `png`,
`serde_json`; desktop adds `minifb` (window) + `cpal` (sound);
optional `capstone` (disassembly), optional `unicorn-engine`.
The core is therefore already separable from any host UI — the web
build proves it runs with no desktop dependencies, deterministic,
single-threaded in effect, with storage behind a backend trait
(directory of sparse device images, or in-memory for web).

Firmware-specific coupling to be aware of: beyond the device register
map (hardware facts, expected identical), c3emu hardcodes RM-614
*firmware* addresses for its HLE hooks — XSR storage ops table
functions, OS log functions, DSP/analog/ISI hook points, the
secure-service call site, OS fatal-error routine, delay functions,
and the one DSP patch. RM-709 MCUSW is a different build; those
addresses will not match. Relocating them (string/xref/pattern
search in the RM-709 MCUSW image, then verifying by trace) is the
main adaptation task. The boot-info tag/image-table format, image
placement, entry decoding and device models are build-independent.

## Realistic adaptation path to RM-709

1. **Experiment first (days, not months):** fork c3emu (GPL, below),
   add RM-709 as a machine variant, point it at the user's own
   08.75 files locally, run headless with its MMIO/OS-log tracing.
   Expected first failures, in order: HLE hooks at wrong addresses
   (storage open/read never intercepted → OS tries real XSR/NAND
   path), OS-log hooks silent, DSP patch missed. The deterministic
   interpreter + stuck-loop/exception reporting is built for exactly
   this debugging loop.
2. **Relocate HLE hooks** for RM-709 08.75: find XSR ops, oslog,
   fatal-reset, delay, DSP-wait equivalents by pattern/string xref
   from the RM-614 sites; make hook addresses per-firmware-build
   config, not constants. This is also the upstreamable contribution
   (multi-device support) if the author wants it.
3. **Variant config:** key labels (Music instead of Contacts),
   X2-01 skin/hotspots, no-WLAN expectations, camera absence.
   Confirm by trace: keypad matrix indices, panel init/ID reads,
   I2C slave set (PMU same? camera/combo-chip slaves differ),
   ADC channels.
4. **Accept the same limits initially:** no SIM/network (starts
   "without SIM"), no camera, no Bluetooth/WLAN, DSP audio HLE.
   Home screen + menus + Java games + themes is the realistic first
   milestone, mirroring RM-614 status.
5. Keep our existing inspector/step-4 work as the independent
   cross-check (it already validated the memory map blind); fix its
   segment naming per the named-block semantics above.

Honest uncertainty: until step 1 runs, "RM-709 boots in a c3emu fork"
is a well-supported hypothesis, not a result. Possible surprises:
different PMU revision behaviour, panel ID checks, per-device
CCC/HWC/NPC data the RM-709 build insists on, or hook sites that are
harder to relocate. None of these reopens the "undocumented SoC"
problem; they are bounded porting bugs.

## Path to an Android APK

This is now the shortest route to the final goal (real firmware in an
APK, not a simulator):

- Compile the Rust core (`default-features = false`, built-in
  interpreter) for `aarch64-linux-android` with the NDK, expose a
  small JNI/C ABI: load firmware bytes, set key state, run a time
  slice, read 320×240 framebuffer, drain audio samples, persist
  storage images in app-private files. Our existing Android shell
  (SAF firmware picker, framebuffer view, QWERTY keypad, console)
  becomes the frontend; its `CpuCore` seam is where this plugs in.
- Performance: interpreter ~100 MIPS on desktop; a modern arm64
  phone should be in a usable range for Series 40 UI (the web/WASM
  build already runs, slower). Expect dropped animation frames
  under load, as on desktop. The Unicorn JIT backend would be
  faster but see the licensing trap — do not use it in a
  distributed APK.
- Audio: feed c3emu's PCM sink to AudioTrack/AAudio; input: map
  on-screen QWERTY + hardware keys to matrix indices, 300 ms
  tap/long-press logic already exists in the core.
- Firmware stays user-picked via SAF, never bundled. Storage images
  (C: drive etc.) live in app storage.
- A WebView/WASM shortcut exists (the web build) but performance is
  explicitly poor; native Rust is the right build.

## Licence obligations (not legal advice)

- c3emu is **GPL-3.0-or-later** (workspace `license` field, LICENSE
  file, README). Private use/forking for yourself: no obligations.
  **Distributing** an APK (or any binary) built from a fork means:
  the whole corresponding source under GPL-3.0-or-later, licence
  text and copyright notices included, source offered/provided with
  the binary, no additional restrictions, changes marked. In
  practice: publish the fork (e.g. GitHub) and link it in the app;
  the app itself becomes GPL — it cannot be closed-source or
  ad-licensed in a way that adds restrictions.
- **Unicorn trap:** the optional `unicorn` feature links Unicorn
  (GPL-2.0-only), which the README states is incompatible with
  GPLv3 and with the Apache-2.0 sound library: such builds are for
  own use only, **cannot be redistributed**. Default/CI builds
  exclude it. Our APK must use the built-in interpreter.
- Other deps are permissive (png/serde_json/minifb/cpal/capstone:
  MIT/Apache/BSD family); keep their notices.
- Reading c3emu to learn hardware facts (addresses, register
  semantics) and writing original code is a different posture from
  forking, but the boundary is fuzzy once structure/comments/hook
  tables are mirrored. The clean options are: (a) fork openly under
  GPL (recommended — fastest, and upstreamable), or (b) strict
  clean-room from traces + facts with independent implementation.
  Do not copy code into a non-GPL project.
- Nokia firmware/Series 40 remain Nokia/HMD property: never bundle,
  download for redistribution, or ship in the APK. "Nokia"/
  "Series 40" are trademarks; name the app accordingly (no implied
  endorsement), as c3emu itself does.

## What this changes in this project

- README claim "No known public BCM21351/BB5 Series 40 6th emulator"
  was outdated and is corrected.
- Step-3 segment labels are shifted by one image (table above);
  MCUSW = flash 0x420000 @ 0x80130000, entry 0x801305DC;
  MCUSW1 = flash 0x1300000 @ 0x85000000 XIP. The "scatter/overlay
  unresolved" and "GENIO base unresolved" questions are answered.
- Step-4 blockers are identified: 0x08830100 GP timer delay,
  0x088A0048 I2C1 ISR wait (PMU bus).
- Display/keypad spec unknowns largely answered for the sibling
  (DCS panel 18 bpp, matrix scanner 8×7, power key on PMU);
  RM-709 confirmation still needed by trace.
- Roadmap reorders: fork-and-port c3emu → relocate hooks → Android
  JNI frontend, instead of building a machine from scratch.

## Sources

- c3emu README (status, firmware files, keys, licence, Unicorn note):
  https://github.com/androettop/c3emu/blob/main/README.md
- c3emu source (read-only inspection, commit above): layout/boot/
  fpsx/bb5/bus/machine/lcd/keypad/gptimer/i2c/soc/storage/content/
  patches modules; Cargo manifests for architecture/licence.
- Emulation General Wiki, cellphone emulators (independent status
  summary): https://emulation.gametechwiki.com/index.php/Cellphone_emulators
- Nokia C3-00 specs (BCM21351, Wi-Fi, 2 MP, contacts key):
  https://en.wikipedia.org/wiki/Nokia_C3-00 and
  https://lpcwiki.miraheze.org/wiki/Nokia_C3-00
- Nokia X2-01 specs (BCM21351, VGA, no WLAN):
  https://en.wikipedia.org/wiki/Nokia_X2-01
- Project context: `../README.md` steps 2–4b + relocation scan,
  `display-keypad-stubs.md`, reports in `../reports/`.
