# Display + keypad stub specification — Nokia X2-01 (RM-709)

Status: **spec only, nothing implemented, nothing boots.** No Nokia/Broadcom
firmware, loaders, schematics, or register dumps are included or redistributed.
This document separates three evidence levels throughout:

- **[KNOWN]** — public spec, user guide, or visible in the reference photos
  (`<your-firmware-file>`, front/back/home screen).
- **[ASSUMED]** — a modelling choice made so a stub can be written before the
  hardware is understood. Every assumption is reversible in one place.
- **[UNKNOWN]** — no public source found; must not be guessed into code as fact.

## 1. What is actually known

### Display
- **[KNOWN]** 320×240 (landscape QVGA), 2.36–2.4" TFT, 262k colours,
  Series 40 6th Edition UI. Service-manual-level public text says
  "2.36\" landscape QVGA TFT display with 262k colors", OS "S40 SPR9.2".
- **[KNOWN]** 262k colours = 18-bit RGB666 *panel capability*
  (2^18 = 262,144). It does **not** prove the framebuffer or the bus is
  18-bit; panels of this class commonly accept 16-bit RGB565 pixel data and
  expand internally, and equally commonly accept 18-bit data.
- **[UNKNOWN]** Panel part number, driver IC, and host interface. No public
  BCM21351 datasheet, memory map, or LCD-controller documentation was found.
  Plausible interface families for a 2010 BB5/Series 40 handset, in no
  proven order:
  1. SoC LCD controller scanning a RAM framebuffer out over a parallel RGB
     interface (PCLK/HSYNC/VSYNC/DE + 16/18 data lines), DMA-fed.
  2. "Smart panel" with on-panel GRAM, written over an MCU-style parallel
     bus (MIPI DBI Type B / Intel 8080 style: CS, RS/DC, WR, RD, D0–D15/17)
     using DCS-like commands (column/row window, memory-write).
  3. Serial (MIPI DBI Type C / SPI-like). Less likely at QVGA for a UI this
     animated, but not excluded.
  Nokia used MIPI DBI-C/DCS panels in this era on other platforms (public
  Linux `lcd_mipid` driver, Nokia-authored, 2006–2009), so DCS command
  conventions are a reasonable *hypothesis to test in traces*, not a fact
  about RM-709.
- **[UNKNOWN]** Whether there is a tearing-effect (TE) line, hardware
  rotation/mirroring, partial-update support, or a second framebuffer.
  The X2-01 has no secondary display. **[KNOWN]**

### SoC family context (BCM21351 / BCM2153)
- **[KNOWN]** BCM21351 "Juno", 208 MHz ARM926EJ-S-class ARM9, 64 MB RAM
  (per project README). The Nokia C3-00 (RM-614) uses the same BCM21351,
  the same 320×240 TFT class, and a near-identical QWERTY + Navi layout.
- **[KNOWN]** A public emulator for that sibling, **c3emu** (GPL-3.0-or-later,
  bring-your-own-firmware, no firmware included), boots RM-614 Series 40 to
  the home screen with modelled display/keypad/timers/PMU/RTC/flash. This is
  the single strongest public lead that BCM21351 display/keypad behaviour is
  recoverable, and the first place to look for *which questions to ask of a
  trace*. Any code reuse must honour its GPL licence; this spec copies no
  code or register values from it.
- **[UNKNOWN]** BCM2153-family peripheral compatibility. BCM2153/BCM21553 are
  a different (3G, ARM11-class) Broadcom line; Broadcom published no detailed
  block diagrams/datasheets publicly for them either. Shared IP blocks
  (keypad scanner, LCD controller) are plausible but **unproven** — do not
  import BCM2153/BCM21553 register layouts into BCM21351 code.
- **[KNOWN, analogy only]** Later Broadcom SoCs in mainline Linux
  (`drivers/input/keyboard/bcm-keypad.c`, Kona-era) have a dedicated keypad
  scanner block: up to 8 rows × 8 cols, config register with row/column
  width + filter enables, status registers packing one bit per
  (row, column), interrupt-mask registers, ~31.25 kHz scan clock. This shows
  Broadcom's *design convention* (hardware matrix scan + status bitmap +
  IRQ), which the stub below mirrors in shape. Its offsets/bitfields are
  **not** BCM21351 facts and must not be used as such.

### Keypad (from photos + user guide)
- **[KNOWN]** Full QWERTY (4 rows), Navi™ 5-way key (up/down/left/right/
  centre), left/right selection (soft) keys, Call key, End/Power key,
  dedicated Music key (left of Navi) and Messaging key (right of Navi).
  One reference photo (T-Mobile variant) shows a globe/browser-style icon
  where the red variant shows a music/play icon — **[UNKNOWN]** whether that
  is a variant keymap/firmware difference or just iconography; the stub must
  keep that key's identity configurable (`KEY_DEDICATED_LEFT`).
- **[KNOWN]** Digits are Fn-layer legends on letter keys
  (R T Y / F G H / V B N / M = 1–9, 0), i.e. there are no separate digit
  switches; Fn, Shift, Sym, Ctrl are real physical modifier switches.
- **[UNKNOWN]** Electrical matrix: row/column count, which keys share
  rows/columns, polarity, scan method (dedicated scanner vs GPIO bit-bang),
  debounce, ghosting/diode behaviour, and whether End/Power (and possibly
  Call) bypass the matrix into the PMU — common on Nokia designs, unproven
  here. 48 physical switches (counted in §4) fit an 8×8 scanner with room
  to spare, and also fit e.g. 7×7; fit is not evidence.

## 2. Framebuffer model

Host-side presentation model, deliberately independent of the unknown
guest interface. Both plausible guest interfaces (§1) adapt onto it.

```
width        = 320          [KNOWN]
height       = 240          [KNOWN]
pixel_format = RGB565       [ASSUMED — see below]
stride       = 640 bytes    [ASSUMED: tightly packed, no padding]
fb_size      = 153,600 B    (320 * 240 * 2)
buffers      = 1 host buffer [ASSUMED]; guest double-buffering, if any,
               is handled by copying on flip/flush, not by exposing two
origin       = top-left, row-major, no rotation   [ASSUMED]
byte order   = little-endian u16 per pixel        [ASSUMED]
```

**RGB565 assumption, marked:** the panel is 262k-colour (RGB666-capable),
but Series 40 rendering of this era and 16-bit MCU/RGB buses make a 16-bpp
RGB565 framebuffer the most economical first model, and RGB565→RGB888
expansion for the host window is lossless *relative to the model*. If traces
show 18-bit transfers (3 bytes/pixel packed, or 18-bit bus writes, or a DCS
pixel-format command selecting 18-bit), the model changes to RGB666 with
`fb_size = 230,400 B` packed — the adapter layer (§3) is where that change
lands, not the presenter. Also keep BGR565/RGB555 as one-line config flips:
channel order is **[UNKNOWN]** until a known-colour screen (e.g. Nokia boot
logo blue on white) is rendered and checked.

Presenter requirements:
- Convert RGB565 → host RGBA8888 with bit-replication expansion
  (5→8 bits: `(v<<3)|(v>>2)`; 6→8: `(v<<2)|(v>>4)`), not plain shifts, so
  full-white is actually 255.
- Present on guest flush/flip if the guest signals one; otherwise present
  on a host timer (configurable, default 60 Hz **[ASSUMED]**; panel refresh
  is **[UNKNOWN]**, 50/60 Hz both plausible) and only when dirty.
- Backlight on/off and brightness, display sleep/wake: log + store state,
  render black when "off" only if a discovered control says so; default
  always-on so early boot is visible even if backlight control is never
  correctly modelled. **[ASSUMED]**
- Screenshot/dump hook: write current buffer as PPM/PNG on demand — this is
  the main debugging oracle before the UI is interactive.

## 3. Display guest-interface adapters (build only what traces show)

Do not implement all three. Implement the presenter (§2) plus the logging
MMIO stub (§5), run, and let the first-access trace choose:

- **Adapter A — RAM framebuffer + LCD controller (RGB interface).**
  Guest writes pixels to ordinary RAM; controller registers carry base
  address, stride, format, enable, and possibly DMA/flip commands.
  Stub: on enable/flip (or each present tick), copy
  `guest_ram[base .. base+fb_size]` into the host buffer. Watch for
  base-address values that look like the RAM-loaded image region
  (≈0x80xxxxxx per step-3 findings) plus a 150 KiB-aligned buffer.
- **Adapter B — GRAM command/data (8080/DCS-style).**
  Guest writes commands and pixel streams to one or two MMIO addresses
  (command port / data port, or one port + RS bit). Stub: maintain a
  window (x0,x1,y0,y1), cursor, and pixel-format state; recognise
  DCS-like opcodes *if they appear* (0x2A column window, 0x2B row window,
  0x2C memory write, 0x3A pixel format — 0x55 = 16-bit, 0x66 = 18-bit —
  0x11 sleep-out, 0x29 display-on) and stream pixels into the host buffer
  with cursor auto-increment and window wrap. Unknown opcodes: log with
  parameters, ignore. This adapter degrades gracefully: even if opcode
  meanings are partly wrong, pixel streams are visible in the dump.
- **Adapter C — serial.** Only if traces show bit-banged GPIO/SPI-like
  toggling with long uniform write bursts; reassess then.

In all adapters: partial updates must work (Series 40 redraws regions,
not always full frames) — never require a full-frame write to present.

## 4. Key map

Logical key IDs are the stub's contract with the host UI (PC keyboard /
touch). They are **not** scan codes and **not** matrix coordinates.
Provisional matrix coordinates are a placeholder assignment for the stub's
internal bitmap only — **[ASSUMED]**, remappable in one table, and expected
to be replaced wholesale by evidence (§6).

### 4.1 Navigation / call cluster — 11 switches [KNOWN layout]

| Logical ID | Key | Notes |
|---|---|---|
| `KEY_SOFT_LEFT` | Left selection key ("—" above Call) | Context label on screen (Options/Go to/…) |
| `KEY_SOFT_RIGHT` | Right selection key ("—" above End) | Context label (Exit/Lock keys/…) |
| `KEY_CALL` | Call (green handset) | |
| `KEY_END_POWER` | End / Power (red handset+power) | Long-press = power; may be PMU-wired, not matrix **[UNKNOWN]** |
| `KEY_DEDICATED_LEFT` | Music key (play icon; globe icon on one variant photo) | Identity configurable per variant |
| `KEY_MESSAGING` | Messaging key (envelope icon) | |
| `KEY_NAV_UP/DOWN/LEFT/RIGHT` | Navi™ 5-way ring | 4 switches |
| `KEY_NAV_CENTRE` | Navi™ centre press | "Select/Menu" |

### 4.2 QWERTY block — 37 switches [KNOWN legends from photos]

Row 1 (10): `Q "`, `W (`, `E )`, `R 1`, `T 2`, `Y 3`, `U *`, `I +`, `O =`, `P`
Row 2 (10): `A`, `S`, `D`, `F 4`, `G 5`, `H 6`, `J #`, `K -`, `L '`, `⌫ Backspace`
Row 3 (10): `Z`, `X`, `C`, `V 7`, `B 8`, `N 9`, `M 0`, `, ;`, `. :`, `↵ Enter`
Row 4 (7): `Fn` (↗ arrow), `Shift` (⇧), `Sym`, `Space` (wide), `@ /`, `? !`, `Ctrl`

(First legend = primary, second = Fn/Shift-layer legend as printed;
exact layer assignment per key is firmware keymap business, not stub
business — the stub reports physical switches only.)

Total: 11 + 37 = **48 physical switches**.

Logical IDs: `KEY_Q`…`KEY_P`, `KEY_A`…`KEY_L`, `KEY_Z`…`KEY_M`,
`KEY_COMMA`, `KEY_PERIOD`, `KEY_BACKSPACE`, `KEY_ENTER_QWERTY`,
`KEY_FN`, `KEY_SHIFT`, `KEY_SYM`, `KEY_SPACE`, `KEY_AT`, `KEY_QUESTION`,
`KEY_CTRL`, plus §4.1. No `KEY_0`…`KEY_9` switches exist; host-side digit
input is synthesised as Fn+letter events if the host UI wants it
**[ASSUMED host convenience, disable-able]** — c3emu's public key table
for the sibling C3-00 does the equivalent mapping, which is a reasonable
precedent for host UX, not hardware evidence.

### 4.3 Provisional matrix placeholder [ASSUMED — not hardware]

For a status-bitmap stub (§5) something must occupy (row, col) bits before
the real matrix is known. Placeholder: 8 rows × 8 cols, keys assigned
row-major in the order §4.1 then §4.2 rows 1–4, i.e. index `i` →
`(row = i / 8, col = i % 8)`, indices 48–63 unused/always-released.
This is arbitrary and will be wrong; its only jobs are (a) every key is
individually reportable, (b) multi-key chords (Fn/Shift/Ctrl + letter,
keyguard unlock = soft-key + Fn per user guide) are representable, and
(c) replacing it is a table edit, not a redesign.

Key event model:
- Host delivers press/release per logical ID with timestamps; stub keeps a
  pressed-set. No auto-repeat in the stub — repeat/long-press timing is
  firmware behaviour (host may *offer* long-press by holding, as c3emu
  does with a 300 ms threshold; that threshold is host UX, not hardware).
- Debounce: none modelled initially **[ASSUMED]**; add 5–20 ms filtering
  only if firmware is seen to depend on scan timing.
- Ghosting: not modelled **[ASSUMED]**; pressed-set is exact.

## 5. Stub register behaviour strategy: log + return ready

Applies to display, keypad, and every other not-yet-modelled MMIO block.
Goal: firmware never hangs polling a stub, and every access is evidence.

1. **Trap and log everything.** Any access outside known RAM/flash goes to
   the stub logger: PC, address, size, direction, value written / value
   returned, and a running access count per address. Aggregate identical
   repeated accesses (poll loops) into count + first/last PC so logs stay
   readable. This log is the primary deliverable of the first runs.
2. **Writes: store and accept.** Keep a per-address shadow value; never
   fault. Writes that look like FIFO/data-port streams (same address,
   high frequency, varying values) are additionally captured to a
   per-address stream buffer for Adapter-B analysis (§3).
3. **Reads: return "ready", in this order of preference:**
   a. If the address was written before, return the shadow value
      (read-back of config registers is the most common firmware check).
   b. For never-written addresses, return `0x00000000` by default — but
      make the default a per-region config (`0x0`, `0xFFFFFFFF`, or
      shadow-with-ready-bits) because poll polarity is **[UNKNOWN]**:
      "wait until bit clears" and "wait until bit sets" both exist.
      A poll loop that never exits is the signal to flip that region's
      default, and the flip gets recorded in the log header.
   c. Status-like addresses (read repeatedly, never written, firmware
      branches on the value): once identified in the log, promote to an
      explicit ready value (e.g. all-ones in the bits being tested) with
      a comment citing the trace that justified it. No silent magic.
4. **Interrupts: none initially.** Stubs raise no IRQs until a block is
   promoted to a real model; firmware that waits on IRQ + timeout will
   take the timeout path, which is observable. When promoting: keypad IRQ
   on pressed-set change, display IRQ on frame/flush completion — each
   gated on a discovered enable bit, never unconditional.
5. **Timers/clock interaction:** stub reads must not be time-frozen in a
   way that breaks delay loops calibrated on a hardware timer; that is
   the timer block's problem, flagged here because display-init code
   typically interleaves register writes with timed delays.
6. **Promotion rule.** A stub address becomes a modelled register only
   when a trace shows firmware behaviour depending on it (poll, branch,
   read-back compare, stream pattern). Each promotion records: address,
   inferred meaning, evidence (trace/log reference), confidence. Addresses
   never promoted stay log+ready forever — that is success, not debt.

Keypad-specific stub shape (mirroring the Broadcom convention in §1,
without claiming its registers): config writes stored; status reads
return the pressed-set encoded as a bitmap over the §4.3 placeholder
matrix (two 32-bit words cover 64 positions); interrupt-mask writes
stored, IRQ raised on change only if a mask/enable was written and the
IRQ line is later identified. If traces instead show GPIO-style scanning
(firmware drives row lines, reads column lines), the same pressed-set
answers column reads based on the currently driven row — the pressed-set
is the invariant, the encoding is replaceable.

Display-specific stub shape: config/control writes stored; status reads
return ready (not-busy, FIFO-empty, frame-done bits all "complete" once
identified); data-port writes feed Adapter B if that pattern emerges;
framebuffer-base writes feed Adapter A. Backlight/sleep writes logged
and stored (§2).

## 6. What evidence would confirm (or kill) each assumption

| Assumption / unknown | Confirming evidence | Where it comes from |
|---|---|---|
| RGB565 vs RGB666 vs BGR order | DCS pixel-format value (0x55/0x66) in init stream; DMA length per frame (153,600 vs 230,400 B); boot-logo colours correct vs swapped | MMIO/stream trace; framebuffer dump |
| Adapter A vs B vs C | Base-address+stride register writes & RAM buffer churn (A); command/data port streams with window opcodes (B); GPIO/SPI burst toggling (C) | First-access MMIO log (§5) |
| Panel/driver identity | Part markings on LCD flex/module of a real RM-709; init command sequence matching a known driver family | Teardown photos of own device; trace |
| Matrix rows/cols & key positions | Continuity probing of domesheet/keymat on own device; firmware keypad self-test; status-bitmap changes correlated with single-key presses in trace | Bench work; Phoenix-style self-test if available; trace |
| End/Power (Call?) off-matrix | Key works with matrix unpowered/disconnected; PMU register activity on press; schematic net names | Bench work; lawfully obtained service docs (do not redistribute) |
| Scan method (scanner block vs GPIO) | Config+status register pattern (scanner) vs row-drive/column-read GPIO pattern | MMIO log |
| Poll polarity / ready bits | Poll loop exits with chosen default; branch direction in disassembly of the polling code | Trace + code reading |
| Refresh / TE / vsync IRQ | Periodic IRQ or status-bit cadence ≈50/60 Hz correlated with redraws | Trace timestamps |
| BCM21351 peripheral layout generally | Sibling-device evidence: c3emu (RM-614, same SoC) device models and their documented behaviour, checked against RM-709 traces rather than assumed identical — RM-709 lacks Wi-Fi and differs in camera/keys, so diffs are expected | Public GPL source study; RM-709 trace cross-check |
| Dedicated-left key identity | Variant firmware behaviour / keymap; user guide for that variant | Photos already show icon variance; firmware test |

## 7. Honest unknowns (summary)

No public BCM21351 datasheet, memory map, LCD-controller or keypad-scanner
register documentation was found; BCM2153-family docs are likewise not
public in useful detail, and later-Broadcom Linux drivers are analogy only.
Panel part/interface, pixel format on the wire, matrix wiring, scan
method, IRQ lines, and poll polarities are all unproven. The knowns are
the user-visible ones: 320×240 landscape TFT, 262k colours, 48 switches
in the layout of §4, Series 40 6th on BCM21351 — plus one strong sibling
lead (c3emu/RM-614). Everything in §§2–5 is built to be corrected by the
first MMIO traces without redesign: presenter and pressed-set stay,
adapters and encodings get replaced.

## Sources (public)

- Nokia X2-01 overview/specs (320×240 TFT, 262k, QWERTY, BCM21351):
  https://en.wikipedia.org/wiki/Nokia_X2-01
- Nokia C3-00 (same BCM21351, 320×240, QWERTY):
  https://en.wikipedia.org/wiki/Nokia_C3-00
- c3emu (RM-614 emulator, GPL-3.0-or-later, no firmware included):
  https://github.com/androettop/c3emu/blob/main/README.md
- X2-01 service manual L1&2 public text (display/OS lines quoted):
  https://archive.org/stream/manuallib-id-2606535/2606535_djvu.txt
- X2-01 user guide text (keys and parts, keyguard sequence):
  https://manuals.plus/m/52e62b7b989a0e0a8cf11dcc05aac785167f57ac36556399f0df68f034fc38cc
- Later-Broadcom keypad scanner convention (analogy only, not BCM21351):
  https://fossd.anu.edu.au/linux/v6.3-rc3/source/drivers/input/keyboard/bcm-keypad.c
- MIPI DBI types / DCS window opcodes (generic, not RM-709-specific):
  https://www.kernel.org/doc/html/v5.1/gpu/tinydrm.html
- Reference photos: `<your-firmware-file>`,
  `1000004081_1_gggj.jpg`, `1000004082_0_9j5n.jpg` (front/home/back).
- Project context: `~/workspace/nokia-x2-emulator/README.md` (steps 1–3).
