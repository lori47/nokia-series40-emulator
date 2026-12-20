# Nokia 2700 classic RM-561 (RAPGSM) vs the c3emu fork (RM-709 / RM-614)

Date: 2026-12-17. Static research only — **no emulator code was modified**.

Inputs:

- Fork: `~/workspace/nokia-x2-emulator/c3emu-fork` (boots RM-709; originally
  upstream c3emu for Nokia C3-00 RM-614).
- RM-561 firmware: `<your-firmware-file>`
  (20,350,345 bytes, SHA-256
  `a68eb4f2c7cf125d35627281d8e110d26deabb64767da2fbf8170ce0028e2262`),
  plus its PPM and content images.
- RM-709 firmware for comparison:
  `<your-firmware-file>`.
- Companion static analysis of the RM-561 package/entry/link base:
  `reports/rm561-analysis.md` in this directory. This report focuses on the
  SoC/machine diff: which fork constants and HLE hooks are model-specific,
  what RM-561's memory map looks like from MCUSW literals, and what a minimal
  boot attempt needs.

Method: read the fork's model-definition files (`layout.rs`, `soc.rs`,
`machine.rs`, `bus.rs`, `boot.rs`, `bb5.rs`, `bootinfo.rs`, `patches.rs`,
`storage.rs`, `lcd.rs`, `keypad.rs`, `oslog.rs`, `isi.rs`, and the other
device/HLE modules); parsed both FPSX packages with the fork's block grammar;
scanned ARM/Thumb literal pools with forward-dereference tracking (adapted
from `~/workspace/nokia-x2-emulator/mmio_scan.py`) in RM-561 MCUSW/UPDAPP/
NOLO/PRIMAPP vs RM-709 MCUSW; checked firmware strings; web-searched
RAPGSM/RM-561 hardware facts.

Literal-scan caveats, up front: ARM and Thumb scans run over the same mixed
code/data image, so false positives are numerous (ASCII fragments and Thumb
instruction pairs look like addresses). A value is treated as evidence only
when it is repeatedly dereferenced with plausible register offsets, appears
across independently linked images (MCUSW + UPDAPP + NOLO), or is corroborated
by string-pointer validation. Conversely, the *absence* of the fork's MMIO
bases in RM-561 literal pools is strong negative evidence, because the same
scan finds them repeatedly in RM-709.

---

## 1. Executive conclusion

RM-561 is **not** a minor address relocation of RM-709/RM-614. It is a
different SoC, different storage technology, and a different boot/memory
architecture:

| | RM-709 / RM-614 (fork) | RM-561 (2700 classic) |
|---|---|---|
| SoC | Broadcom **BCM21351 "Juno"**, 208 MHz ARM9 | Infineon **RAPGSM**, ARM9 (235 MHz per BB5 chipset table; ~203 MHz per Wikipedia — sources disagree) |
| Platform | BB5, Series 40 6th Ed. (RM-709) | BB5, Series 40 5th Ed. FP1 |
| Flash | OneNAND + XSR FTL (`XSR 1.6` in FPSX header) | **64 MB NOR** (`BB5 ALGORITHM`, partition TLV, 16 KiB FPSX blocks) |
| DRAM | 64 MB modelled at `0x80000000` | **32 MB** |
| OS images | MCUSW copied to SDRAM `0x80130000` + MCUSW1 demand-mapped/XIP `0x85000000`, PPM `0x85b00000` | Single MCUSW, **NOR XIP linked at VA `0xf0100000`**, separate `DSP0`, **no MCUSW1, no GENIO_INIT, no RAP3NAND** |
| Writable globals | inside SDRAM `0x80xxxxxx` | VA **`0xd8000000`–`0xd845xxxx`** observed |
| Peripherals | `0x0802xxxx`/`0x0803xxxx`, `0x088xxxxx`, `0x9xxxxxxx` | VA **`0xffb00000` / `0xffc00000` / `0xffd2xxxx`–`0xffd5xxxx`** (physical `0x200xxxxx` in early boot code) |
| PMU / UI ASIC | Broadcom BCM59036 over I2C | Nokia **RETU/TAHVO** over **CBUS** (strings in MCUSW) |
| Display | 320×240 landscape (C3-00/X2-01) | **240×320 portrait** TFT, 262K colours |
| Keypad | QWERTY (C3-00 skin), 8×7 matrix model | ITU/T9 candybar (`TRACE_KEYPAD_ITU`, `KEYPAD_ITU` strings) |
| DSP | Broadcom "pg5" shared-memory rings | Separate `DSP0` firmware image, RAPGSM modem/DSP |

Consequences:

- **Almost every SoC device model and every absolute HLE hook address in the
  fork is wrong for RM-561.** None of the fork's Broadcom MMIO bases appear
  as literal-pool values in RM-561 MCUSW (§4).
- Reusable: the ARM926/Thumb CPU core, FPSX container basics, the generic
  exception/HLE-hook machinery, sparse-RAM MMIO fallback, Nucleus concepts,
  the printf/ISI *formats* (not their hook addresses), and the general
  profile structure.
- A minimal RM-561 boot is therefore a **new machine profile** (new loader
  rules, new memory map, new timer/INTC/LCDC/keypad discovery), not a
  constant tweak. §6 gives the dependency-ordered plan.
- Timer, INTC, LCDC and keypad **register bases could not be individually
  identified** from literals alone; the peripheral *windows* and a ranked
  candidate-base list could (§5). Identifying which candidate is which needs
  disassembly of driver init/IRQ registration or a boot trace with MMIO
  logging. No authoritative public RAPGSM register map was found.

Note on fork comments: `layout.rs` describes RM-614 as "RAPIDO / RAP3G", but
RM-709 MCUSW strings (`BCM213x1`, `Broadcom USB Core 21351 rev 60`,
`pmu_bcm59036.i`, `pg5_shared_mem`) and web sources identify the fork's
actual target family as Broadcom BCM21351. Do not carry the layout comment
into RM-561 work as hardware fact.

---

## 2. Firmware package diff (loader-relevant)

### RM-561 MCUSW package

FPSX header `b2`, hlen `0x5042`, 18 TLVs; strings include `BB5 ALGORITHM`,
`VARIANT`, Elf2flash `09.07.000`, `CMT` — no `XSR 1.6`. Block walk reaches
exact EOF with fork-style parsing. Named regions (largest copy; **each named
image appears three times at the same flash address**, first copies
header-only for large images):

| Image | Flash | Largest size |
|---|---:|---:|
| unnamed | `0x00000400` | 160 B |
| unnamed (TOC) | `0x00040000` | 576 B |
| `NOLO` | `0x000402c0` | 16,448 B |
| `KEYS` | `0x000452c0` | 1,408 B |
| `PRIMAPP` | `0x000472c0` | 1,536 B |
| `PASUBTOC` | `0x000492c0` | 59,968 B |
| `PAPUBKEYS` | `0x000582c0` | 1,536 B |
| `UPDAPP` | `0x00060000` | 308,032 B |
| `MCUSW` | `0x00140000` | **18,160,384 B (`0x1151b00`)** |
| `DSP0` | `0x01380000` | 1,619,072 B (`0x18b480`) |
| unnamed (`NOR_DATA_CF`) | `0x000592c0` | 1,216 B |

PPM (`rm561__09.97_31_wb1z.ppm_el`): one region, flash **`0x01520000`**,
length `0x51b4c0`. Content (`rm561__09.97_32_nsoi.image_el_blac`): one
region, flash **`0x02160000`**, length `0xac0000`; head is not an RM-709-style
FAT boot sector (repeated `f0` pattern; FAT16 volume sits at +0x10 inside a
NOR partition — see `rm561-analysis.md` §6).

Implied NOR layout: MCUSW `0x140000–0x1291b00`, DSP0 `0x1380000–0x150b480`,
PPM `0x1520000–0x1a3b4c0`, content `0x2160000–0x2c20000`, within a 64 MB
device (partitions to `0x3fc0000`).

Fork-breaking points:

- `Fpsx::image(name)` returns the **first** matching region. For RM-561 that
  is the 1,024-byte header copy of MCUSW, not the 18 MB image. Same for
  NOLO/PRIMAPP/UPDAPP/DSP0. Selection must be largest/last copy per name (or
  implement the real signed-image semantics; copies differ in the signature
  field).
- No `MCUSW1` → `boot.rs` OS-image loading errors out.
- No `GENIO_INIT` → `bootinfo.rs` errors out.
- PPM flash `0x1520000` ≠ fork-expected `0x1e00000`; current loader only
  warns, then loads PPM at the wrong VA `0x85b00000`.
- Content image is a NOR partition, not the FAT16 superfloppy `content.rs`
  assumes; its block magic will not be found.

### Entry stub

BB5 magic `0x809795a3` is shared. Header `+0x1c = 0x3d0` in both. But:

- RM-709: `+0x148 = 0x5dc`; at `+0x3d0` an ARM vector table
  (`e59ff024` = `ldr pc,[pc,#0x24]` …), reset literal `0x801305dc`.
  `bb5::os_entry` decodes exactly this.
- RM-561: `+0x148 = 0x3d0`; at `+0x3d0` is **code, not vectors**:
  `e24f4008` (`sub r4,pc,#8`) … forces SYS mode, loads literals
  `0xf01003d0` / `0xf0100000` (expected stub address / image base), spins
  forever if header `+0x164` (patched placement base) is non-zero and
  mismatched, then `bx` to Thumb at image `+0x410`. The same stub/literals
  appear in UPDAPP (same VA slot, update mode — not co-resident).
  `bb5::os_entry` rejects this image outright.

Early Thumb code at `+0x410` loads `r5 = 0x08004000`, sets SP from it,
stores `0x1800` at `[r5]`, saves `r0–r3`, and calls init functions — i.e.
early stack/internal RAM around **`0x08004000`**, and less loader hand-over
than RM-709 (no evidence yet that it consumes an `r2` boot-info tag list;
needs a trace to confirm).

Link-base proof for `0xf0100000`: string-pointer grid search gives 1,017/3,000
sampled string offsets referenced as `0xf0100000+offset` (next best grid base
≤170), matching the stub literals and the in-image start/end pair
`0xf0100000 / 0xf1251ac4`. MCUSW VA range is therefore
**`0xf0100000–0xf1251b00`**, NOR XIP through the MMU (MCUSW string:
`BSE: MMU switched on, R/O offset …`). The VA−flash delta `0xeffc0000` must
**not** be applied linearly to PPM/DSP0/content (it would overlap MCUSW);
no direct PPM VA could be validated from pointer literals.

---

## 3. Fork inventory: model-specific constants and hooks

Everything below is RM-614/RM-709-derived and **likely wrong for RM-561**
unless explicitly noted as reusable machinery.

### `layout.rs` (self-described RM-614 address map)

- Low RAM `0x00000000`+256 MB; SDRAM `0x80000000`+64 MB; peripheral bank
  `0x90000000`+256 MB; SoC IO window `0x08800000–0x08a00000`; LCDC window
  `0x08030000–0x08040000`; boot ROM `0x10000000`+1 MB; ROM secure service
  `0x10010808` with fixed service ID; high vectors `0xffff0000`; vector stub
  `0xe59ff018`; BB5 magic `0x809795a3` (this one *is* shared).
- MCUSW base `0x80130000`; MCUSW1 base `0x85000000`; PPM base `0x85b00000`;
  XIP windows `(0x85000000,0x85a0f600)`, `(0x85b00000,0x86300000)` with
  AP=11/domain 1/C+B section attributes.
- Bootinfo `0x80120000`; mode stacks FIQ `0x80128000`, IRQ `0x8012a000`,
  ABT `0x8012c000`, UND `0x8012e000`, SYS `0x80130000`, SVC `0x80126000`.
- DSP shared memory: command ring `0x8000c000` (in `+0x400`, out `+0x402`,
  128 entries), status ring `+0x404` (in `+0x504`, 32 entries), status flag
  `0x8000259c`; IPC/INTC base `0x08810000`; DSP doorbell `0x08810024`
  (bits 9); DSP IRQ line 1; TDMA frame 24 OS ticks.
- OS timer base `0x08800000`, compare `+0x0c`, counter `+0x10`, IRQ 0,
  5120 Hz, `TIMER_INSNS_PER_TICK=40625` (208 MHz assumption), sync delay 256.
- INTC banks `0x08810000 / 0x08810100 / 0x08810180`, ack `+0x08`,
  pending `+0x0c`.
- OS fatal-reset hook `0x809f6104`.
- Comments cite RM-614/RM-709 firmware addresses throughout (VMM tables, DSP
  region table, timer conversion, ROM pointers) — all firmware-specific.

### `soc.rs`

Broadcom-style OS timer at `0x08800000`; 3-bank INTC at `0x08810000`
(enable `+0x00`, ack W1C `+0x08`, pending `+0x0c`); IRQ via high vectors if
SCTLR.V; WFI fast-forward; DSP TDMA IRQ every 24 ticks; real-time pacing from
5120 Hz / 208 MHz; fast-boot behaviour tuned to RM-709 timeouts/No-SIM dialog.
Generic IRQ/WFI/pacing machinery is reusable; addresses, IRQ lines, timer
rate, DSP frame behaviour and clock assumptions are not established for
RAPGSM (and the 208 MHz figure is BCM21351's, not RAPGSM's).

### `machine.rs` / `bus.rs` / `hle-soc.json`

- Header: "ARM926EJ-S machine with RM-614 memory map". RAM regions built from
  `layout.rs`; default MMIO model `hle-soc.json`.
- Zero-memory execution detector treats only `0x80130000+0xe00000` and the
  MCUSW1 window as normal code.
- Prefetch-abort handler special-cases the XIP windows and installs 1 MB
  section mappings for MCUSW1+PPM in the guest L1 table.
- MMIO windows: DMAC `0x08020000`+64 KB, LCDC `0x08030000–0x08040000`,
  SoC IO `0x08800000–0x08a00000`, peripheral `0x90000000`+256 MB. Unclaimed
  registers fall back to sparse RAM backing (reusable mechanism — but only
  once the *correct* RAPGSM windows are mapped as MMIO).
- `hle-soc.json` exact values (`0x08880010=112`, `0x08830114|=1`,
  `0x0803001c|=0x80200000`, `0x08830028|=0x8200`,
  `0x089110a0..ac=1023`, `0x088ce018|=0x40200000`) are RM-614/RM-709 register
  facts; carry over only the mechanism.
- Exception/HLE machinery is generic. Unimplemented CP14/CP15 handling may be
  partly reusable for ARM926; RAPGSM TCM/Jazelle behaviour is unverified.

### `boot.rs` / `bb5.rs` loader

Current flow: parse FPSX → MCUSW at `0x80130000` → `bb5::os_entry` → MCUSW1
at `0x85000000` → PPM (expects flash `0x1e00000`) at `0x85b00000` → clear
MMU/D-cache/I-cache/high-vectors in SCTLR → banked stacks from `layout.rs` →
bootinfo → 8 vector stubs at `0xffff0000` → `r2=0x80120000` → LR=0 → Thumb
BKPT at ROM secure service `0x10010808` + HLE → patches, ADC HLE, I2C
power-on state, oslog, ISI, storage, fatal-reset HLE.

`bb5::os_entry` assumes BB5 magic, header `+0x1c` = vector-table offset,
first vector `ldr pc,[pc,#imm]`, reset literal = absolute entry, header
`+0x148` = entry offset hint. True for RM-709, false for RM-561 (§2).

### `bootinfo.rs`

Hand-over reverse-engineered from RM-614/RM-709: `r2` → tag list at
`0x80120000`, `{u32 type, u32 size, payload}`; tag 2 = end, 3 = link,
`0x0d` = power-on reason (bit 0 = power key), `0x0a` = image-table pointer,
`0x1f` optional/not provided. Image table entries `0x20` B (offset, size,
name at `+0x14`, `0xff` terminator) at bootinfo `+0x800`. Placed images
`PASUBTOC` `0x80100000`, `PAPUBKEYS` `0x8010f000`, `GENIO_INIT` `0x8010f800`
— and it **requires** GENIO_INIT, which RM-561 does not have. Comments cite
exact RM-709 caller addresses and a placement chosen because RM-709 OS did
not touch it over 1.5B instructions. None of this transfers automatically;
whether RM-561's loader/OS uses a boot-info tag list at all is unconfirmed
(TOC load addresses are all zero; image lookup may go through the NOR TOC).

### `patches.rs`

All absolute, RM-709-only: DSP version-wait `0x8073f4ae` (len 4, return
`r0=1`); I2C delay skips `0x806ee5cc` (len `0x14`), `0x806ee610` (len
`0x12`); delay function `0x80819c14`. Must be disabled in an RM-561 profile —
leaving them enabled patches nothing intended and risks hooking unrelated
code if maps overlap.

### `storage.rs`

XSR/BML/OneNAND HLE. Hooks: open `0x801eb500`, read `0x801eb4b0`, write
`0x801eb47a`, delete `0x801eb44a`, block-size `0x801eb5fc`, BML open
`0x801eb632`; 11-entry ops table copied from RM-709 pool (`0x801eb4b1` …
`0x801eb291`); device-sector table `0x80e5b2d8+0xc`; block-size variable
`0x80e5b2d8+8`; 512 B sectors; default device 64K sectors = 32 MB; block
size answered 128 KB (OneNAND geometry). Sparse host-file/memory disks are
reusable as backing; the guest interface, device IDs, geometry, partition
layout and FTL semantics are not. RM-561 is NOR (`NOR_DATA_CF` string; no
meaningful XSR/BML strings): it needs NOR flash emulation (erase/program
semantics, partition layout) or HLE at a newly identified NOR FTL/filesystem
layer. Package flash offsets for MCUSW/DSP0/PPM/content are known (§2);
user-filesystem partition, PM/NPC/CCC/HWC areas, erase-block sizes and FTL
format are not.

### `lcd.rs` (display)

LCDC `0x08030000`; DCS command `+0x00`, data/param/pixel `+0x04`, read
request `+0x08`, chip-select/bus `+0x18`, status `+0x1c` (idle/FIFO/
read-valid bits); GRAM **320×240**; OS sequence `0x11` sleep-out, `0x26`
gamma, `0x36` MADCTL, `0x3a=6` 18 bpp, rows 0–239, cols 0–319, `0x2c`
memory-write, 3 B/pixel; panel IDs for DCS `0xda/0xdb/0xdc` answered
`[0x45,0x4b,0x04]` (provisional); DMA mode LCDC `+0x18` bit 31 with DMAC
writing xRGB8888 words to the data register; MADCTL transpose/mirror assumes
320×240.

RM-561 panel is **240×320 portrait**. Even if it also uses MIPI-DCS-like
commands, controller base, register layout, DMA path, panel ID/init sequence,
orientation and GRAM dimensions cannot be assumed. RM-561 MCUSW has
`LCD:... Primary Display ON/OFF`, `LCD:... Secondary Display ON`,
`LCD: Sub Display Info Get` strings but not RM-709's `display_chipset_api`
strings. Related RAPGSM schematics show a parallel smart-panel interface
(`RDX/DCX/WRX/CSX/RESX/TE` + data lines), but no register mapping.

### `keypad.rs` / `skin.rs` / input maps

Keypad base `0x088ce080` (inside GPIO block), IRQ 5, 8 rows × 7 cols; state
`+0x20` keys 0–31 active-low, `+0x24` keys 32–63; control/config/interrupt
`+0x00/+0x04/+0x10..0x1c/+0x30/+0x34`; key index `row*8+col`; power/end key
= pseudo-key 255 routed to PMU/I2C model; hold time 614 OS ticks at 5120 Hz.
`skin.rs` is C3-00 shell geometry with 320×240 window and QWERTY hotspots;
desktop/Android maps are QWERTY-oriented.

RM-561 is ITU/T9: new matrix map, likely different row/col count, different
scanner base/IRQ, power-key path through RETU/TAHVO instead of BCM59036.

### `oslog.rs`

Logger hooks relocated for RM-709 by call-count matching: `0x8079dabc`
(fmt arg 0), `0x80790198` (arg 1), `0x80794f04` (arg 1), `0x80788f90`
(arg 1). Comments list RM-614 originals (`0x8083511c` 5130 sites,
`0x80827f1c` 1955, `0x8082d40c` 1029, `0x803a7b60` 309, plus energy/audio
loggers). Printf formatter + pass-through hook mechanism reusable; addresses
and possibly argument conventions must be rediscovered in RM-561 (BL-target
call-count + format-string xref clustering). Not relocated in this pass.

### `isi.rs`

Send hook `0x8037c304`, receive-return hook `0x8054d4e8`. Header layout
(media, receiver/sender device, resource, u16 length, receiver/sender
object, transaction ID, message ID, payload) is plausibly Nokia-common; hook
addresses are firmware-specific, and RM-561 modem/DSP resources/servers
cannot be assumed identical.

### Other device/HLE modules (all Broadcom/RM-709-specific)

- `analog.rs`: ADC read hook `0x80672ff0`, battery channel 6, 4687 µV/bit,
  nominal 4.0 V.
- `seccall.rs`: PA call return `0x8055cb6e`, ROM secure service `0x12`,
  descriptor layout from RM-709. (No `0x10010808`/`0x10010809` literal exists
  in RM-561 MCUSW; RM-709 has 48 refs to the Thumb form.)
- `dsp.rs`: Broadcom pg5 command/status rings, fast queue `0x8000c508`,
  in/out `0x8000c588/0x8000c58a`, DSP addresses like AMCR `0xe540`.
- `audio.rs`: pg5 audio commands, NEWAUDFIFO ring `0x80010000`, control words
  `0x8000201e/22/26`, `STEREOAUDMOD` DSP register `0xe7d0`.
- `sim.rs`: SIM controller `0x08860000`, IRQ 4, Broadcom SIMIO offsets/bits.
- `dmac.rs`: PL080-style DMAC `0x08020000`, IRQ 20, display channel 7 → LCDC.
- `gptimer.rs`: GP timer `0x08830100`, IRQ 11, offsets/expiry bits.
- `gpio.rs`: GPIO status `0x088ce050/54`, IRQ 6, PMU interrupt = GPIO 21.
- `i2c.rs`: Broadcom BSC `0x088a0020` IRQ 7, `0x088b0020` IRQ 13; BCM59036
  PMU at I2C slave `0x08` (power key/charger/RTC behaviour).
- `rtc.rs`: BCM59036 RTC registers `0xd4..0xda`, watchdog seconds
  `0x088a0008`, 5120 Hz conversion.
- `content.rs`: factory C: FAT16 superfloppy assumption, RM-614 volume
  150656 sectors, writes into storage device 0.
- `nucleus.rs`: TCB layout may be reusable; scan ranges are model-specific
  (SDRAM `0x80000000`+64 MB, `0x08000000`+48 MB).
- Android frontend: explicitly RM-709 fork, framebuffer fill assumes
  320×240.

---

## 4. Literal evidence: fork map absent, RM-561 map present

Exact literal-pool counts, RM-561 MCUSW vs RM-709 MCUSW (same scanner):

| Fork base | RM-561 | RM-709 |
|---|---:|---:|
| `0x08800000` OS timer | 0 | 0 (built from offsets) |
| `0x08810000` INTC/IPC | 0 | 27 |
| `0x08830100` GP timer | 0 | 9 |
| `0x08860000` SIM | 0 | 40 |
| `0x088a0000` watchdog/I2C area | 0 | 10 |
| `0x088a0020` / `0x088b0020` I2C | 0 | 2 / 1 |
| `0x088ce000` GPIO/keypad block | 0 | 40 |
| `0x088ce080` keypad | 0 | 4 |
| `0x08020000` DMAC | 0 | 1 |
| `0x08030000` LCDC | 0 | 8 |
| `0x10010809` ROM sec service (Thumb) | 0 | 48 |
| `0x80130000` MCUSW base | 0 | 7 |
| `0x85000000` MCUSW1 base | 0 | 1 |
| `0x90000000` peripheral base | 0 | 1 |

Deref-ranked RM-709 candidates reproduce the Broadcom map cleanly
(`0x088ce000` 72 refs/131 deref, `0x08860000` 40/112, `0x08810000` 50/102,
`0x08810100` 54/96, `0x08880080` 77/77, `0x08830100` 18/42, `0x08030000`
15/20). RM-561 shows no cluster there at all — instead:

### Code/rodata VA `0xf0100000–0xf1251b00` (high confidence)

54,940 Thumb literals in `0xf0000000–0xf2000000`, dense through the image
range; e.g. `0xf11bd490` 3,099 refs, `0xf0f1ba90` 792, `0xf0f1bc74` 496,
`0xf0b473f8` 443. String-grid validation pins the base at exactly
`0xf0100000` (§2). Literals slightly below `0xf0100000` (the `0xf0f1xxxx`
cluster) suggest a secondary rodata window or another mapped image; exact
identity unresolved.

### Writable RAM/globals VA `0xd8000000–0xd845xxxx` (high confidence)

44,437 Thumb literals in `0xd8000000–0xd9000000`; dense 64 KiB clusters at
`0xd8000000, d8030000, d8050000, d8060000, d80a0000, d80b0000, d80d0000,
d80e0000, d8140000, d8440000, d8450000`; 99th percentile ≈ `0xd8457b94`.
Heavily dereferenced globals: `0xd8001820` (1,230 refs), `0xd8457764`
(1,070), `0xd80d7844` (1,079), `0xd814b650` (891), `0xd8001868` (785).
Early code and UPDAPP use the same range (`0xd8000fe0`, `0xd8000b04` ×233 in
UPDAPP). This is the main SDRAM VA window (32 MB physical; map
`0xd8000000`+32 MB for a first attempt even though observed globals end
≈`0xd8460000`). It replaces fork SDRAM `0x80000000`; DSP shared memory,
framebuffer, heap, stacks and task data offsets within it must be
rediscovered — do not assume fork offsets. (Physical SDRAM base behind the
VA is unknown; `0x80xxxxxx` aligned words exist but at instruction-noise
levels compared with the `0xd8` literal evidence.)

### Early/internal RAM `0x08000000` area (medium confidence)

MCUSW entry sets SP to `0x08004000`. NOLO dereferences `0x08003e00`
(30 refs, offsets 0,4,12,28,76,80,82,84,86,88,92,140,144,148,168,172),
`0x08003e80` (12 refs), `0x08003ef0` (8), `0x080006e0` (20), `0x080006d8`,
`0x08003ea0`. Map at least `0x08000000–0x08010000` as RAM for a boot attempt.
It may be internal SRAM / boot workspace / a register block with RAM-like
state. It is **not** the fork's LCDC/DMAC region: `0x08020000`/`0x08030000`
have zero RM-561 literal refs.

### Peripheral VA windows `0xffb00000`, `0xffc00000`, `0xffd2xxxx–0xffd5xxxx`

This is the RM-561 MMIO map as far as literals reveal it. Deref-ranked
candidate bases (MCUSW+UPDAPP+NOLO; refs = literal loads, deref = tracked
immediate-offset accesses through the loaded register):

| Base VA | Refs | Deref | Offsets seen | Images |
|---|---:|---:|---|---|
| `0xffb01000` | 57 | 208 | 0 | MCUSW+UPDAPP |
| `0xffd32700` | 73 | 156 | 0,4,8,…,84 | MCUSW+UPDAPP |
| `0xffd22200` | 68 | 147 | 4,8,12,16,20 | MCUSW+UPDAPP |
| `0xffd31c00` | 50 | 99 | 4,16,32,36,40,48,64,…,244 | MCUSW+UPDAPP |
| `0xffd36600` | 49 | 80 | 0,4,…,52,128 | MCUSW+UPDAPP |
| `0xffb00800` | 65 | 64 | 0 | MCUSW+UPDAPP |
| `0xffd40480` | 29 | 73 | 0,4,8,16,20,32,36,40,44,48 | MCUSW+UPDAPP |
| `0xffd32c80` | 35 | 42 | 4,8,40,48,52,56,84,88 | MCUSW+UPDAPP |
| `0xffb00000` | 95 | 7 | 0,4,40 | MCUSW+UPDAPP |
| `0xffd32cc0` | 25 | 35 | −60,−56,−12,16,20,24,192 | MCUSW+UPDAPP |
| `0xffc00080` | 25 | 28 | 4,8,12,16,20,24,28 | MCUSW+UPDAPP |
| `0xffc00000` | 17 | 27 | 4,8,12,16,28,32,36,44 | MCUSW+UPDAPP |
| `0xffd31dc0` | 10 | 30 | 4,16,32,40,44,52,56 | MCUSW+UPDAPP |
| `0xffd40780` | 43 | 11 | 0,4,8,132 | MCUSW+UPDAPP |
| `0xffd40100` | 8 | 26 | 4,8,32,36,40,44,48,104 | MCUSW+UPDAPP |
| `0xffd36000` | 17 | 21 | 4,8,12,52 | MCUSW |
| `0xffd30400` | 7 | 24 | 4,8,…,80 (dense) | MCUSW |
| `0xffd32000` | 13 | 18 | 4,8,12,16,20 | MCUSW |
| `0xffd34000` | 8 | 20 | 4,12,20,32,36,48 | MCUSW+UPDAPP |
| `0xffd40180` | 12 | 15 | 4,8,40,72 | MCUSW+UPDAPP |
| `0xffd30700` | 6 | 18 | 4,8,24,28,32,44 | MCUSW+UPDAPP |
| `0xffd30600` | 5 | 18 | 4,8,…,92 | MCUSW |
| `0xffd42400` | 5 | 17 | 4,8,12,24,28,32,40,44 | MCUSW+UPDAPP |
| `0xffd30500` | 9 | 14 | 4,8,12,16,20,24,28,32,48 | MCUSW |
| `0xffd30300` | 5 | 14 | 0 | MCUSW+UPDAPP |
| `0xffbfd800` | 10 | 10 | 0 | MCUSW+UPDAPP |
| `0xffd32c00` | 9 | 10 | 16,24 | MCUSW+UPDAPP |
| `0xffd20700` | 7 | 10 | 24,28,32,36,40 | MCUSW |
| `0xffd20100` | 6 | 10 | 4,8,16,20,24,48,52,56 | MCUSW |
| `0xffd50000` | 5 | 4 | 20 | MCUSW+UPDAPP |

64 KiB-window totals (deref): `0xffd30000` 648, `0xffb00000` 279,
`0xffd20000` 188, `0xffd40000` 182, `0xffc00000` 70. Early MCUSW code also
references `0xfe000000` (exception-vector area candidate; handler table near
image `+0x5d8` starts `fe000000, f0100bdc, f0100ba0, …`) and `0xffff0000`
twice — vector placement needs trace confirmation, do not assume the fork's
HIVEC model.

**Physical↔VA relation:** NOLO/PRIMAPP/early code (pre-MMU) dereference
physical-looking bases `0x20030700` (6 refs, offsets 4,8,20,24,28,32,44,48,
52,56,60), `0x20032c00`, `0x20032d00`, `0x20036900`, `0x20040400`,
`0x20050000`, `0x201fd800`, `0x20030300`, `0x20031cc0` — and the OS VA list
contains the exact counterparts `0xffd30700`, `0xffd32c00`, `0xffd32d00`,
`0xffd40400`, `0xffd50000`. So peripherals sit at physical `0x20000000`+
and are MMU-mapped at VA `0xffd00000`+ (delta `0xdfd00000`) in the OS;
`0xffb00000`/`0xffc00000` are presumably adjacent physical windows
(`0x1fe00000`/`0x1ff00000` if the same delta holds — unverified).

What the candidates likely are — **not identified individually**. Patterns
worth using as hypotheses only:

- `0xffb00800`/`0xffb01000`/`0xffbfd800`: dereferenced *only* at offset 0,
  very often. Single-register blocks: interrupt acknowledge/pending, a
  mailbox/doorbell, or a status/clear register are plausible shapes.
- `0xffd22200` (offsets 4–20 only) and `0xffd32000` (4–20): small register
  files — timer-like or UART-like shape.
- `0xffd32700`, `0xffd31c00`, `0xffd36600`, `0xffd40480`: wide offset ranges —
  larger controllers (display, DMA, SIM, USB, DSP interface are all
  candidates; no assignment is justified yet).
- Dense `0xffd3xxxx` sub-blocks every `0x100` (`30300,30400,30500,30600,
  30700,31c00,31d40,31dc0,32000,32700,32800,32c00,32c80,32cc0,32d00,34000,
  36000,36400,36600,36700`) look like a RAP peripheral fabric with many small
  blocks — consistent with timer/INTC/GPIO/keypad/CBUS/SIM living in this
  window, but which is which is exactly what literals cannot say.

### Low flash-offset-like literals

Many literals in `0x01000000–0x022xxxxx` match NOR partition offsets
(MCUSW `0x140000`, DSP0 `0x1380000`, PPM `0x1520000`, content `0x2160000`;
e.g. `0x01570000`, `0x02200068`, `0x0216003c` with many refs, no deref).
These are partition/FTL/resource parameters, not CPU MMIO. Similarly the
top low deref candidates (`0x012f0000`, `0x01710000`, `0x016f0000`) occur in
tables alongside RAM pointers and ASCII — do not label them MMIO.

### String evidence

RM-561 MCUSW contains: `Nokia 2700 classic`, `RM-561`, `Series 40`,
`LCD:... Primary/Secondary Display`, `TRACE_KEYPAD_ITU`/`KEYPAD_ITU`,
`GENIO`/`AVGenIOState` (but no GENIO_INIT image), `NOR_DATA_CF`, `CBUS`,
`Retu`/`RETU`, `TAHVO`, `DSP_PRODUCT_INFO_IND`, ATR/DSP init strings.
Absent (present in RM-709): `BCM213x1`, Broadcom USB/PMU strings,
`pg5_shared_mem`, `display_chipset_api`, `CAL_keypad.c`, XSR/BML strings,
`GENIO_INIT`, QWERTY keypad strings. A completely different chipset support
package, not a handset variant.

---

## 5. Timer / INTC / LCDC / keypad: what is and is not inferable

**Not inferred:** individual register bases, register layouts, IRQ line
numbers, timer rate, keypad matrix dimensions, LCDC command/data offsets,
panel ID/init sequence, DMA path. Web search found no public RAPGSM register
or memory map; exact-address searches (`0xd8000000`, `0xf0100000`,
`0xffd3xxxx`, RAPGSM timer/INTC) produced nothing usable. Related RAPGSM
service material confirms RAPGSM + NOR/SDRAM combo and RETU/TAHVO/CBUS
architecture, not addresses.

**Inferred:** the windows those devices must live in
(`0xffb00000`/`0xffc00000`/`0xffd20000–0xffd5ffff` VA, physical
`0x20000000`+), the ranked candidate-base table in §4, and the negative
result that none of the fork's bases (`0x08800000` timer, `0x08810000` INTC,
`0x08030000` LCDC, `0x088ce080` keypad, IRQ lines 0/5/6/11/20, 5120 Hz)
apply. Fork values to discard wholesale: timer compare `+0xc`/counter
`+0x10`; INTC banks `+0x000/+0x100/+0x180`, ack `+0x8`, pending `+0xc`;
LCDC DCS offsets and 320×240 GRAM; keypad state `+0x20/+0x24` active-low
8×7; GPIO `0x088ce050`; BCM59036 I2C PMU/RTC/ADC.

Next evidence needed (in order of leverage):

1. Boot-trace with broad MMIO logging over `0xffb00000–0xffe00000` +
   physical `0x20000000–0x20100000` + `0x08000000–0x08010000`: first polling
   loops and register accesses identify timer/INTC/clock blocks quickly.
2. Disassembly of early init + interrupt registration (find OS tick handler,
   timer compare/counter accesses, IRQ dispatcher and line table).
3. String-xref work: `LCD:` strings, `KEYPAD_ITU`, `Retu`/`TAHVO`/`CBUS`,
   `NOR_DATA_CF` → driver functions → their literal pools. (First pass:
   most such strings are not referenced by aligned literals — referenced via
   tables/offsets — so this needs proper xref analysis, not literal search.
   `NOR_DATA_CF` at image `+0x2e84` is referenced at `+0x31c0`, pool also
   containing `0xf01054c8`, `0xd8000fcc`.)
4. Logger/ISI/storage hook relocation by BL call-count + format-string
   clustering, as was done for RM-709.

---

## 6. Minimal RM-561 boot attempt: dependency-ordered plan

### 6.1 Loader / package

1. FPSX image selection: largest (or last) copy per name; never first match.
2. Drop MCUSW1 and GENIO_INIT requirements.
3. Map MCUSW whole (header included) read-only at VA **`0xf0100000`**;
   entry PC = **`0xf01003d0`**, ARM state (stub switches to SYS + Thumb
   itself). Replace `bb5::os_entry` vector-table logic with header
   `+0x148` = entry offset for this profile.
4. Model the 64 MB NOR as partitions (TOC/boot `0x40000`, UPDAPP `0x60000`,
   MCUSW `0x140000`, DSP0 `0x1380000`, PPM `0x1520000`, content
   `0x2160000`) served through a NOR device model rather than fixed VAs;
   PPM/content VA is unvalidated — do not map at `0x85b00000`.
5. Do not install fork bootinfo (`r2=0x80120000`), HIVEC vector stubs, or
   banked stacks below MCUSW until RM-561 entry code is shown to expect
   them. Early code sets its own SP (`0x08004000`); required `r0–r3`,
   MMU/cache state at entry, and whether NOLO/PRIMAPP must run first (or can
   be HLE-bypassed) are open — the OS switches the MMU on itself
   (`BSE: MMU switched on…`), so the loader likely enters with MMU off and
   the image reachable at its link VA via a physical alias the emulator must
   provide.
6. Disable **all** RM-709 absolute HLE hooks/patches by default in the
   RM-561 profile (§3 list).

### 6.2 Exploratory memory map (first attempt)

| Range | Purpose | Confidence |
|---|---|---|
| `0xf0100000–0xf1251b00` | MCUSW NOR XIP (read-only) | High (proven base) |
| `0xf0000000–0xf2000000` backing | generous NOR/code window incl. `0xf0f1xxxx` secondary rodata | Medium |
| `0xd8000000–0xd9ffffff` | 32 MB SDRAM/globals VA | High for base, size from spec |
| `0x08000000–0x08010000` | early stack / internal SRAM / boot state | Medium |
| `0xffb00000–0xffe00000` | peripheral VA windows (MMIO-logging) | High for window |
| `0x20000000–0x20100000` | peripheral physical (pre-MMU code) | Medium-high |
| `0x00000000–0x03ffffff` | physical NOR / partition view | Medium-low |
| `0xfe000000` area | exception vectors candidate | Low — verify by trace |

Mapping unclaimed MMIO as sparse RAM (existing bus fallback) may let entry
code run far enough to reveal first real accesses, but polling loops can
spin or take wrong paths when status registers read as zero/RAM — log every
access in the peripheral windows from instruction zero.

### 6.3 CPU / boot state

Reusable: ARM926EJ-S/Thumb core, generic exception/HLE machinery.
Rediscover: reset/entry mode and stacks; MMU page tables mapping
`0xf01xxxxx`/`0xd8xxxxxx`/`0xffdxxxxx` (the OS builds them; the emulator
must not pre-install RM-709 XIP section fixups); cache/TCM configuration;
high vs low vectors (`0xfe000000` lead); boot arguments `r0–r3`; power-on
reason / hardware-config hand-over; secure ROM service existence, address
and protocol (no `0x10010808` evidence); PRIMAPP/NOLO role.

Clock/pacing: do not reuse 208 MHz / 5120 Hz. RAPGSM ARM9 clock is reported
as 235 MHz (BB5 table) or ~203 MHz (Wikipedia); OS tick rate unknown until
the timer is identified.

### 6.4 Devices, in boot-blocking order

1. **Timer + INTC** — identify from §4 candidates via trace/disassembly;
   everything else (Nucleus scheduling, delays, keypad hold, DSP frames)
   depends on the tick and IRQ model.
2. **Clock/reset/GPIO/CBUS + RETU/TAHVO** — power-on reason, power key, RTC,
   charging, battery ADC, audio/UI ASIC. Replaces `i2c.rs`/`rtc.rs`/
   `analog.rs`/`gpio.rs` wholesale.
3. **LCDC + panel** — 240×320 GRAM, new controller base/registers, panel
   init/ID from `LCD:` driver code; determine DMA vs direct GRAM writes
   (parallel smart-panel interface expected).
4. **Keypad** — ITU/T9 matrix, scanner base/IRQ from candidates, power key
   via RETU/TAHVO.
5. **Storage** — NOR emulation or NOR-FTL HLE (§3); content FAT16 volume
   inside its partition at +0x10.
6. **DSP/modem/audio/SIM** — discard pg5 protocol; `DSP0` loading/handshake,
   shared memory/mailbox/doorbell, SIM controller and ISI resources are new
   discovery. For a minimal UI boot, stubbing DSP/SIM failure paths may
   suffice, but stub points/expected replies must be found in RM-561 code —
   the RM-709 patch at `0x8073f4ae` does not transfer.
7. **Observability hooks** — relocate oslog/ISI/fatal/storage/ADC/delay
   hooks by call-count/string-xref analysis; never enable RM-709 addresses.

### 6.5 Risks / open questions

- Exact peripheral identification (timer/INTC/LCDC/keypad/SIM/CBUS/DMA/USB)
  is the main unknown; candidate list is §4, assignment needs trace +
  disassembly.
- PPM/DSP0/content VA (if any) unvalidated; NOR partition-driver path
  assumed.
- `0xf0f1xxxx` secondary rodata window identity; `0xffb/0xffc` physical
  backing; SDRAM physical base behind `0xd8000000`.
- Boot hand-over (`r0–r3`, boot-info, power-on reason), secure-service
  existence, PRIMAPP/NOLO necessity.
- DSP handshake expectations during early boot may block UI even with timer/
  INTC/LCDC solved (as the DSP version-wait did on RM-709).
- CPU clock discrepancy (235 vs ~203 MHz) affects pacing only, not
  correctness of a first boot.

---

## 7. Web sources

- Nokia 2700 classic (RM-561, RAPGSM, 240×320, 64 MB NOR, 32 MB DRAM):
  https://www.gtrxac.fi/wiki/Nokia_2700_classic
  https://en.wikipedia.org/wiki/Nokia_2700_classic
- BB5 chipset table (RAPGSM: Infineon, ARM9 235 MHz, 90 nm):
  https://www.gtrxac.fi/wiki/BB5_platform
- Nokia X2-01 RM-709 (Broadcom BCM21351, 208 MHz, S40 6th):
  https://www.gtrxac.fi/wiki/Nokia_X2-01
  https://en.wikipedia.org/wiki/Nokia_X2-01
- Broadcom SoC list (C3-00/X2-00/X2-01 = BCM21351):
  https://lpcwiki.miraheze.org/wiki/Broadcom_systems-on-chip
- Upstream c3emu (RM-614 only, ARM926EJ-S + RM-614 SoC devices):
  https://github.com/androettop/c3emu/blob/main/README.md
- Related RAPGSM service material (RETU/TAHVO/CBUS, NOR/SDRAM; no register
  map): https://www.manualslib.com/manual/4254639/Nokia-Rm-38.html?page=222
  and https://www.manualslib.com/manual/4254639/Nokia-Rm-38.html?page=227

No authoritative public RAPGSM register/memory-map documentation was found;
all RM-561 addresses above come from the firmware literals/entry stub, not
from documentation.
