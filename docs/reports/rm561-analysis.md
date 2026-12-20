# Nokia RM-561 09.97 MCUSW analysis — link base, entry, XIP vs RAM, PPM/content

Date: 2026-12-17. Static analysis only; no emulator code modified, no firmware
redistributed or extracted to the workspace (offsets/values/short identifiers only).

Files analysed (user-supplied):

| file | size | sha256 (first 16) |
|---|---:|---|
| `rm561__09.97_33_gct4.mcusw` | 20,350,345 | `a68eb4f2c7cf125d` |
| `rm561__09.97_31_wb1z.ppm_el` | 5,361,083 | `421b9f2ab6e35458` |
| `rm561__09.97_32_nsoi.image_el_blac` | 11,285,464 | `9c6c9bc4a83e6979` |
| `rm709__08.75_6_dyvq.mcusw` (comparison) | 27,898,053 | `6ec9b5072888100d` |
| `rm709__08.75_7_u4ri.ppm_ms` (comparison) | 6,411,107 | `f5d23268d7d932e5` |
| `rm709__08.75_9_20o6.image_ms_059H465` (comparison) | 30,428,981 | `cd63f2f97d24fc6c` |

Method: FPSX container parsed with the same block grammar as
`c3emu-fork/crates/c3emu/src/fpsx.rs` (`0x54` raw / `0x5D` named, BE len/addr,
named block starts an image, contiguous `0x54` blocks continue it), then BB5
header words, the entry stub, aligned-word pointer histograms with
unique-value validation (odd pointers → Thumb `push {..,lr}` = `0xB5xx`
halfword; pointers → ASCII string starts), shifted-base controls, the on-flash
TOC, and the FPSX partition TLV.

## 0. Verdict

- **RM-561 MCUSW is NOR XIP, linked at VA `0xF0100000`, not RAM-loaded.**
  Image `0x1151B00` bytes → VA `0xF0100000–0xF1251B00`. There is no MCUSW1;
  the single MCUSW contains code+rodata that RM-709 splits into MCUSW
  (RAM `0x80130000`) + MCUSW1 (XIP window `0x85000000`).
- **Entry/reset:** no ARM vector table. BB5 header `+0x1C = +0x148 = 0x3D0`;
  at image `+0x3D0` (VA `0xF01003D0`) is a small ARM position-independent
  stub that verifies placement and branches to Thumb code at `+0x410`
  (VA `0xF0100411`). The fork's `bb5.rs::os_entry` (expects
  `ldr pc,[pc,#imm]` vector table at `+0x1C`) will reject this image.
- **Flash:** MCUSW at flash `0x140000`, DSP0 at `0x1380000`, PPM at
  `0x1520000`, content FAT partition at `0x2160000`, all in one NOR address
  space partitioned in 64 KiB units up to `0x3FC0000`. TOC load-address field
  is `0` for every RM-561 image (vs `0x80130000` etc. on RM-709) — i.e.
  execute/read in place, loader does not copy MCUSW to SDRAM. The kernel
  MMU-maps the NOR read-only at `0xF0100000` ("BSE: MMU switched on, R/O
  offset …" string at MCUSW `+0x48B4`); VA−flash offset for MCUSW is
  `0xEFFC0000`, but that delta cannot be applied linearly to PPM/DSP0 (it
  would overlap MCUSW's VA range), so PPM/DSP0/content are reached through
  the NOR/partition drivers or a separately mapped window — **no direct
  PPM VA could be validated from pointer literals** (§6).
- **Fork impact:** `layout.rs`/`boot.rs`/`bb5.rs`/`bootinfo.rs`/`content.rs`
  assumptions (MCUSW `0x80130000` + MCUSW1 `0x85000000`, PPM flash
  `0x1E00000` → `0x85B00000`, GENIO_INIT present, first named FPSX region is
  the image, content = FAT volume at offset 0) all fail for RM-561; details
  in §8. A profile would instead place MCUSW whole at `0xF0100000`, enter at
  `0xF01003D0`, and model NOR partitions for PPM/DSP0/content.

## 1. FPSX container differences

| | RM-561 `.mcusw` | RM-709 `.mcusw` |
|---|---|---|
| FPSX header | `B2`, hlen `0x5042`, 18 TLVs | `B2`, hlen `0x1ED`, 17 TLVs |
| TLV `0xC3` | `BB5 ALGORITHM` | `XSR 1.6` |
| TLV `0xC8` | partition table (below) | absent |
| TLV `0xC9` | `0808` | `0909` |
| TLV `0xCD/CE/CF/D1` (BE u32s) | `00319750 / 00632EA0 / 00632EA0 / 00017ED0` | `0009EB10 / 00632EA0 / 00632EA0 / 00017ED0` |
| TLV `0xF4` | `06.02.002 / Elf2flash 09.07.000 / CMT` | `06.02.002 / Elf2flash 09.44.000 / CMT` |
| blocks | 1256 total; 1224 × 16384 B data blocks | 504 total; 482 × 57344 B data blocks |
| block flags | `000000` on all blocks | `000300` on all blocks |
| named images | NOLO, KEYS, PRIMAPP, PASUBTOC, PAPUBKEYS, UPDAPP, **DSP0, MCUSW** (+ unnamed NOR_DATA_CF) | KEYS, ADA, PRIMAPP, RAP3NAND, PASUBTOC, PAPUBKEYS, UPDAPP, **MCUSW, MCUSW1**, GENIO_INIT, ISA+DYNSW |

16 KiB blocks + zero flags + `BB5 ALGORITHM` + partition TLV is the NOR
variant; 57344 B (=28×2048) blocks + `000300` + `XSR 1.6` is the
OneNAND/XSR variant. Same split in the PPM and content files (RM-561 PPM:
327 blocks, 326×16384; content: 688×16384; RM-709 PPM: 112 blocks,
111×57344).

**Triple header copies (fork-breaking):** every RM-561 named image appears
three times at the same flash address. For large images the first two copies
are header-only (`0x400` B) and only the third is followed by continuation
blocks (MCUSW: `0x400, 0x400, 0x1151B00`; DSP0: `0x400, 0x400, 0x18B480`;
UPDAPP: `0x400, 0x400, 0x4B340`); small images repeat in full (PASUBTOC
3×`0xEA40`). Headers differ only in word `+0x0C` (sometimes) and the
128-byte signature/hash field at `+0x350–0x3CF` (MCUSW copy0 vs copy2:
128 differing bytes, offsets 12 and 848–975). `fpsx.rs::image()` returns the
**first** match, so the fork would load a 1024-byte header as "MCUSW".
Selection must be largest/last copy per name. RM-709 has exactly one copy
of each image.

## 2. Flash map (FPSX regions + TOC + partition TLV)

Named/largest regions in the RM-561 `.mcusw`:

| image | flash | length | end |
|---|---|---:|---:|
| (unnamed, `RAP3`/`TOC` marker) | `0x400` | `0xA0` | `0x4A0` |
| TOC | `0x40000` | `0x240` | `0x40240` |
| NOLO | `0x402C0` | `0x4040` | `0x44300` |
| KEYS | `0x452C0` | `0x580` | `0x45840` |
| PRIMAPP | `0x472C0` | `0x600` | `0x478C0` |
| PASUBTOC | `0x492C0` | `0xEA40` | `0x57D00` |
| PAPUBKEYS | `0x582C0` | `0x600` | `0x588C0` |
| NOR_DATA_CF (unnamed in FPSX) | `0x592C0` | `0x4C0` | `0x59780` |
| UPDAPP | `0x60000` | `0x4B340` | `0xAB340` |
| **MCUSW** | **`0x140000`** | **`0x1151B00`** | **`0x1291B00`** |
| **DSP0** | **`0x1380000`** | **`0x18B480`** | **`0x150B480`** |
| PPM (`.ppm_el`) | `0x1520000` | `0x51B4C0` | `0x1A3B4C0` |
| content image (`.image_el_blac`) | `0x2160000` | `0xAC0000` | `0x2C20000` |

On-flash TOC at `0x40000`: 0x20-byte entries
`{u32 flash_offset_from_TOC, u32 size, u32 0, u32 0, u32 load_addr, char name[12]}`.
Decoded (flash = `0x40000 + offset`):

| entry | flash | size | load_addr |
|---|---:|---:|---:|
| SWBL | `0x40000` | `0x80000` | 0 |
| NOLO | `0x402C0` | `0x4028` | 0 |
| KEYS | `0x452C0` | `0x2000` | 0 |
| PRIMAPP | `0x472C0` | `0x5F4` | 0 |
| PASUBTOC | `0x492C0` | `0xEA30` | 0 |
| PAPUBKEYS | `0x582C0` | `0x1000` | 0 |
| UPDAPP | `0x60000` | `0x5F000` | 0 |
| SUSD | `0xBF000` | `0x1000` | 0 |
| NPC / HWC / R&D / CCC | `0x20000 / 0x25000 / 0x2A000 / 0x30000` | `0x5000/0x5000/0x6000/0x10000` | 0 |
| DSP0 | `0x1380000` | `0x18B444` | **0** |
| MCUSW | `0x140000` | `0x1151AC4` | **0** |
| NOR_DATA_CF | `0x592C0` | `0x484` | 0 |
| PPM | `0x1520000` | `0x8A0000` (partition) | **0** |

RM-709 TOC (at `0xA0000`, same entry format) by contrast has non-zero
load addresses exactly for the RAM-loaded images: PASUBTOC `0x80107000`,
PAPUBKEYS `0x80126000`, UPDAPP `0x80930000`, **MCUSW `0x80130000`**,
NPC/CCC/HWC `0x80101000/0x80102000/0x80103000`; and 0 for the XIP/flash
images MCUSW1 (flash `0x1300000`, size `0xB00000`), GENIO_INIT, ISA+DYNSW,
PPM (flash `0x1E00000`, size `0x800000`). RM-561 load_addr = 0 everywhere
is therefore meaningful: nothing is copied to SDRAM by the loader.

FPSX TLV `0xC8` partition table (entries of `{u16 start, u16 end}` in
64 KiB units, `0xFFFF` terminator per record group) decodes consistently
across the three RM-561 files:

- `.mcusw`: `0004–000B, 000C–0013, 0014–0137, 0138–0151`
  → `0x40000–0xBFFFF` (boot/TOC/UPDAPP), `0xC0000–0x13FFFF` (reserved),
  `0x140000–0x137FFFF` (MCUSW partition, `0x1240000`),
  `0x1380000–0x151FFFF` (DSP0 partition, `0x1A0000`)
- `.ppm_el`: `0152–01DB` → PPM partition `0x1520000–0x1DBFFFF` (`0x8A0000`,
  matches TOC size)
- `.image_el_blac`: `01DC–0215, 0216–03FB` → `0x1DC0000–0x215FFFF` and
  `0x2160000–0x3FBFFFF` (content/user area; image data occupies the start
  of the second)

So the NOR address space spans at least `0–0x3FC0000` (~64 MiB device).
NOR_DATA_CF (`nor_data_conf_subimage_v0.1` string at its `+0x468`) carries
matching records containing `0x2160000`, `0x1DC0000`, `0x3FC0000`,
`0x3FE0000`. MCUSW strings include `NOR_DATA_CF` (`+0x2E84`, `+0x3CC0`),
`RAP3` (in a TOC-name table at `+0x98928`), model/version
`V 09.97 / 18-06-10 / RM-561` at `+0x1109F22`, and `Nokia 2700 classic /
RM-561` at `+0xDD6492`. No `OneNAND`/`RAPIDO` strings; `BCM2048A1`
(Bluetooth) at `+0x111FAA4` is the only `BCM` hit that is not data noise.

## 3. BB5 signed-image headers

First `0x400` bytes; little-endian words. Non-zero fields:

| offset | RM-561 MCUSW | RM-561 DSP0 | RM-561 UPDAPP | RM-709 MCUSW | RM-709 MCUSW1 |
|---|---|---|---|---|---|
| `+0x00` magic | `809795A3` | `809795A3` | `809795A3` | `809795A3` | `809795A3` |
| `+0x04` type | 2 | 2 | 2 | 2 | 2 |
| `+0x08` | `98022316` | `98022316` | `98022316` | `98030047` | `98030047` |
| `+0x0C` | `4C1ADC74` | `4C1ADC72` | `4C1ADC71` | `4F0D019C` | `4F0D019D` |
| `+0x10` | `0003B56B` | `0003B56B` | `0003B56B` | `0008B9C2` | `0008B9C2` |
| `+0x14` | `009D30A0` | `009D30A0` | `009D30A0` | `009DCCF0` | `009DCCF0` |
| `+0x18` | `0x168` | `0x168` | `0x168` | `0x168` | `0x168` |
| `+0x1C` code/vector start | **`0x3D0`** | `0x3D0` | `0x3D0` | `0x3D0` | `0x3D0` |
| `+0x20` signed-content end | `0x1151AC3` | `0x18B443` | `0x4B31B` | `0xC834CF` | `0x9F9E67` |
| `+0x148` entry offset | **`0x3D0`** | `0` | `0x3D0` | `0x5DC` | `0x5DC` |
| `+0x14C` | `0x284` | `0x4` | `0x284` | `0x284` | `0x284` |
| `+0x150` | 0 | 0 | 0 | 0 | 0 |
| `+0x154` | `F11BD2E8` | 0 | 0 | `80C304D8` | `80C304D8` |
| `+0x158` name | `CMCU` | `CDSP` | `CMCU` | `CMCU` | `CMCU` |
| `+0x15C` | `0x2A30` | `0x2A30` | `0x384` | `0x2A30` | `0x2A30` |
| `+0x160` | `0x80` | `0x80` | `0x80` | `0x80` | `0x80` |
| `+0x164` | 0 | 0 | 0 | 0 | `80110000` |
| `+0x350–0x3CF` | 128 B signature/hash (differs per copy) | same | same | 128 B | 128 B |

Notes:

- `+0x20` is exactly the offset of the last non-`0xFF` byte in each image
  (MCUSW `0x1151AC3`, trailing `0xFF` padding 60 B to `0x1151B00`; DSP0
  `0x18B443`, 60 B pad; RM-709 MCUSW `0xC834CF`, 304 B pad). TOC size =
  `+0x20 + 1` for MCUSW/DSP0. Everything from `+0x3D0` to `+0x20` is the
  signed payload; there is no separate cert tail.
- `+0x0C` increments per image in package order (UPDAPP `…C71`, DSP0 `…C72`,
  MCUSW `…C73/C74`); timestamp-like, not an address. `+0x08/+0x10/+0x14`
  are package/hardware constants shared by all images in the package and
  differ between RM-561 and RM-709 — do not reuse RM-709 values.
- `+0x154` is a real in-image pointer on RM-561 (`0xF11BD2E8` =
  base+`0x10BD2E8`, referenced again at image `+0xE94E0`, `+0x372224`,
  `+0x3741A0`); on RM-709 it points into the RAM MCUSW image
  (`0x80C304D8` = `0x80130000+0xB004D8`) and MCUSW1 carries the same value.
  Semantics unknown; it is **not** a load/end address in either case.
- `+0x164`: 0 in file for RM-561 MCUSW; the entry stub treats a non-zero
  value as "expected placement base" (§4). RM-709 MCUSW1 has `0x80110000`
  here and ISA+DYNSW has its flash address `0x2600000`; GENIO_INIT 0.
- NOLO header differs: `+0x1C = +0x148 = 0x400`, name `NOLO`, `+0x154 = 0`.
  Its code at `+0x400` is ARM early-init with literals `0x08003EF0 /
  0x08003E00` at `+0x434/+0x438` (IRAM), then Thumb at `+0x420`.
- No GENIO_INIT image exists in RM-561 (only a `GENIO` name string inside
  MCUSW at `+0x34A528`); no ADA/RAP3NAND (those are the NAND boot path).

## 4. Entry / reset vector

RM-709 (for contrast): `+0x3D0` is an ARM vector table
(`E59FF024` ×5, `E1A00000`, `E59FF020` ×2, `BABEFACE`, literals at
`+0x3FC…`: reset `0x801305DC`, handlers `0x80130480/0x80130544/0x80130468/
0x80130424/0x8013096C/0x801309BC`). Header `+0x148 = 0x5DC` is the reset
target offset; `bb5.rs` decodes exactly this. MCUSW1 `+0x3D0…` is all zero
(no entry; pure XIP library/data).

RM-561 MCUSW `+0x3D0` is **code, not vectors** (identical stub in UPDAPP):

```
+0x3D0  E24F4008  sub  r4, pc, #8          ; r4 = runtime addr of +0x3D0
+0x3D4  E10F5000  mrs  r5, cpsr
+0x3D8  E3C5501F  bic  r5, r5, #0x1F
+0x3DC  E385501F  orr  r5, r5, #0x1F       ; SYS mode
+0x3E0  E121F005  msr  cpsr_cxsf, r5
+0x3E4  E59F5058  ldr  r5, [pc, #0x58]     ; literal +0x444 = F01003D0
+0x3E8  E0455004  sub  r5, r5, r4          ; r5 = expected - actual (delta)
+0x3EC  E59F4054  ldr  r4, [pc, #0x54]     ; literal +0x448 = F0100000
+0x3F0  E0444005  sub  r4, r4, r5          ; r4 = actual image base
+0x3F4  E5945164  ldr  r5, [r4, #0x164]    ; header +0x164
+0x3F8  E3550000  cmp  r5, #0
+0x3FC  13C55003  bicne r5, r5, #3
+0x400  11540005  cmpne r4, r5
+0x404  1AFFFFFE  bne  +0x404              ; spin forever if patched base != actual
+0x408  E28F4001  add  r4, pc, #1
+0x40C  E12FFF14  bx   r4                  ; -> Thumb at +0x410 (VA F0100411)
+0x440  08004000                           ; literal pool
+0x444  F01003D0                           ; expected stub address
+0x448  F0100000                           ; expected image base
+0x44C  0004B570  (Thumb code; in UPDAPP this word is EA000000)
```

So the stub is position-independent only to *check* placement: the image
must actually be mapped at `0xF0100000` (or header `+0x164` patched to the
actual base, which would still leave all absolute `0xF01xxxxx` literals
wrong). UPDAPP shares the same link base `0xF0100000` — it occupies the
same VA slot when running (update mode), it is not co-resident with MCUSW.
Exception vectors are installed later by the kernel (early literal table at
`+0x5D8`: `FE000000, F0100BDC, F0100BA0, F0100CE4, F0100C58`; handler
table at `+0x4D10…` with `0xF01050xx`/`0xF11Exxxx`/`0xF120xxxx` entries).
For an HLE loader the entry is simply PC = `0xF01003D0`, ARM state; the
stub itself switches to SYS mode and Thumb. What register/stack state the
real loader (NOLO/SWBL) leaves — the RM-709 fork passes boot-info in `r2`
and banked stacks below MCUSW — is **not** determined by this static pass;
RM-561 early Thumb code at `+0x410` starts `46AD` (`mov sp, r5`) /
`4D0B` (`ldr r5, [pc, #0x2C]` → `0xF01003D0`), i.e. it sets up its own
stack from the relocation delta, suggesting less loader hand-over than
RM-709, but `r2`/boot-info usage needs a trace to confirm.

## 5. Pointer-literal ranges (link-base proof)

Aligned u32 words scanned: RM-561 MCUSW 4,540,096 words.

| range | count | unique | interpretation |
|---|---:|---:|---|
| `F0100000–F1251B00` (image at candidate base) | 204,650 | 136,131 | self pointers |
| `F0000000–F4000000` | 275,286 | 172,296 | self + Thumb BL-pair false positives (`F000/F7FF` halfwords) |
| `80000000–84000000` | 29,001 | 19,175 | SDRAM rw/zi data (sparse: rodata is in NOR) |
| `85000000–87000000` | 3,945 | 3,262 | no MCUSW1/PPM window; background level |
| `08000000–0A000000` | 14,510 | 8,463 | SoC/IRAM (incl. `08800000–08A00000`: 1,094/608; LCDC `08030000`: 84) |
| `09000000–0B000000` | 27,138 | 9,854 | peripheral/other (mostly instruction encodings) |
| `10000000–10100000` | 1,684 | 973 | boot ROM region (no `10010808` sec-service literal found) |

1 MiB buckets in the self range are dense throughout
(`F010:8593, F040:5902, F070:6751, F0C0:8114, F0E0:11592, F0F0:28129,
F100:38708, F110:47277, F120:8853`) and fall to background (~100 unique per
64 KiB) immediately past the image end (`F1220000`: 104 unique vs
`F1200000`: 3724, `F1210000`: 1173). Top 64 KiB buckets: `F11B0000` 7826,
`F0F20000` 7668, `F11C0000` 7170, `F1200000` 5235 — data tables near the
end of the image, as on RM-709.

Unique-pointer validation (the decisive test; duplicates excluded):

| image / candidate base | unique in range | odd | odd→Thumb push | →string start |
|---|---:|---:|---:|---:|
| **RM-561 MCUSW @ `F0100000`** | 136,131 | 48,721 | **24,854** | **5,582** |
| RM-561 MCUSW @ `F00FF000` (−0x1000) | 136,144 | 48,731 | 676 | 1,657 |
| RM-561 MCUSW @ `F0101000` (+0x1000) | 136,114 | 48,707 | 679 | 1,614 |
| RM-561 MCUSW @ `F00F0000` (−0x10000) | 136,248 | 48,764 | 531 | 1,640 |
| RM-561 MCUSW @ `F0110000` (+0x10000) | 135,902 | 48,614 | 535 | 1,573 |
| RM-561 MCUSW @ `F0000000` | 117,579 | 47,433 | 432 | 593 |
| RM-561 MCUSW @ `80130000` (fork base) | 6,924 | 2,907 | 25 | 28 |
| RM-561 MCUSW @ `85000000` (fork MCUSW1) | 1,900 | 862 | 9 | 2 |
| RM-561 UPDAPP @ `F0100000` | 626 | 283 | 134 | 144 |
| RM-709 MCUSW @ `80130000` | 75,824 | 20,704 | 7,269 | 6,351 |
| RM-709 MCUSW1 @ `85000000` | 60,046 | 27,915 | 18,471 | 4,133 |
| RM-709 MCUSW @ `F0100000` (control) | 10,459 | 4,390 | 29 | 93 |

Corroborating literals inside RM-561 MCUSW: image start/end pair
`F0100000 / F1251AC4` at `+0x4BD4` and again at `+0x4BFC` (end = signed
content end VA); `F0100000` also at `+0x28D0`, `+0x3CBC`, `+0x4178`.
Early-boot strings at `+0x486C` `BSE: bse_pre_init(0x%08X, …)`, `+0x48B4`
`BSE: MMU switched on, R/O offset 0x%08X`, `+0x5040` `WARNING: executable
code in doublemap area…`, `+0x5638–0x57xx` warnings that the R/O range VA
is 1 MiB-aligned, size >1 MiB, **physical start is NOT 1 MiB-aligned**, with
`SUGGESTION: Move MCUSW physical start address to 1 MB boundary`
(`+0x574A`). That matches flash `0x140000` (256 KiB-aligned) mapped to VA
`0xF0100000` (1 MiB-aligned): NOR XIP through the MMU, not a RAM copy and
not a plain chip-select window at flash offset (that would put MCUSW at
`F0140000` if NOR were at `F0000000`).

SDRAM usage is correspondingly small: only 9,132 unique `80xxxxxx` values
in `80000000–81000000` vs 83,316 for RM-709 MCUSW (whose code+rodata live
in RAM). RM-561 rw/zi/heap/stacks are in SDRAM at `0x80000000+`, but the
exact RAM size/top was not determined here (pointer density decays through
`8010/8020/8040/8080/80A0` buckets; no single repeated heap-end literal
stood out — top repeated `80xxxxxx` values are data patterns like
`80808080`×226).

## 6. PPM, DSP0, content image

### PPM (`rm561__09.97_31_wb1z.ppm_el`)
- Single unnamed FPSX region, flash `0x1520000`, length `0x51B4C0`,
  partition `0x1520000–0x1DBFFFF` (`0x8A0000`, TOC + TLV `0xC8` agree).
  Fork `boot.rs` expects PPM flash `0x1E00000` and loads it at
  `PPM_BASE 0x85B00000`; both are wrong here (it would only log the flash
  mismatch and still load at `0x85B00000`).
- Header is byte-reversed strings: `00 4D 50 50` ("PPM\0" LE),
  `V 09.97\n18-06-10\nRM-561\n(c) Nokia` at `+0x04`, variant `EL` at
  `+0x40`, chunks `TXET…`, `COMM…` — same container as RM-709 PPM
  (`V 08.75 / RM-709`, variant `MS`, flash `0x1E00000`, len `0x61CA00`).
  Entropy 7.654, zero 5.4%, `FF` 1.8% (RM-709: 7.653/6.9%/1.5%).
- **VA unknown.** TOC load_addr = 0. Candidate bases were tested by
  counting unique MCUSW pointers landing in the PPM and hitting PPM string
  starts: `F0AE0000` (linear NOR delta) 35,585 in-range but only 99 string
  hits and it overlaps MCUSW's own VA range; `F1340000` 5,601/14,
  `F14E0000` 5,202/14, `F1520000` 5,223/19, `85B00000` 334/1 — all
  background level (compare 5,582 string hits for MCUSW self-pointers).
  Exact constants `0x1520000` in MCUSW (8 hits, e.g. `+0x160F74`,
  `+0x290010`) are ARM instruction encodings, not literals. Conclusion:
  PPM is not directly pointer-addressed from MCUSW; it is read via the
  NOR/partition/resource layer (MCUSW string `Incompatible PPM data` at
  `+0x1B4799` has no aligned literal reference either). An emulator should
  expose the PPM partition through that layer or map it in a window the OS
  is observed to use in a trace — not assume `0x85B00000`.

### DSP0
- Flash `0x1380000`, length `0x18B480`, partition `0x1380000–0x151FFFF`.
  Replaces RM-709's ISA+DYNSW (flash `0x2600000`, `0x31C000`, header
  `+0x164 = 0x2600000`) as the DSP firmware; there is no GENIO_INIT.
- BB5 header: name `CDSP`, entry `+0x148 = 0`, `+0x14C = 4`, `+0x154 = 0`.
  Payload from `+0x400` is DSP code/data, `0xFF`-heavy (45% of aligned
  words are `FFFFFFFF`; second MiB entropy 2.00, 81.9% `FF`), no ARM
  pointer structure (validation at any candidate base: 0 push/string
  hits). TOC load_addr = 0: the MCU/DSP loader copies it to DSP memory;
  the fork's DSP HLE (`dsp.rs`, shared-memory protocol) does not execute
  DSP firmware, so DSP0 mainly matters as a partition the OS may read and
  as a version/handshake source — protocol addresses (cmd/status rings in
  `layout.rs`) are RM-614/RM-709-derived and unverified for RM-561.

### Content image (`rm561__09.97_32_nsoi.image_el_blac`)
- Single unnamed FPSX region using the **standard** `54 01 17 0E` blocks
  (688 × 16384 B, flags `000000`), flash `0x2160000`, length `0xAC0000`.
  This is a NOR partition image, not the RM-709 content format
  (`54 01 30 15 00 03 00` blocks addressed by FAT-volume offset, boot
  sector at volume offset 0, 150656 sectors × 512 B, spc 8 — what
  `content.rs` parses; it will not find its block magic here).
- At `+0x10` (after a 16-byte header `F0F00100 00FF0000 F0FFFFFF 00000000`,
  occurring once) is a FAT16 boot sector: jump `EB FE 90`, OEM `c330f563`,
  bps 512, spc 1, reserved 1, FATs 2, root entries 512, total16 60736
  sectors, media `F8`, spf 238, spt 32, heads 2, hidden 0, label
  `VOLUMELABEL`, type `FAT16`, signature `55AA` at `+0x20E`.
  Volume size = 60736×512 = `0x1DA8000`; starting at flash `0x2160010` it
  ends at `0x3F08010`, inside the `0x2160000–0x3FBFFFF` partition. The
  image file supplies only the first `0xAC0000` bytes (factory contents;
  trailing `FF` run of 128,982 B at the end); the rest of the volume is
  presumably erased NOR (`FF`) on a fresh phone. The preceding partition
  `0x1DC0000–0x215FFFF` is not written by this file (user area).
- So for emulation this is "NOR partition containing a FAT16 C: volume at
  +0x10", to be served through the NOR/filesystem layer — not a standalone
  `dev0.img` superfloppy as in `content.rs::install`.

## 7. RM-561 vs RM-709 summary

| | RM-561 09.97 | RM-709 08.75 |
|---|---|---|
| storage | NOR, 16 KiB FPSX blocks, flags `000000`, partition TLV | OneNAND/XSR, 57344 B blocks, flags `000300` |
| MCUSW flash / len | `0x140000 / 0x1151B00` | `0x420000 / 0xC83600` |
| MCUSW link base | **`0xF0100000` XIP** | `0x80130000` SDRAM (TOC load_addr) |
| second OS image | none (DSP0 instead) | MCUSW1 flash `0x1300000`, VA `0x85000000` XIP window |
| entry | stub `+0x3D0` → Thumb `+0x410`; hdr `+0x148=0x3D0` | vector table `+0x3D0`, reset `0x801305DC`; hdr `+0x148=0x5DC` |
| DSP firmware | DSP0 flash `0x1380000`, `0x18B480` | ISA+DYNSW flash `0x2600000`, `0x31C000` |
| PPM flash / len / variant | `0x1520000 / 0x51B4C0 / EL` | `0x1E00000 / 0x61CA00 / MS` |
| content | NOR partition `0x2160000`, FAT16 at +0x10, vol `0x1DA8000` | volume-offset blocks, FAT16 at 0, vol 150656×512 |
| boot images | NOLO, no ADA/RAP3NAND/GENIO_INIT | ADA, RAP3NAND, GENIO_INIT |
| TOC load addrs | all zero | RAM loads for MCUSW/UPDAPP/PASUBTOC/PAPUBKEYS/NPC/CCC/HWC |
| FPSX copies per image | 3 (first two header-only for large) | 1 |

## 8. What breaks in the current fork (no code changed)

- `fpsx.rs::image()` — returns first (header-only) copy; needs
  largest/last-copy selection for RM-561.
- `layout.rs` — `MCUSW_BASE 0x80130000`, `MCUSW1_BASE 0x85000000`,
  `PPM_BASE 0x85B00000`, `XIP_WINDOWS`, SDRAM/stack/boot-info placement
  below MCUSW, and all RM-709 HLE hook addresses are profile-specific.
  RM-561 needs MCUSW at `0xF0100000` (read-only XIP backing), no MCUSW1
  window, and re-derived hooks (oslog/storage/PA/DSP addresses will differ;
  e.g. the `0x10010808` ROM sec-service literal was not found).
- `bb5.rs::os_entry` — rejects the stub entry (word at `+0x3D0` is
  `E24F4008`, not `ldr pc,[pc,#imm]`); entry is base+`+0x148` directly.
- `boot.rs` — `OS_IMAGES` requires MCUSW1 (absent → error); PPM flash check
  expects `0x1E00000` (actual `0x1520000`) and loads PPM at `0x85B00000`
  (unvalidated VA, §6).
- `bootinfo.rs` — requires GENIO_INIT (absent → error) and places
  PASUBTOC/PAPUBKEYS at fixed RAM addresses; whether RM-561's loader/OS
  uses the same boot-info tag list at all is unconfirmed (TOC load addrs
  are zero; image lookup may go through the NOR TOC).
- `content.rs` — block magic/FAT-at-offset-0 assumption fails (§6).
- `machine.rs` — RAM map has no `0xF0100000` XIP region; XIP fault fixup
  only covers `0x85xxxxxx` windows; `in_code` range checks are RM-709 VAs.

Suggested RM-561 profile shape (for whoever implements it): parse FPSX
taking the largest copy per name; map MCUSW whole (header included) at
`0xF0100000` read-only; enter at `0xF01003D0` ARM/SYS; keep SDRAM at
`0x80000000`; expose NOR partitions (PPM `0x1520000`, DSP0 `0x1380000`,
content `0x2160000`, TOC/boot area) through a NOR device model rather than
fixed VAs; then re-derive HLE hooks from a boot trace. Stack/boot-info
hand-over, PPM VA (if any), SDRAM size, and DSP shared-memory addresses
remain to be determined by tracing, not by static analysis alone.

## 9. Caveats

- Pointer validation uses aligned words only; unaligned/Thumb-2 literal
  pools and offset tables are not counted, so counts are lower bounds —
  the base conclusion rests on the stub literals + TOC + the
  orders-of-magnitude validation gap, not on exact counts.
- Header field semantics beyond `+0x00/+0x1C/+0x20/+0x148/+0x158` are
  inferred from cross-image comparison, not documentation.
- "NOR" is inferred from block geometry, flags, partition TLV,
  NOR_DATA_CF, and XIP link base; the exact flash device/SoC variant was
  not identified from the images alone.
