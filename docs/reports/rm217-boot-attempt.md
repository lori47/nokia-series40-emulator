# Nokia 6300 RM-217 06.60 — inspection + desktop boot attempt

Date: 2026-12-17. User-supplied files only; no firmware bundled/redistributed.
Harness: `rm217-research/boot.py` (adapted copy of `rm561-research/boot.py`),
run: `TRACEPORT=1 QUIET=1 TIMER=1 FREECNT=1 TICK_INSNS=250 ../.venv/bin/python -u boot.py <insns>`

## Files (all parse exact-EOF, BB5 FPSX NOR variant)

| file | bytes | sha256[:16] | flash | payload |
|---|---:|---|---|---|
| rm217__06.60_69_pw57.mcusw | 15,194,609 | 519540547d5b3d8d | — | 943 blocks |
| rm217__06.60_68_cai3.ppm_i | 4,524,898 | 2e19c4c048b8e2c1 | 0x1080000 | 0x44f640, "MPPV 06.60 / 21-05-08 / RM-217" |
| rm217__06.60_49_khxa.image_i | 3,412,002 | e331e0ff49f827ab | 0x1600000 | 0x340000 FAT-like content |

MCUSW images (largest copy; 2 copies each, vs RM-561's 3):
NOLO 0x20300/0x3740, KEYS 0x25300, PRIMAPP 0x27300, PASUBTOC 0x29300/0xe3c0,
PAPUBKEYS addr=0xffffffff sentinel, UPDAPP 0x40000/0x3be40,
**DSP0 0x200000/0x110000, MCUSW 0x320000/0xd04a80**,
**PMM_CONF 0x1060000/0x740, SBIF_CONF 0x1068000/0x480** (new vs RM-561).
Header identical format to RM-561: entry offset +0x1c = 0x3d0, size +0x20.
Strings: "Nokia 6300 / RM-217", "V 06.60 21-05-08", BSE MMU string, TAHVO test strings.

## Platform identification

- **Nokia 6300 RM-217 = BB5 RAPGSM, ARM9 235 MHz, Series 40 3rd Ed FP2,
  240x320, 16 MB SDRAM** (web spec sources; RM-561 is RAPGSM S40 5th FP1 32 MB).
- Same family as RM-561 (2700), **not** RM-709 BCM21351: `BB5 ALGORITHM`,
  16 KiB FPSX blocks, NOR XIP MCUSW linked VA 0xf0100000 (0xf0 pointer
  histogram), single MCUSW + DSP0, no MCUSW1/GENIO_INIT/RAP3NAND, RETU/TAHVO CBUS.
- Therefore the RM-561 harness/engine work transfers; the X2 APK engine does not.

## Boot attempt (reused RM-561 harness, adapted flash layout)

Adaptations: file paths, PASUBTOC size 0xe3c0, DSP0 image-table VA 0xc0200000
size 0x110000, tag8 MCUSW size, PAPUBKEYS sentinel skip, PMM_CONF/SBIF_CONF
image-table entries, NOR VA window mapped at 0xc0000000, trace-port
(0x201ef000) log decode, halt hook at hw_reset f08a2548/f08a25b2.

Progress, in order:
1. BSE pre-init, **MMU switched on**, ACCPLL. Warning: DSP0 image not fully
   mapped (PMM-area overlap) — image-table VA for DSP0 still wrong/TBD.
2. CBUS same base 0x200307xx, INTC 0x40000088/8c + ack 0x20101000/0x20100800,
   timer block 0x20040128 (IRQ44) / 0x200401a8 (IRQ36) / freecnt 0x20040490 —
   same register map as RM-561.
3. **LCD tear pin + LCD POWER ON** at ~3.1M insns; LCD cmd writes da/db/dc.
4. PA gate calls ffff0808 (HLE return 1, same as RM-561).
5. OS assert hw_reset(13) at 4.45M: `get_tag(0xf,0)` returns null
   (assert LR f04ba27d). Tag 0xf is not in the RM-561 tag set; adding it to
   the bootinfo tag list breaks BSE early, so it is probably
   bootloader/PMM-generated. HLE in harness: get_tag f079c54c type 0xf
   returns fabricated struct whose +0xc field points at the PMM_CONF payload
   table (VA 0xc1060400; 8-byte entries {u16 id, u16, u8, u8, u16},
   first entries id 0x2a / 0x36, 0xffff terminator — format matches the
   consumer loop at f04ba2a6).
6. With that, boot advances to HW-variant/GPIO config selection
   (f0a64438 loop over PMM entries) and asserts again at 4.48M
   (assert LR f08a1dc7, default case in pin-config switch f08a1d40..).
   Selected variant byte / other tag-0xf fields (+0x10..+0x20) still wrong.

**Still no UI, no framebuffer image, no 6300 APK claim.**

## Percent / next

- Honest **~38%**: platform + container + BSE/MMU/LCD/timer/CBUS/INTC reuse
  proven on real RM-217 code; blocked much earlier than RM-561 (53%, DSP
  idle) at PMM/HW-config. The RM-561 DSP/timer/NOR models should transfer
  once past config selection, which is why it is not starting from zero.
- Next: decode tag-0xf fields + PMM_CONF entry semantics (which entry/byte
  selects 6300 variant, GPIO switch cases), fix DSP0 image-table VA/PMM
  mapping warning, SDRAM tag4 size for 16 MB, then NOR/DSP/timer path
  reusing RM-561 models. Own 6300 APK (like X2, pick own firmware files,
  no bundled firmware) only when UI boots on desktop, then phone test.

## Imported other-Muse report verification/merge (2026-12-18)

Imported report: `imported-other-muse/6300-research-report.md` (~45%,
reports only, no code; firmware SHA-256 prefixes match our RM-217 files
exactly). Verdict: **claims reproduce in our harness; merged honest percent
45%** (was 38). No UI/framebuffer/APK claim: LCD 16 setup writes, 3 data
writes (0xDA/DB/DC) only.

Env-gated knobs adopted into rm217-research/boot.py (default behaviour
verified identical): PMMCONF=1 (image-table PMM_CONF 0x18040000/0x740 +
real subimage copied there, fabricated get_tag HLE disabled), ASIC_LO/
ASIC_HI tag0 fields, CBUS_ADC_SEL<n>/CBUS_ADC_RAW (dev1 reg8 select bits
13:10, low10 = raw; other selects raw0 when modelling), TRACE217=1
milestone hooks. Standard env going forward: PMMCONF=1 ASIC_LO=2204
CBUS_ADC_SEL8=1e0 TIMER=1 FREECNT=1 FREECNT_MULT=2 TICK_INSNS=500.

Runs (TRACE217/TRACEPORT/QUIET/TIMER/FREECNT/MULT2/TICK500):
A PMMCONF only 8M: real get_tag(0xf) returns 0xe2138000 (BSE synthesizes
tag0x0F from PMM_CONF, no HLE), ASIC assert halt 5.412M.
B +ASIC_LO=2204 8M: config init completes 7.114M no bypass, ADC raw0 ->
battery 2581mV mode2 halt spin f08a25d0 (exact imported mode-2 halt).
C/D +CBUS_ADC_SEL8=1e0 to 25M/45M: battery 3833mV mode1 at 7.190M,
I2C ID-check 7.659M, completion-wait spin f098100e from 7.660M,
IRQ36 13.391M, IRQ44 21.776M + 38.165M (reprogram 0x8000), stable to
45M insn_limit, no hw_reset(22)/assert/unmapped. Timer fire times within
~8k insns of imported. Timing difference only: our config phase ~1.33M
insns longer (complete 7.114M vs imported 5.783M; I2C 7.660M vs 6.334M),
likely delay-loop/freecnt/CBUS-poll model difference; milestones unaffected.
DSP mailbox writes present, no new DSP/ISI/BT during I2C wait.
Adopt: retire fabricated get_tag-0x0F HLE for 6300 path (default-off
fallback only). Next blocker: I2C1 completion model (transfer engine
0xf0ae9820, IRQ/status PA 0x20032200, callback data halfword 0x5760/0x5761);
DSP/ISI/BT/FB still ahead. Percent 45 — reproduction raises confidence,
not the number.
