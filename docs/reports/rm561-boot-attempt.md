# Nokia 2700 RM-561 boot attempt (2026-12-17)

Firmware supplied by Aleph (not bundled/redistributed):
- mcusw 20,350,345 B, PPM_EL 5,361,083 B (MPPV 09.97 RM-561), image_el_blac 11,285,464 B.

## Inspection
- BB5 FPSX NOR variant, 16 KiB blocks, exact EOF. MCUSW flash 0x140000 len 0x1151b00,
  DSP0 flash 0x1380000, PPM flash 0x1520000, content flash 0x2160000.
- No MCUSW1 / GENIO_INIT / RAP3NAND. Each named image appears 3x (first copies header-only);
  fork fpsx image() first-match would pick the 1 KiB header copy.
- MCUSW is NOR XIP linked VA 0xF0100000, entry 0xF01003D0 (header +0x1C=+0x148=0x3D0,
  direct PIC code, no vector table). RAM early stack 0x08004000.
- Existing fork binary rejects it: content "no data blocks", MCUSW vector-table check fails.

## Execution attempt (Unicorn ARM926, desktop only)
- MCUSW at 0xF0100000, entry 0xF01003D0: runs. Without boot-info (r2=0) it loops in the
  tag-list walker at 0xF0102A46 after ~1.1k insns.
- With r2 -> boot-info tags (0x0D power, 0x0A image table) it advances to a fatal
  assertion at 0xF0104684 (tag type 5 RAM region required).
- Adding tag 5 {size 0x02000000, base 0x08000000} advances to assertion 0xF01043F2
  (exactly one tag type 4 required).
- Tag 4 {0x08000000, 0x02000000} advances to ~118,702 insns, then MMU-map assertion
  at 0xF01034BA (duplicate/overlapping mapping) -> hw_reset_generate(13) halt loop
  0xF010331A. Log captured: "BSE: bse_pre_init(...)", "Failed assertion @ ...",
  "hw_reset_generate(13)".
- So early BSE pre-init executes real RM-561 code, but correct boot-info tag set
  (types 4/5/9/0xA/0x10/0x1A/0xC/0x19 seen in code) and RAPGSM MMIO
  (peripherals VA 0xFFB00000/0xFFC00000/0xFFD2xxxx, RETU/TAHVO CBUS, NOR partition
  storage, DSP0) are not yet modelled. All fork HLE hook addresses are RM-709-specific.

## Verdict
Does not boot to UI yet. No v1.5 APK built (would be a fake claim). Next step is a
new RM-561 machine profile: largest-copy FPSX, XIP loader + correct boot-info tags,
NOR partitions, RAPGSM timer/INTC/LCDC/keypad discovery from boot trace.
See rm561-analysis.md and rm561-soc-diff.md.

## Continuation (2026-12-17, later): MMU on, LCD power-on reached

Scratch harness: `rm561-research/{common.py,disas.py,boot.py}` (Unicorn ARM926,
`FAST=1` disables block counting; default run counts approx. insns via block sizes).
Firmware not bundled/redistributed; harness reads Aleph's files in place.

### Boot-info tags decoded (BSE pre-init 0xF01045EC, walker 0xF0102A46)
Tag = {u32 type, u32 size, payload}; type 2 = end, type 3 = link to next list.
Region tags all use payload `{+8=size, +0xC=physical base}` (earlier guesses had
size/base swapped — that, plus oversized tag 5, caused assertion 0xF01034BA:
mapper 0xF0103474 asserts if an L1 section entry is already nonzero).
- 0x0D: power-on reason (1 used). 0x0A: image-table pointer (required).
- 5 (exactly one): IRAM containing early stack 0x08004000; mapped VA 0xFF000000.
  Must be <=0x100000 (static map at 0xFF100000); harness used {0x4000,0x08000000}.
  Earlier 32 MiB size overlapped every static 0xFFxxxxxx mapping = the 0x34BA assert.
- 4 (exactly one): main SDRAM free-list region; page tables/heap carved from it,
  0x1D6B000 bytes mapped VA 0xD8000000. Harness {0x02000000,0x18000000} works;
  SDRAM PA 0x18000000 is inferred (see image-table note), not proven.
- 9 / 0x10 / 0x1A (optional, <=1 each): reserved SDRAM ranges carved from tag 4;
  0x10 mapped VA 0xE0800000, 0x1A mapped VA 0xEF000000, 9 not directly mapped.
  Omitting all three does not block boot to the current point.
- 0x0C / 0x19 (optional, <=1 each): handled post-MMU, payload +8/+0xC passed to
  helpers incl. 0xF010318C; semantics not yet determined; omitting both is fine so far.
- 0 (physical bank) + 8 (subregion inside a type-0 bank): **the missing piece.**
  VA = 0xC0000000 + (type8_base - type0_base); subregion mapped there, tag +0xC
  rewritten PA->VA. Without these, code VA 0xF0100000 is unmapped and the MMU
  switch faults at 0xF0104910. Harness: type0 {0x40000000,0}, type8 MCUSW
  {0x01152000,0x30100000} -> VA 0xF0100000, type8 NOR {0x03000000,0x01000000}
  -> VA 0xC1000000 (NOR_DATA_CF partition records at flash 0x1DC0000/0x2160000/
  0x3FC0000/0x3FE0000 must land inside a type-8 VA range or 0xF01030FA asserts).
  Type-0 base 0 / MCUSW PA 0x30100000 are constructed to satisfy the VA formula,
  not proven RAPGSM physical addresses. Mapper needs 1 KiB-aligned size/base/VA.
- 0x0F: synthesized from PMM_CONF/VECTORS image +0x3D0 struct if absent; not needed
  when NOR_DATA_CF is in the image table (then tags are plain-copied).
- 0x1C: synthesized from NOR_DATA_CF +0x3D0 struct if absent (0xF0102FEE).

### Image table
Entries 0x20 B: {s32 offset-from-table, size, ..., name[12] at +0x14}, 0xFF terminator.
Table must contain MCUSW covering VA 0xF0100000 (kernel-map 0xF010248E asserts at
0xF01024B0 if containing-image lookup for its own PC fails), plus PASUBTOC,
PAPUBKEYS, NOR_DATA_CF (copied from flash 0x592C0). If table is inside tag-4 SDRAM,
BSE identity-maps the image span; span calc only counts non-negative entry offsets,
so SDRAM PA 0x18000000 (table 0x18010800, MCUSW offset negative) works, while
0x80000000 made the span huge and asserted. This is the evidence for SDRAM PA
~0x18000000. Boot-info placed 0x18020000.

### Static MMU table (MCUSW +0x5500, {PA,size,VA,attrs})
0x00000000/1M->0x00000000; 0x20100000/1M->0xFFB00000 (trace/debug);
0x40000000/4K->0xFFC00000; 0x20010000/4K->0xFFD10000; 0x20020000/12K->0xFFD20000;
0x20030000/28K->0xFFD30000; 0x20040000/16K->0xFFD40000; 0x20050000/12K->0xFFD50000;
0x14000000/4K->0xFFE00000; 0xFFFF0400->0xFFFF0400 (vectors); 0->0xFF100000;
0x04000000->0xFF200000; PA 1/1M->0xE0004000 (odd, mapped literally).
L1 table VA 0xD0000000, heap chunks VA 0xE1xxxxxx, kernel stack VA 0xE0007xxx.

### Execution progress (approx. insns, block-size estimate)
- ~341k: "BSE: MMU switched on, R/O offset 0xC0000000" — MMU switch succeeds.
- ~1.16M: post-MMU kernel init, NOR_DATA_CF processing (needs NOR type-8 above).
- ~1.37M: semaphore/mailbox writes 0xFFD40204..0xFFD40218, GPIO/pin-mux block
  0xFFD31C00 stride-0x10 config writes, clock/reset block 0xFFD32C00 writes.
- Clock/power wait: write 0x2F50 to 0xFFD32D80, poll bit0 — modelled ready.
- Timer calibration 0xF03D2566: timer block VA 0xFFD40480 / PA 0x20040480,
  counter +0x10, latch +0x14 (write 0, read counter, wait change, delta>0x20).
  Modelled counter +=0x100 per read. 0xFFD40400 also read/written early.
- Semaphore wait 0xF03D35B0 on 0xFFD40204 (wait >=1; release writes -1/1) —
  modelled read=1 (real release presumably from DSP/other core).
- CBUS-like transaction engine VA 0xFFD30700 / PA 0x20030700: args <8/<0x20/<0x20,
  +0x1C=(a<<6|b), +0x20=data, +0x2C=len, +4 start/status, +8 status.
  RETU/TAHVO candidate; not proven.
- INTC candidate: 0xFFD40100/0xFFD40180 (+4=1,+8=3,+0x20..0x30=0),
  0xFFD40300 +8=0x600000, 0xFFD40380 +8=0x1FE, 0xFFD40480 +4=1 (init 0xF03D21D0);
  plus 0xFFC00000 block (+4=1,+0x10=0xFFFFFFFF,+0x1C=0, 0xFFC00080 +4=5,
  +0x88/+0x8C/+0x94/+0x98 writes). Which is the real INTC is not yet proven;
  no IRQ has been delivered in the harness yet.
- LCD serial block VA 0xFFD22200 / PA 0x20022200: +8 status bit3 poll,
  +4 config (0x05500000 etc.), +0x10 data/command, +0x14 data, +0xC=0x67.
  GPIO 0xFFD31C24/0xFFD31C28 = 0x5555/0xFFFF pin-mux before LCD ID read.
  Modelled status bit3=1: ID commands 0xDA/0xDB/0xDC echoed (real panel ID
  unknown), log "Id1=da, Id2=db, Id3=dc", then at ~5.598M
  "LCD POWER ON and REFRESH record 97 in use!".
- ~5.727M: prefetch abort (INTR 3), branch via function pointer to 0xFFFF0808
  (vector-page VA) from caller 0xF04015E4 (blx r3, r3=[struct+4]); SP 0xE0007F18.
  Next blocker: whatever handler/code should live at 0xFFFF0808 or the struct
  field that should point elsewhere (possibly copied RAM code / DSP handshake /
  panel-driver vtable not yet initialised because ID/status were faked).
- Keypad: not reached/identified yet. GPIO block 0xFFD31C00 is pin-mux/config;
  literal candidates 0xFFD32700, 0xFFD36600, 0xFFB00800, 0xFFB01000 unproven.

### Verdict
Early boot is demonstrably feasible: real RM-561 BSE + kernel + driver init runs
~5.7M insns in Unicorn with constructed loader state and three modelled status
bits (clock ready, timer counter, semaphore, LCD serial ready). It does NOT boot
to UI. Remaining: 0xFFFF0808 handler/vtable, real IRQ delivery (INTC identity),
NOR filesystem reads via VA 0xC1xxxxxx, DSP/modem handshake, RETU/TAHVO CBUS
responses, real LCD panel ID/commands, keypad. A full RM-561 profile is still
substantial new work, but the boot-info/MMU unknowns that blocked at 118k are solved.

## Continuation 2 (2026-12-17): gate HLE + NOR chip ID + idle loop
- 0xFFFF0808 gate is ROM/PA secure call (PAPUBKEYS, service 0x1f); HLE return in harness advances past LCD power-on abort (5.73M -> 7.78M).
- NOR assert root cause: type-0 hw-conf tag too short; +0x10/+0x14 are flash mfr/device IDs read from next tag (8/0x20). Fix: type0 payload [size,base,0xec,0x220c,0,0,0] (Samsung). NOR init passes.
- Next poll 0x20032210 bit0 modelled ready, ID byte 0x32 at 0x20032200.
- Boot then reaches idle loop 0xf029a27c by ~10M insns, waiting IRQ. Next: INTC identity + timer IRQ delivery, DSP handshake, keypad, LCD framebuffer.
- Still no UI, no APK claim for 2700.

## Continuation 3 (2026-12-17): startup-mode + NOR erase passed, program verify blocker
- Idle loop was NOT IRQ wait: f029a260(0) = power-off halt. Startup-mode
  f044b846 -> battery check f015f7b8 returned 2 (low battery) because CBUS
  reads returned 0: charger-present bit dev1 reg0x16 bit8 clear => BSI type
  0xffff, ADC voltage 0.
- Fixes in harness boot.py: CBUS register file (dev/reg, read cmd +0x18,
  write cmd +0x1c, data +0x20; default dev1 reg0x16=0x100), ADC HLE
  f016670e (ch1=3800mV, ch4 BSI=0x400, ch5=500).
- Boot then passes startup mode, reaches NOR content-partition erase
  buf 0xc2160000 len 0x20000 at ~12.99M insns. NOR driver is RAM code
  0xfe000000, AMD CFI sequence AA/55/80/AA/55/30, poll fe00096c,
  final halfword must be 0xffff. Model: deferred pending ops (hook runs
  before write), command writes restore old value, program AND,
  write-buffer 0x25..0x29 AND. Erase passes.
- Next blocker ~13.1M: NOR program verify f01990aa returns nonzero ->
  assert f018788e -> hw_reset_generate(13). Program-buffer data/count
  handling or status poll still wrong. Still no UI, no 2700 APK.

## Continuation 4 (2026-12-17): NOR program verify FIXED, boot to ~59M
- Root cause: write-buffer model treated count write as data (AND 0) and later
  data halfword 0x0029 as confirm. Fix in boot.py: count phase + wb_left counter.
- Erase poll hang: command 0x30 write landed after hook polluting sector base;
  queue 0xffff restore. Erase-complete flag (struct byte+1 bit2, normally IRQ)
  HLE-set at fe000fd6 with VA->PA translation.
- Erased NOR init 0xFF (was zero-filled -> bogus format path).
- HLE NOR program f01990aa / erase f0199250 / is-erased f0199bf2 to skip driver
  delays+page mapping (desktop harness only).
- Boot advances 13.1M -> 58.8M insns, then alloc assert f0453c43 (region type
  0x10 descriptor null). Adding tag 0x10 {0x100000,0x19f00000} (SDRAM end)
  changes failure to gate/reset 0x18 at 59.1M; GATE_RET=1 -> assert lr
  f01c2dfd at 59.1M. Still no UI, no 2700 APK. Next: gate service semantics,
  reserved-region tags 9/0x1a layout, INTC/timer IRQ, DSP handshake.

## 2026-12-17 afternoon continuation (59M -> 90M, IRQ + LCD)

- Gate return 1 = success (wrapper cmp r0,#1). GATE_RET default 1.
- Missing boot tag type 7 caused alloc assert lr 0xf01c2dfd; added tag7 {1MiB @0x19e00000} before tag 0x10. Semantics unproven.
- DSP0 missing from image table caused data abort ~59.48M; added ("DSP0",0xc1380000,0x18b480).
- DSP mailbox poll PA 0x20036704 waits bit2; modelled read=4.
- Invalid-insn hook must advance PC (CP14 trace config at 0xf0dab144 looped forever otherwise).
- ASIC-id struct getter 0xf03d1af2: cached struct never initialised without bootloader, byte4 must be 0x0b/0x0d; HLE writes [1,0,0,0,0x0b,0,0,0] via VA->PA xlate (Unicorn mem_write is PA).
- After ASIC fix: boot reaches ~62M, LCD frame writes (96000 data writes PA 0x20022214, cmd 0x2a/0x2b/0x2c) but data is same 5 words repeated 19200x = garbage/uninitialised framebuffer, NOT UI. NOR filesystem erases ~67M. Then OS idle loop 0xf044b7a6/0xf044be9a.
- INTC: VA 0xffc00000 PA 0x40000008 = pending IRQ number (0xffffffff none), ack VA 0xffb01000 PA 0x20101000, byte ack PA 0x20100800. Vector IRQ 0xffff0018 -> handler 0xf0100c58, dispatcher 0xf02a9578, handler table VA 0xd80a8ee4. Hook range must include PA 0x40000000.
- Manual IRQ injection (SPSR/LR/mode 0x12/PC vector) works: timer IRQ 44 handler runs, reprograms compare PA 0x20040128=0x29, 150 injections no assert. DSP IRQ 23 also injected. Still idle, LCD unchanged.
- IRQ registrations: 44 timer, 33/32, 36, 123, 217, 139, 204, 23 DSP, 111/112, 153/154, 216, 200.
- Next: timer counter PA 0x20040128 read always 0 (model increment), find what idle/UI task waits (DSP mailbox contents, SIM, keypad IRQ, CBUS IRQ 36), framebuffer source address for LCD DMA.
- No UI, no 2700 APK. Percent told to Aleph remains 45%.

## DSP mailbox / modem handshake (2026-12-17)

Env-gated tracing added to boot.py: `DSP_TRACE=1` aggregates R/W in
PA 0x20036000-0x20036fff + semaphore 0x20040200-0x2004021f (addr/size/PC/
count/first/last/values, events after 59M) and page-aggregates DSP0 NOR
PA 0x1380000-0x1510000 + reserved-SDRAM writes PA 0x19e00000-0x1a000000.
`DSP_STATUS=<hex>` (+DSP_CH34/CH38/LEN/FIFO/R10) presets mailbox status/
channel/len/FIFO reads after 59.6M for IRQ experiments. Run used:
`QUIET=1 DSP_TRACE=1 DSP_STATUS=10 IRQ=1 IRQNUMS=153 IRQ_START=59700000
IRQ_EVERY=2000000 boot.py 66000000`, cross-checked vs earlier 70M/90M logs.

### Register map (VA = PA + 0xFFD00000-0x20000000, i.e. 0xFFD36xxx)
Literal bases in MCUSW: 0xffd36000, 0xffd36400, 0xffd36600, 0xffd36640,
0xffd36700, 0xffd36900; plus 0xffd34000 (DSP core control, same init fn).
- 0xffd36600 mailbox: +4 channel/arg select (ch, ch|0x10, ch|0x30, 0x40),
  +8 data FIFO (halfword/byte push on TX f01a675e/f01a7abc, byte pop on RX
  f01a7634/f01a7b02), +0xc doorbell cmd (2,4), +0x10 status bit3/bit2 tests,
  +0x14 RX length, +0x20 status16 read at init, +0x28 =0 then 8 at init end,
  +0x30 IRQ status/ack (W1C, handler f01a795a), +0x34/+0x38 channel-id regs
  (ch = reg&0xf or (reg>>8)&0xf depending on status bit), +0x38 bit15 mask.
- 0xffd36640: per-channel nibble status array (+0/+4, 4 bits/channel,
  slot from channel struct byte+0xd; poll-until-0 in f01a630c, set in f01a6400).
- 0xffd36400: base from which 0xffd36600/0xffd36640 are derived (+0x200/+0x240).
- 0xffd36700: NOT mailbox. Init f01a7c8c writes 2 to +4, polls +4 bit2
  (modelled =4, passes in 1 read at 59.575M), then +4=0x3e000, +8=0x40000000;
  f01a66c8 RMWs +0xc bit18. Clock/reset-style block.
- 0xffd36900+0x14: NOT DSP. Callers are NOR driver f0199xxx only;
  values 0x100/1/0x200/2, x577 writes to 70M = flash-controller mode.
- 0xffd34000: +0xc=2, +0x24=0, +0x30=0, then +4=1, +0x20=2, +0x10=2 at
  59.575-59.581M (DSP core start candidate, unproven).
- 0xffd36000 (f0421402/f0421530, never executed in trace): +0x34=0x100,
  +0x30=0x40, +0x14=1, +8=0x1f with delays, IRQs 0x8f-0x93/5/6 toggled.
  Separate peripheral reset sequence, identity unproven.

### What firmware actually writes (trace evidence)
- Mailbox init is f01a7c40, called once from ISI dispatch f01a594a
  (message byte0=0x1b etc.), at ~59.575M. Before that: zero accesses to
  0x20036600 block. Init sequence (PA): 0x20036704=2, poll, =0x3e000,
  0x20036708=0x40000000, 0x2003400c=2, 0x20034024=0, 0x20034030=0,
  0x20036628=0, read 0x20036630, write 0, poll 0x20036630==0,
  read 0x20036620, IRQREG 153+154 handler f01a795b, IRQ 81 handler f01a7a87,
  0x20034004=1, 0x20034020=2, 0x20034010=2, 0x20036628=8.
- After init to 66M (and in 70M/90M logs): NO further mailbox accesses at
  all except injected-IRQ handler reads. No TX FIFO writes, no doorbell,
  no channel open. So no ISI message is ever sent to DSP in current boot;
  startup is not blocked inside a DSP send/poll — it never gets that far,
  or waits for a DSP-originated indication before first send.
- Channel state is MCU RAM, not shared RAM: 16 channels x 0x20 B at
  VA 0xd8066408 (+0x200 second table), fields +8/+0x10/+0x14 state,
  byte+0xc=0xff, byte+0xd slot. Message payloads go through FIFO +8,
  not a shared-memory ring (TX f01a675e: [+4]=ch|0x30, push halfwords
  to [+8], [+4]=ch|0x10, [+0xc]=4; RX copies FIFO bytes to heap buffer).
- DSP0 image: no large read/copy of PA 0x1380000-0x1510000 in region
  aggregate top-80 (all top entries are tag-7 SDRAM heap writes
  PA 0x19e3xxxx-0x19e6xxxx, memset/fs). Tag-0x10 PA 0x19f00000 likewise
  absent from top-80. DSP0 is only looked up by name ("DSP0" string at
  f0453db8, image lookup in f0453c24) — firmware load to DSP is presumably
  bootloader/DSP-side, not MCU memcpy. VA 0xc1380000 is just NOR window.

### Expected DSP response (handler f01a795a, IRQ 153/154)
Reads status [+0x30]&0xffff, dispatches per bit, acks by writing bit to +0x30:
bit3->f01a7774, bit1->f01a7b02 (RX: [+4]=0x10,[+0xc]=2,[+4]=0x20,
len=[+0x14]&0xffff, pop FIFO bytes), bit0->f01a7abc (TX drain),
bit2->8-byte FIFO read after [+4]=0x40, bit4->ch=[+0x34]&0xf ack 0x10
then send-queued f01a675e(ch), bit5->f01a7634 (RX long), bit10->
ch=[+0x38]&0xf ack 0x400, bit8->f01a75a0, bit9->ack 0x200.
Experiment: IRQ153 injected 4x (59.7/61.7/63.7/65.7M) with DSP_STATUS=0x10,
ch0: handler ran, acked 0x10 each time, send-queued found nothing
(no FIFO/doorbell writes), LCD writes unchanged 249674, no assert.
Status-bit4 alone does not unblock anything; there is no queued message.
Next experiment worth trying: status bit1/bit5 with a crafted ISI
indication in FIFO (len +0x14, bytes +8), or bit3/bit8 boot indication —
but which indication DSP sends first is unknown; guessing payloads is
low-yield until timer/scheduling lets modem tasks actually run.

### Semaphore 0x20040200 and IRQ 23 (corrections)
- Semaphore array 0xffd40200, idx*4+4: wait f03d35b0 polls >=1,
  take f03d35c8 writes -1, set f03d35d6 writes value. Init writes 1 to
  idx0-5 at 1.45M and 5.67M (before DSP init). Trace to 66M: idx0
  x382 wait/take, idx1 x30, idx2 x3. Model forcing read=1 makes every
  wait pass; real HW/other-core must restore 1 after -1. Not DSP-specific
  evidence; do not treat as DSP handshake.
- IRQ 23 is NOT the mailbox IRQ (that is 153/154, +81). IRQ23 handler
  f04539d3 belongs to a shared-RAM ring IPC (struct VA 0xd80b43e8,
  region type 0x10 descriptor in f0453c24, entries 0x20/0x14 B,
  doorbell via f03d2a36). Injecting 23 alone earlier did nothing
  consistent with empty ring. This ring, not the FIFO mailbox, is the
  shared-memory region to model next if modem tasks start running.
- Verdict: UI/startup does not demonstrably block on DSP/SIM/network yet —
  modem mailbox is initialised at 59.58M and then untouched; no SIM/
  registration message is sent. Blocker remains earlier (timer/scheduling/
  task wakeup). No UI claim.

## Framebuffer source trace (2026-12-17): the "garbage" is not pixel data; frame is deliberate white

Correction to the afternoon note above: PA 0x20022214 (+0x14) is NOT the pixel
data port, and the 5 repeated words are NOT framebuffer contents. Pixel data
goes to +0x10 (PA 0x20022210) as 0xffffffff words = white RGB888. The frame
is a correct, deliberate white clear flushed during panel power-on; no UI /
splash has drawn into the framebuffer yet. Trace script (separate from
boot.py, imports it and patches boot.Uc to add hooks):
`rm561-research/fb_trace.py`, run
`QUIET=1 FB_PA=0x1816ed58 ../.venv/bin/python -u fb_trace.py 70000000`.

### Writer loop (CPU copy, no DMA)
- Word-stream writer `f021facc(src=r0, word_count=r1)`: waits status +8 bit3,
  writes +8=2, +8=1, +0xc=0x67, config +4=0x05540007 for count=3
  (general: 0x05540000 | (7 if count>2 else (count<<2)-1), tail reprogrammed), then the
  5 constant words to +0x14 (below), then loop `f021fb24: ldr r0,[r7,r4<<2];
  str r0,[r6,#0x10]` (r7=src, r6=0xffd22200) with a blx f02f8810(1) delay/yield
  per word and +4 reprogrammed every 2 words for the tail. Pure CPU copy;
  the DMA-ish variant f021fb56 (optional 5-word block ptr in r2, mode in r1)
  was never entered in the run (0 entries).
- The 5 words bbcded38 49ca30ff a928bdab 207b9ac5 398a4188 are hardcoded
  literals in MCUSW at VA 0xf021fc14..0xf021fc24, loaded by five
  `ldr r2,[pc,#0x10c]` at f021fb06/fb0a/fb0e/fb12/fb16 (same offset, PC
  advancing) and stored to [r6,#0x14]. They are a fixed per-call setup block
  for the serial engine (paired with +0xc=0x67; f021fb56 takes the same block
  via pointer r2, or NULL from its callers, and +0xc=0x67/0x47 by mode).
  Semantics of +0xc/+0x14 not yet identified (160-bit constant, hash-like),
  but they are ROM constants, not a descriptor: src/count are in registers.
  For an LCD model they can be ignored/logged; data is +0x10 only.
- Byte-stream sibling f021fa18(src_bytes, byte_count) packs 4 bytes LE per
  +0x10 word, no +0xc/+0x14 block; used for command parameters.
  Command writer f021fa90(cmd) writes cmd to +0x10 with +4=0x05500000.
  Window setter f0220998(x0,x1,y0,y1) sends 0x2b+4 param bytes, 0x2a+4,
  0x2c via fa90/fa18.

### Caller / source buffer
- Panel-init sequence interpreter f0220d50(arg=1), called via vtable blx at
  f022294e (display power handler f022291a), LR f0222951, SP 0xd8d053e8,
  approx 62.043M. It walks a halfword table (ptr at [0xd800bb20], 0xffff
  terminated): high byte 0x20=command, 0x40/0x02/0x01=params, 0x80=delay,
  0x88=ID read, 0x1000=flush framebuffer, 0x4400=other.
- Opcode 0x1000 handler f0220e62: window f0220998(0,0x13f,0,0xef)
  (320x240), then loop f0220e7c: r7=0xd806ed58 (literal f0220fe8),
  19200 iterations of f021facc(r0=r7, r1=3), r7+=0xc. Trace: first entry
  approx 62.045M r0=0xd806ed58 r1=3 lr=0xf0220e85 sp=0xd8d053b8,
  src bytes ffffffffffffffffffffffff; 19200 entries, all lr f0220e85, r1=3,
  r0 advancing 0xd806ed58 -> 0xd80a714c (last chunk), frame done approx
  65.597M (per-word delay), then cmd 0x29. LCD +0x10 writes: 57600 x
  0xffffffff from pc f021fb26, plus 11 command + 5 param words; +0x14:
  5 constants x 19200 from pcs f021fb08..f021fb18. 19200*12 B = 230400 B
  = 320*240*3 RGB888; cmd 0x29 = display on.
- Framebuffer VA 0xd806ed58..0xd80a7158 in SDRAM (VA 0xd8000000 maps PA
  0x18100000, so PA 0x1816ed58; verified by page-table xlate in trace).
  Static BSS-style buffer, not heap: base literal also used by graphics
  primitives f022182e/f02218c8/f02218f6, f0221c70..f0222018 (many),
  flush variants f0221074 (1 word/call, 0xe100 calls) and f022232e/f0222424.

### Who fills it: BSS zero, then deliberate white fill at LCD power-on
FB PA write trace (all writes to 0x1816ed58..0x181a7158; total exactly
115200 word writes = 57600 zero + 57600 0xffffffff, no other values/PCs):
- approx 1.659M: BSS zeroing, pc f0105808, val 0 (r1=0xd806ed4c dest).
- approx 5.679M: solid fill, stm loop f0220982/f0220984/f0220986,
  val 0xffffffff, r1=0x4b00 iterations x 3 words, r7=0xffff (RGB565 white
  expanded to RGB888 rotations r2/r3/r4 at f0220920..f022097a; colour
  halfword from [0xd800bb18]), in the panel-record select function that
  logs "LCD POWER ON and REFRESH record 97 in use!" (lr f03d1fef).
- No other FB writes in the run to 70M: nothing draws splash/UI into the
  buffer before or after the 62M flush, and there is no second flush.
  Final FB contents all 0xff. So the white frame is intended panel-init
  behaviour (clear to white, display on), not uninitialised SDRAM, not a
  missing PPM/content splash load. The missing piece is upstream: whatever
  should run the UI/graphics task and draw into 0xd806ed58 (then flush via
  f0220d50 opcode 0x1000 / f0221074 / f0222320 paths) never runs before the
  idle loop; that is the same idle/DSP/IRQ blocker, not an LCD/FB bug.
- LCD model note: +0x10 word stream after 0x2c is 57600 words of pixel
  bytes (3 B/pixel, 320x240); +0x14/+0xc writes (96000/19200) are engine
  setup noise to ignore. A panel model keyed on +0x14 would show garbage;
  keyed on +0x10 it shows a white frame.

## Timer counter model + idle wait (2026-12-17)
Env-gated in boot.py (backup boot.py.bak-pre-timer): `TIMER=1 FREECNT=1
TICK_INSNS=<n> QUIET=1 SNAP=1 ../.venv/bin/python -u boot.py <insns>`.
Default behaviour unchanged. IRQ_START/IRQ_EVERY/TRACE_IDLE also added.

### Register map decoded (VA 0xffd40000 block, PA 0x20040000)
- Two countdown channels stride 0x80: ch44 base PA 0x20040100, ch36 base
  PA 0x20040180. +0x28 = compare load / counter read (remaining ticks,
  counts down; f0482a4a computes elapsed = period - read), +0x68 = status
  (wait loops poll ==0), ch36 +0x48 = shadow/next compare (handler
  f03d1cae writes next delta there; signed values seen).
- ch44 = OS sleep/scheduler timer: set f0482b08(period) (state
  VA 0xd80ab158: byte0 enabled, +4 last freecnt, +0x10 period, +0x20/24
  64-bit OS-time tick accumulator), handler f04829b6 asks scheduler
  f04ef28e for next timeout and reprograms compare with it (0x29 was one
  sample; also 0xbcc0, 0x13333, capped 0x8000 by f0482b08 callers).
  Initial period 0x8000. f04ef28e expires due timeouts via f0482a4a
  remaining-time adjust, so a static counter read breaks expiry math.
- ch36 = generic OS timer service: submit f03d1d40 (48 callers), cancel
  f03d1e22, handler f03d1caf, queue 32 entries x 16 B. Submit converts
  duration arg x9.6 ticks (arg us => ~9.6 MHz tick, ~300x ch44 rate;
  first submit 0x493e00 = 4.8M ticks). Queue non-empty sets sleep-flag
  bit6 and enables IRQ36; handler/cancel clearing queue disables IRQ36
  and clears bit6.
- Free-running counter PA 0x20040490 (base 0xffd40480, +0x14 latch write 0
  before read): f0482b72 accumulates delta into OS time; calibration
  f03d2566 waits counter change then delta>0x20 over delay loops.
  FREECNT model: counter = approx_insns // TICK_INSNS (same tick as ch44).
  Old +0x100/read model also still default.
- Model: compare write arms deadline = now + value*TICK_INSNS (ch36:
  TICK_INSNS/300), 0 disarms (init zeroing at f03d221a), counter read =
  remaining, status +0x68 = 0, expiry injects IRQ44/36 via existing
  manual IRQ entry when CPSR I-bit clear.

### What the idle loop waits on
Loop f044b7a6 (MTC server task, strings "MTC WD: ... OS time") is a
sleep-eligibility poll, not a plain IRQ wait:
- f044be9a sets byte VA 0xd80aaba5 = 1 (idle-kick flag).
- f044b71c returns 1 only if counter byte 0xd80aaba1 == 0 (inc/dec
  f044b7ca/f044b7de, 7 callers each), sleep-flags f029a3b6(r0=0) == 1,
  and all 8 sleep callbacks f0456006 (table VA 0xd800d14c, [entry+0xc])
  return nonzero.
- f029a3b6: flags word VA 0xd80a8d44 must have no bits outside 0x40, and
  bit6 (0x40) itself blocks when arg==0. Bit6 = ch36 timer queue active
  (above); bit0 set by f03d3074 device enable. So with no IRQ36 delivery
  sleepflags stayed 0x40 and idle could never sleep — that was a real
  blocker, not just missing scheduler tick.
- Then f044b6fc: byte 0xd80aaba0 == 0, f029a3b6(1), and f0482a90
  next-wakeup >= 0xf5 ticks (ptr VA 0xd80abebc, remaining via f0482a4a);
  result selects f029a298 sleep/power-down arg (clock block
  VA 0xffd32c80 +0x24/+0x28, WFI-ish veneer f03be348).

### Results (TICK_INSNS=250, 100M insns; TICK_INSNS=500, 90M)
- IRQ36 first fire 13.11M (250) / 18.38M (500); sleepflags 0x40 -> 0.
  IRQ44 fires, handler reprograms compare, OS-time accumulator advances
  (0x270 at 20M TICK1000 test -> 0x380aa by 70M at TICK250; freecnt
  265987). Tasks wake: IRQ registrations 139/204, 23/111/112/153/154,
  216/215/88/207/200 all reached; CBUS transactions continue (397+).
- LCD: white-clear flush happens (57616 writes PA 0x20022210, 96000
  setup writes PA 0x20022214) but pixel data unchanged — still the
  deliberate white frame, no UI drawn. TICK250 run had extra LCD writes
  (223104 total, flush repeated/partial) vs TICK500 exactly one flush
  (249674 total incl. status/config). No UI claim.
- New blocker, both tick rates: OS assert lr 0xf0449ef1 at 70.85M
  (TICK250) / 81.98M (TICK500) -> hw_reset_generate(13) halt. Caller
  f0449eb6 parses a message (f049aef2 fields), looks up object by
  (halfword id, byte) via f0449e56, asserts on null. Same assert at two
  accelerations suggests missing object/message source (DSP/ISA object
  registration?) rather than timer-rate race, not proven.
- Next: trace f0449eb6 message fields + object table registration,
  sleep callbacks f0456006 identities, DSP ring IPC (IRQ23) contents.
  Still no UI, no 2700 APK.

## Message/object blocker decoded (2026-12-17, msg_trace.py)
- Correction: f049aef2 is a binary trace logger, not a message parser.
  f0449eb6(id u16,type u8) = MTC shutdown-order list UNREGISTER (asserts if
  absent); f0449e56 = lookup; f044b218 = register; dispatcher f0449ffc(op,id,type)
  op0=unregister op1=register op2=query. List global 0xd80aaae8 (+8 head,
  +0xc cursor, +0x10 tail), node 12B {prev,next,u16 id,u8 type}. Only 4 static
  (id,type) pairs: (0x7c00,0xe6) MTC, (0x84,0x0a) NETServer, (0x3b,0x3e),
  (0x46,0x80). No DSP/ISA registration source missing statically.
- Dynamic (TIMER TICK250, msg_trace.py): the ONLY dispatcher event in 80M insns
  is unregister (0x46,0x80) at 70.85M, list empty, no registration ever ran.
  Caller: stop f01c4048 <- state setter f01c4424 (arg nonzero + state byte==0
  => stop, state=3; arg 0 + state==2 => register f01c43c6, state=0). So the
  0x46 service is toggled OFF before ever being toggled ON.
- SKIP_DEREG=1 experiment: boot continues past 70.85M, idle loop, then
  deliberate hw_reset_generate(0x18) at 83.5M and halt loop — i.e. this is a
  shutdown/reset sequence, not a UI path. Skipping the assert does not reach UI.
- Next: why shutdown/stop is requested (who calls f01c4424/state433a with off,
  MTC shutdown sequencer f044a9a4 trigger, power/battery/CBUS event, DSP ring
  indication that should start 0x46 service first).

## DSP MDI ring IPC decoded (2026-12-17, static)
- IRQ23 handler f04539d3 is steady-state only (mask/ack 0x20/dispatch ch7/
  unmask). D2M drain = IRQ19 f0453aa5; IRQ21 = ch5. f03d2a36 is software
  channel dispatcher (table 0xd80a8d58, 0x14/entry), not doorbell.
- Doorbell/ack MMIO 0xffd40280: +4 doorbell (1=M2D sent, 4=D2M popped,
  0x10=handshake), +8 ack bits (2=IRQ19, 8=IRQ21, 0x20=IRQ23).
- Handshake: init f0453c24 registers IRQ23=f0453bf9, start f0454400 unmasks
  23 + writes 1 to 0xffd32d18. Emulated DSP must raise IRQ23 twice: stage1
  f0453bf8 re-registers stage2 + doorbell 0x10; stage2 f0453b74 re-inits
  rings, sends first M2D msg {tag0x10 size, 0x01020304, bytes 00 00 01 18,
  DSP-space base PA-0x10000000}, registers IRQ19/21/23 steady handlers.
- Shared RAM: tag0x10 (>=0x40000, VA 0xe0800000) large region; tag5 IRAM top
  0x800: M2D ring VA 0xff003800, D2M VA 0xff003c00 (PA 0x08003800/0x08003c00
  in harness). Rings 16 cells x 0x10, header +0, cells +4+(seq&0xf)*0x10,
  5-bit seq. *M2D low16=M2D write seq, high16=D2M read seq. Free-space spins
  until *D2M==0x55555555; occupancy encoded vs 0x5555 base (inferred model:
  DSP sets *M2D high16=0x5555-n_pending before IRQ19, MCU increments per pop).
- Msg cell 16B: BE16 len at +4 (total len+6), byte10 subtype, byte11 type.
  IRQ19 dispatch: byte11 bit3+byte10 2=ch6 type2, 0x81=struct+8 callback;
  bits2 only=small ch6; bits2+1+4=large shared payload ch6 type0.
  Outgoing: initial type 0x18/sub1, small type4/sub0, large type6/sub0,
  dealloc type0x19/sub2.
- Experiment in msg_trace.py: DSP_HS=1 injects IRQ23 at dsp_start+1M and
  +2M later, keeps *D2M=0x55555555, logs doorbell/ack/handshake entries.
- DSP_HS experiment result: mdi_init 63.52M, dsp_start 63.52M, IRQ23 inject
  64.52M -> stage1 + doorbell 0x10; IRQ23 66.52M -> stage2 + doorbell 1
  (initial M2D message). Handshake clean, no assert. BUT shutdown unregister
  (0x46,0x80) still fires at same 70.85M. Handshake alone is not the missing
  start trigger; next is D2M/ISI indication message or shutdown-trigger source
  (power/battery/CBUS/timer). Still no UI, no APK claim.

## Shutdown trigger SOLVED (2026-12-17): Bluetooth HCI init timeout, not power/battery/DSP
New harness `rm561-research/shutdown_trace.py` (imports boot.py, env
`STOP_AT_DEREG=1`, `MSG_WATCH=<va>`, `BT_OK=1`, `SKIP_DEREG=1`). Run:
`TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 STOP_AT_DEREG=1 ../.venv/bin/python -u shutdown_trace.py 80000000`.
Correction to earlier note: state setter is **f01c446a**, not f01c4424
(f01c4424 = send 4-byte msg {?,0x17,arg1,arg2} via f01c43da). Module is
BTCS (Bluetooth server; strings BTCS_AUTHORISATION_REQ_NTF, btcs_state).
(0x46,0x80) shutdown-order entry is BTCS: register f01ccedc / unregister
f01ccf0c both call dispatcher f0449ffc(op,0x46,0x80), flag byte 0xd8067d9c.

### Caller chain (dynamic, approx insns)
- 63.546M BT transport task f01bf564 starts; 65.609M BT task f01aac14
  receives signal 0x162 -> bt_init f032a614 (lr f032c0cf) -> f032a5a0 init,
  f032c066(1) BT state [0xd80674f4]=1 INITIALISING (states 0 UNINIT,
  1 INITIA, 2 ACTIVA, 3 ACTIVE, 4 RESETT, 5 DEACTI, 6 INACTI; table f032b5dc),
  f01bf448(cb=f032a57b) registers callback on resource 0x25 event 6
  (f04edc7a), returns 1 at 65.702M.
- Transport init f01bf478 (65.644M) -> f01c044a x2 -> HCI packet sends
  f01c0aa8(type,buf) types 1,4,4,4,2,3 (65.645-65.649M), f01c054e, then
  f01bf7b4(0x1f4=500) at 65.700M: os timer signal 0xb9 after 500 units
  (f04ed78a(0xb9,500)). IRQ88 handler f01c090d + IRQ207 handler f01c08ed
  registered 65.648M = BT UART/HCI RX candidates. No RX ever arrives
  (UART MMIO unmodelled, reads 0), so timer fires.
- 70.842M transport task receives signal 0x179 (=0xc0+0xb9) at f01bf584 ->
  f01bfb92(0xe0) error byte [0xd8067654+7]=0xe0, callback f032a57a ->
  f01bf45e: status = (error==0)?1:2, reason=error -> f032e17a(2,0xe0)
  builds internal ISI msg `02 00 00 d7 08 00 00 00 00 09 19 2d 02 e0 ff..`
  (byte3=0xd7, byte9=9, byte10=0x19, byte11=0x2d, byte12=status,
  byte13=reason) via f032c2c2 to BT task.
- 70.850M BT task f01aac14 recv -> f032cd56 (byte0=2,byte3=0xd7,byte9=9,
  byte11=0x2d) -> f032cca0 -> f032ca0e (type r3=msg[0xb]=0x2d) ->
  f032b09c(status=2,reason=0xe0): status!=1 and BT state==1 ->
  f032a494(0xe0) lr f032b101 -> f01c446a(0xe0) lr f032a4f3 (BTCS struct
  0xd806794c all zero, state byte+1=0, arg nonzero) -> f01c4048 stop
  lr f01c44f7 -> f01ccf0c unregister lr f01c4171 -> f0449eb6(0x46,0x80)
  lr f044a055 at 70.853M, list empty -> assert lr f0449ef1 ->
  hw_reset_generate(13). Full stack rets at dereg: ccf21,4171,44f7,a4f3,
  b101,ca8b,cd37,ce9f,aac89. This is a BTCS-never-started bug in the
  error path (unregister without register), triggered by BT chip silence.
- Not power/battery/CBUS/DSP: last CBUS activity 66.495M (dev1 reg0x17),
  last ADC ~65.95M, nothing near 70.85M; DSP_HS handshake irrelevant here.
  SKIP_DEREG hw_reset(0x18) at 83.5M is downstream of this same error path.

### Proof experiment: BT_OK=1 (HLE f01bf98c error-byte getter -> 0)
`TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 BT_OK=1 shutdown_trace.py 90000000`:
status becomes 1, reason 0 -> f032b09c(1,0) -> f032a714 activate ->
f032c066(2) -> f01c446a(0) -> f01c758a(1) -> f032dc92 sends ISI msg
f032c6f8. No dereg, no assert, no hw_reset; boot reaches OS idle loop
f044be9a/f044b7aa by 80-90M, LCD white frame only (57631 data writes).
So BT timeout is the sole 70.85M blocker; next blocker is whatever UI/
startup task should run after BT activation (still idle, no UI claim).

### Correct hardware response / next experiment
Model BT UART (IRQ88/207 handlers f01c090d/f01c08ed, TX path f01c0aa8 ->
f01c09aa/f01c0d80/f01c0832/f01c0736/f01c0d0a by packet type) and answer
the init HCI/vendor packets within the 500-unit window so error byte
stays 0 and status=1 message is generated naturally; or, cheaper,
keep BT_OK HLE and trace what idle waits on next (MTC/UI task wakeup,
DSP D2M indication, keypad). Identify UART MMIO base from f01c09aa/
f01c0d80 literals and TX bytes from c0aa8 buffers before modelling RX.
Still no UI, no 2700 APK.

## Idle/UI wait after BT_OK + D2M ready indication (2026-12-17)
New harness `rm561-research/idle_trace.py` (boot.py untouched): BT_OK HLE
built in, optional DSP_HS handshake + D2M ring ISI injection
(D2M_MSGS, default `12007cda000400000000`), IRQ_INJECT=num@insn,...,
signal/timer/resource/ISI/MTC hooks, CBUS/ADC/MMIO aggregates, PC
histogram, final signal/task/sleep/DSP-ring snapshots. Signal table
VA 0xd80ac5ac (0x18/entry, +0x10 owner task, +0x11 flags, +0x12 state;
state2 = armed timer), task table 0xd80ac048 (0x14/entry, 0x45 tasks).
Runs: `TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 BT_OK=1 idle_trace.py
90000000` (baseline) and same + `DSP_HS=1` to 120M.

### Baseline (no DSP handshake): what waits
- BT activates 70.85M; then only periodic work: energy task sig_recv
  lr f015f9ad every ~154k insns, ch36 timer submit f0170bab (x166,
  last 89.95M), CBUS last 78.26M (dev1 reg0x17), ADC last 79.53M,
  LCD sequence f0220d50 arg 0xc6 at 73.86M (11 cmd writes, no pixel
  redraw; FB writes 115200 = zero+white only, fb_nonff=0).
- PC histogram after 70M: MTC idle loop f044be9a/f044b71c dominates
  (~4.32M each of 20M); snapshot aba0=00 01 08..., sleepflags=0x40
  (ch36 queue active), shutdown-order list EMPTY, BT state=2.
- Armed signal timers at 90M (state2): 0xda,0xdc,0xe4,0xe5,0xf6,
  0x104,0x10b,0x114,0x115,0x120,0x129. All other signals state1/idle.
- Keypad: no keypad IRQ ever registered (IRQREG list ends 88/207 BT
  UART, 216 CBUS, 200, 0 LCD-ish at 73.95M dereg 75.01M) and no
  keypad MMIO in post-70M aggregate (LCD/timers/INTC/CBUS/GPIO
  0x20031xxx/flash 0x20036914 only). SIM: no SIM IRQ; SIM/modem work
  is ISI-to-DSP only. CBUS IRQ216 handler f02a7a7f registered 65.48M,
  never delivered; CBUS polling simply stops at 78.26M.
- DSP-bound ISI already queued without handshake (recvdev 0x7c):
  resource 0xe6 msgid 0x0d at 73.08M; no doorbell, no response.

### D2M injection: evidence supports payload, modem start progresses
Static: ISI proc f0453676 special-cases media 0x12 + resource 0xda
(flag byte [0xd800d10c+1], already 1 in baseline so signal 0x10e,
owner task 0x32, is not re-sent) then routes via f0455f54.
Dynamic (DSP_HS=1): IRQ23 stage1 64.52M doorbell 0x10, stage2
66.52M, initial M2D doorbell 1; D2M ready msg queued 67.52M
(cell idx4, hdr hi=0x5554), IRQ19 drain, doorbell 4 pop, isi_proc
67.525M sp 0xd8d09238 (task 0x32), route forwards resource 0xda,
then MCU sends DSP-bound ISI: resource 0xf2 msgid 0x0c
(`007c00f206000130010c00...`) and resource 0xe6 msgid 0x1b len 0x3e
at 67.55M (M2D doorbells #2/#3). Later extra vs baseline:
resource 0xe6/0x15 msgs at 73.25-73.31M (0x15 msgid 0x7c/0x7a,
recvobj 6 sendobj 0x3a) and MTC shutdown-order registration
(0x7c00,0xe6) at 73.308M (list empty in baseline). M2D doorbells
total 8 by 73.31M. Still no UI/FB change (fb_nonff=0), LCD 0xc6
sequence same ~73.86M.
Caveat: only M2D cell0 (initial msg) is ever written in IRAM ring;
later doorbell-1 sends have no new cell contents in
0x08003800 ring dump, so payloads above are from isi_send_5cd4
buffers; large/shared-payload or ch5-ring placement is unmodelled.

### Exact next wait / deadline
UI/startup next waits on DSP responses to the M2D ISI requests
above (resources 0xf2, 0xe6, 0x15; identities unproven), not on
keypad/SIM/CBUS directly: no keypad/SIM IRQ exists yet and CBUS
activity ends 78.26M in both runs. Hard deadline: MTC watchdog.
WD loop f044bd68 kicks on timer signal 0x114 (f044c172 rearms
0x114/800 and 0x115/1920); last kick 78.26M baseline / 78.46M
D2M run, sig0x114 not re-delivered, sig0x115 fires ~98.2M ->
MTC loop f044bb98 disables interrupts and spins forever at
f044bbbe (PC hist 21.77M of post-70M in D2M 120M run; snapshot
sig0x115 state1, sig0x114 state2, sleepflags 0x41, aba1=1).
Periodic IRQ44 re-injection 80M-118M (IRQ_INJECT) does not revive
kicks or prevent the halt, so it is not simply a lost ch44 IRQ;
sig-timer delivery/WD-task scheduling in harness needs audit
(boot.py timer deadline is cleared before CPSR I-bit check).
Next experiment: craft D2M responses to 0xf2/0xe6/0x15 requests
(recvobj/sendobj swapped, media 0x12) before ~98M and/or fix
sig114 delivery; identify resource names from ISI object table.
Still no UI, no 2700 APK claim.

## ISI resources 0xf2/0xe6/0xda/0x15 static identification (2026-12-17)

Static only (Capstone, MCUSW VA base `0xf0100000`); no UI/APK claim,
percent still ~52. Firmware is Aleph-supplied and not bundled.

### Framing, generic send APIs, object tables

- PhoNet/ISI header: `[0]=media [1]=recvdev [2]=senddev [3]=resource
  [4..5]=length (BE on wire, LE in internal MCU buffers, excluding the
  first 6 bytes) [6]=recvobj [7]=sendobj [8]=transaction [9]=msgid
  [10..]=payload`. Own MCU device is `0x00`; DSP/modem device in these
  traces is `0x7c`. Full object ID is `((device&3)<<8)|object_byte`.
- Generic payload APIs (`f04e72d4` send-to-resource, `f04e7186`
  send-to-object, `f04e8f76/f04e8f98` object-message send) take a
  payload buffer whose byte 0 is transaction and byte 1 is msgid; the
  8-byte ISI header is written at `payload-8`. This is why immediate
  scans for msgid stores at header offset 9 missed most senders:
  the store is at payload offset 1.
- Resource-presence bitmap at `f0ed3f50` (header `f0ed3f48`), tested by
  `f0458d52`: words `ffff7fef f7ee9cfe fffff7cf e5ffffff fffff003
  ffffffff 1e87c07f 7fff7ffc`; resources `0xf2`, `0xe6`, `0xda` and
  `0x15` are all present locally.
- ISA object descriptors: `+0=self +4=base descriptor +8=handler list
  +0xc=packed counts +0x10=name pointer`; handler list is
  `(internal_msgid, handler)` pairs terminated by 0. Relevant ones:
  - `MONServer` descriptor `f0e2531c`, handlers `f0e252cc`:
    `c009->f01ea723` (ISI receive dispatch), `1a1a->f01eab3b`,
    `c012->f01ea415` (init), `c004->f01ea449`, `c006->f01ea4ff`,
    `c015->f01eab6d`. Instance pointer word at `f0e252c8` =
    `d8008da4`; this is the sender object `0x30` in the traces.
    Strings: `Monitor server, (c) NMP` at `f0e25280`, `MONServer`.
  - `MTCServer` descriptor `f0ed2380`, handlers `f0ed23a0`:
    `c009->f044adf7`, `1a1a->f044b007`, `c004->f0449db9`,
    `c006->f0449e39`, `c012->f044a1f3` (init), `c015->f044a351`.
    Instance/state around `d80aaac0..d80aab04`; sender object `0x3a`
    in the traces. Strings: `MTC server, (c) NMP` at `f044b168`,
    `MTCServer` at `f11e0e93`.
  - `ConnLayer` descriptor `f0ed40b4`, handlers `f0ed4014`:
    `c007->f04e356d`, `c008->f04e3631`, `c011->f04e36f7` (ISI send),
    `c00e->f04e37fb`, `c009->f04e37b5`, `c012->f04e380d`, etc.
    `CLProxy` descriptor `f0ed3fec` is the remote-object proxy class.
- Caveat: the byte table at `f0ed36da` (892 entries, count `0x37c` at
  `f0ed3a56`) maps object `0x30->0x33` and `0x3a->0x29`, but those
  objects are MONServer/MTCServer instances, so do not treat that byte
  as a proven OS task index without further decoding.
- Receive delivery: task ISI receive `f04e8540` computes full recvobj
  and resource; `f04e7800` delivers to an object instance by calling
  its `c009` handler with stack argument `(resource<<8)|msgid` and
  `r3`=payload pointer (payload byte 1 = msgid). `f04e78fe` is the
  broadcast/subscription variant. So handler dispatch switches are on
  `(resource<<8)|msgid`, not on msgid alone.
- Nameservice is resource `0xdc`: `f04573ac(resource)` resolves a
  resource to a destination object ID; `f04e66a2(resource)` resolves
  and returns/creates the destination object instance.

### Resource 0xda: DSP ready poll/response, signal 0x10e

- Builder `f0456044` makes resource `0xda`, length 4, recvobj 0,
  transaction 0, msgid 0. Its only caller `f04535c4` is in
  `f04535ac`: clear flag byte `[0xd800d10c+1]`, arm timer signal
  `0x10e` for `0xc8` units via `f04ed78a`, then send media `0x12`,
  recvdev `0x7c`, sendobj 0. Caller of `f04535ac` is `f044c196`
  (MTC watchdog area).
- Receiver `f0453676` (D2M ISI processor): if flag is clear, media is
  `0x12` and resource is `0xda`, send OS signal `0x10e` via
  `f04ecd08` once and set the flag; then route via `f0455f54`.
  Locally addressed `0xda` reaching PN task (`f045608a` switch) is
  simply freed. No further response is expected.
- Proven D2M template (already used):
  `12 00 7c da 00 04 00 00 00 00`.
  The corresponding MCU->DSP poll shape is
  `12 7c 00 da 00 04 00 00 00 00`.

### Resource 0xf2 msgid 0x0c: MONServer init indication, no sender wait

- Sender `f01e89dc`, called only from MONServer init `f01ea414`
  (the `c012` handler). Payload is exactly `{01,0c,00,00}`
  (transaction 1, msgid `0x0c`). Resource is `0xf2` only if the mode
  byte at `0xd8000fb8` (getter `f03d24c4`) is 1 or 5; otherwise the
  resource is `0xff` and nothing is sent. Sender instance
  `d8008da4` = object `0x30`; trace receiver is device `0x7c`,
  object `0x01`, matching internal buffer
  `00 7c 00 f2 06 00 01 30 01 0c 00 00`.
- No wait: init immediately continues with `f01ebee0` and the
  `0xe6/0x1b` send below; there is no timer/signal wait in the sender.
- MONServer receive dispatch `f01ea722` has no `0xf2xx` case. Its
  cases are mainly resource `0x38` msgids
  `00,03,06,08,0a,0c,0e,10,13,15,17,19,1b,1d,1f,21,23,2d,2f,31,33,35,
  37,39,41,43,4a,4c`, plus `0x190d`, `0x190f`, `0x15c0`, `0x4703`,
  `0x4705`, `0xd119`, `0xd11d` (approx.; binary-search dispatch).
  Default: if payload is msgid `0xf0` submsgid 1, log; else build a
  reply via `f01ea54e` and send it back with internal `c008`.
  Conclusion: `0xf2/0x0c` is most likely an indication; a same-resource
  ack is not parsed by MONServer. Speculative test template only:
  `12 00 7c f2 00 06 30 01 01 0d 00 00` (recvobj `0x30`, sendobj
  `0x01`, transaction 1, msgid `0x0d`).

### Resource 0xe6 msgid 0x1b: MONServer settings/subblock sync, no sender wait

- Sender `f01ebd80`, called from MONServer init `f01ea414` and from
  dispatch path `f01ea97c` when incoming payload byte 2 is `0x7c`.
  Payload: `{00,1b,00,07, ...}` = transaction 0, msgid `0x1b`,
  byte2 0, byte3 = 7 subblocks. Each subblock is type `0x20` with a
  length/count derived from the 7-byte group table at `f0e25337` =
  `[1,3,21,7,18,19,9]`, followed by big-endian halfword data copied
  from RAM table `0xd8000e98`. Total ISI length `0x3e` in the trace
  matches this builder. A related builder around `f01eb8c0` sends
  resource `0xe6` at `f01eb964` with type `0x20`/`0x22` subblocks
  parsed from an incoming message.
- No wait/timer in the sender; MONServer dispatch has no `0xe6xx`
  case (default path as above). Treat as indication/settings sync,
  not a request with a parsed ack. Speculative test template only
  (sendobj `0x06` is inferred from the `0xe6` nameservice resolution
  in the `0x15` case below, not proven for this message):
  `12 00 7c e6 00 06 30 06 00 1c 00 00`.

### Resource 0x15 msgids 0x7c/0x7a: MTCServer init indications to DSP MTC object

- Senders: `f044a11e` builds msgid `0x7c`, `f044a072` builds msgid
  `0x7a`. Callers: MTCServer init `f044a1f2` calls `0x7c` then `0x7a`
  (`f044a2d2/f044a2d6`); the `f044b07e` path does the same
  (`f044b0e8/f044b0ec`). Destination object is resolved with
  `f04e66a2(0xe6)` (nameservice resource `0xe6` -> DSP object `0x06`
  in the trace), then sent via `f04e8f76` with internal msgid
  `c011` for `0x7c` / `c00e` for `0x7a`, sender instance `d80aab04`
  (object `0x3a`), ISI resource byte `0x15`. So resource `0xe6`
  identifies/resolves the DSP MTC object, while these two messages
  themselves carry resource `0x15`.
- Payload `0x7c`: 8 bytes `{01,7c,status,00,BE32 value}`; status and
  value are computed in `f044a11e` (status 0/2/0x10 paths).
  Payload `0x7a`: `0x8c` bytes starting `{01,7a,?,01,f0,00,88,...}`,
  filled by `f0474366` and a 0x20-entry big-endian word table copy;
  byte 2 is not explicitly stored in the builder (assumed zero from
  the allocator, not proven).
- No sender wait: after both sends, init registers shutdown order
  `(0x7c00,0xe6)` via `f0449ffc` and sends resource `0xe6` payload
  `{00,f0,15,flag}` (flag 0 if registration result is 1, else 1) via
  `f04e72d4`. Note msgid `0xf0` with submsgid in payload byte 2 is a
  common-message wrapper used in several places.
- MTCServer receive dispatch `f044adf6`: if msgid is `0xf0`, submsgid
  (payload byte 2) cases are `01,02,0d,12,16`. Else if resource is
  `0x15`, msgid switch (table at `f044ae96`, count `0x19`) cases are
  `01,02,03,04,05,06,07,08,09,0a,0c,13,14,15,16,18` (hex), default
  `f044a3b4`, which builds a `{trans,f0,01,orig_msgid,00,sub,00,00}`
  reply to the sender. There is no `0x7b`/`0x7d` ack case, so
  `0x15/0x7c` and `0x15/0x7a` are indications; DSP->MCU resource
  `0x15` traffic uses the small msgids above.
- Test templates (DSP MTC object `0x06` -> MTCServer object `0x3a`):
  `12 00 7c 15 00 06 3a 06 00 01 00 00` (msgid `0x01`, handler
  `f044acdc`) and the same with msgid `0x02` (handler path
  `f044aeb8`, internal event `0x65`). Payload bytes beyond msgid are
  handler-specific and not yet fully decoded.

### Resource 0xe6 msgid 0x0d: MTCServer mode-change request, does wait

- Builder `f044a8f4`, only caller `f044aade` in MTC state machine
  `f044a9a4`. If the destination/state byte check passes
  (`[obj+0x0a]==0x0a` path), payload is
  `{transaction_counter,0d,mode,00}` with mode mapping
  input `0->2`, `1->3`, `2->5`; otherwise payload is the common
  wrapper `{transaction_counter,f0,15,flag}`.
- Send at `f044ab1a` via `f04e72d4(resource=[dest+0x0a],
  sender=d80aab04, payload)` when the destination object ID has no
  high bits, else `f04e7186(destobj, sender, resource, payload)` at
  `f044ab30`. In the baseline trace the resource byte is `0xe6`,
  receiver device `0x7c`. This matches the queued `0xe6/0x0d` at
  73.08M without DSP handshake.
- Unlike the indications above, this path arms a timeout:
  `f04ebf24(signal=[0xd80aaac0+0x0c], 0x7d0)` at `f044ab44`.
  The exact ack that cancels/completes it is not yet proven; MTC
  dispatch candidates are resource `0x15` small msgids and
  `0xf0` submsgids above, plus internal `1a1a` handler `f044b006`.
- Speculative test templates (transaction should echo the request
  counter, unknown statically; 0 used here):
  `12 00 7c e6 00 06 3a 06 00 0e 00 00` (same-resource ack guess) and
  `12 00 7c 15 00 06 3a 06 00 01 00 00` (parsed MTC resource-`0x15`
  case). Neither is proven to complete the state machine.

### What this changes / next D2M experiments

- The traced `0xf2/0x0c`, `0xe6/0x1b`, `0x15/0x7c`, `0x15/0x7a`
  sends have no sender-side wait, timer, or parsed same-resource ack.
  Boot progress after the `0xda` ready indication is therefore more
  likely gated by DSP-originated traffic that MONServer/MTCServer do
  parse (resource `0x38` to MON object `0x30`; resource `0x15` small
  msgids / `0xf0` submsgids to MTC object `0x3a`; nameservice
  `0xdc`), and/or by the already-known watchdog signal `0x114`
  delivery problem, than by acks to those four indications.
- Suggested injection order before ~98M, one variable at a time,
  media `0x12`, sender device `0x7c`:
  1. `12 00 7c 38 00 06 30 01 00 00 00 00` (MON resource `0x38`
     msgid `0x00`); variants msgid `0x0c`, `0x23`.
  2. `12 00 7c 15 00 06 3a 06 00 01 00 00` (MTC resource `0x15`
     msgid `0x01`); variant msgid `0x02`.
  3. Speculative acks above for `0xf2/0x0c`, `0xe6/0x1b`, `0xe6/0x0d`.
  Payloads beyond the 4-byte `{transaction,msgid,byte2,byte3}` shape
  are not yet decoded for the resource-`0x38`/`0x15` handlers, so a
  negative result does not rule those resources out.
- Still unknown: exact names of resources `0xf2` and `0x15` (no
  string table found; log strings are mostly trace-ID referenced),
  `0x7a` payload byte 2, the `0xe6/0x0d` completing ack, and the
  byte-table-at-`f0ed36da` semantics. Still no UI, no 2700 APK claim.

## Sig114 timer delivery SOLVED (2026-12-17): freecnt model 4x too slow

New harness `rm561-research/sig114_trace.py` (wraps idle_trace; logs
sig_timer/insertion/catch-up/deliver + both timeout-list chains).
Diagnostic run (old model): `TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1
BT_OK=1 DSP_HS=1 PRINT_FROM=999999999 sig114_trace.py 105000000`
(log /tmp/sig114_105.log, killed in post-halt spin).

### OS timer architecture decoded
- Two delta lists, entry +0 next, +8 delta (ch44 ticks), +0xc period
  units, +0x10 owner, +0x11 flags, +0x12 state, +0x14 sig id.
  Normal head [0xd80abebc], sleep head [0xd80abec0], state byte
  0xd80abe94 (1=awake, 3=sleep-state). Insertion f04ed67c converts
  units->ticks x40.96 (800 Hz unit, 32.768 kHz ch44 tick; constants
  8.192x5.0+0.5) and delta-inserts; flags bit1 + be94 bit1 selects
  sleep list. Scheduler f04ef28e (IRQ44 handler f04829b6) processes
  ONLY the normal list (head-delta adjust f0482a4a via counter read,
  expire delta==0, deliver f04eeeb0, return next head delta).
- Sleep list expires only in catch-up f04ef184, triggered by sig129
  (400 units, normal list) expiry in scheduler, or wakeup f0482ac0.
  Catch-up credits elapsed = freecnt_delta/163.84 units (constants
  32.768x5.0) + 200-unit grace threshold, decrements sleep head delta
  by elapsed_units x40.96 ticks. Hence freecnt must run at
  163.84x800 = 131.072 kHz = 4x ch44 tick. Sleep-entry split
  f04f05xx migrates flags-bit1 timers normal->sleep, sets
  ab16c=freecnt, abac0=0, arms sig129/400; sig129 re-arms in deliver
  path f04ef174. sig_timer sleep path f04ed8ae likewise adjusts the
  requested period by freecnt_delta/163.84 units since ab16c.
- WD: sig114 flags=3 (sleep list), sig115 flags=1 (normal list) --
  that asymmetry is why 115 fired on time and 114 did not.

### Exact cause (evidence, old FREECNT model = approx/TICK_INSNS)
Boot model gave freecnt the ch44 rate (32.768 kHz equiv), 4x too
slow, so each 400-unit sig129 catch-up credited only 100 units.
Trace: rearm 78.465M be94=3, sig114 inserted sleep head d=32768
(800u, units_adj=800, state2, owner 0x35 -- insertion/state/WD
scheduling all correct), sig115 normal cumulative 78643t. Catch-ups
82.579/86.697/90.815/94.933M: freecnt delta ~16464 each, head delta
32768->28672->24576->20480->16384 (exactly 4096t=100u credited per
400u period; correct credit 16384t). Sig115 delivered 98.229M via
scheduler -> WD halt spin f044bbbe, sig114 still d=0x4000. Earlier
kick 78.463M worked only because migration at 74.344M left d=1518,
inside the first catch-up threshold (12288t incl. grace).
Ruled out: IRQ44 delivery (f6/sig129/115 deliver on schedule every
154k/4.096M insns throughout), ch44 compare reprogramming (compare
0x266 periodic, head deltas exact), signal state stuck (state2),
WD task not scheduled (recv entry logged each kick). The boot.py
deadline-cleared-before-I-bit-check suspect is a real model bug but
not this cause; now env-gated TIMER_PENDING=1 keeps the deadline
until injection (default unchanged, untested).

### Fix + verification
boot.py FREECNT model: `approx*FREECNT_MULT//TICK_INSNS`,
FREECNT_MULT default 4 (131.072 kHz), =1 restores old rate. Only
affects FREECNT=1 runs. Verification: same env + DSP_HS=1,
sig114_trace.py 120000000 (log /tmp/sig114_fix120.log):
- Sig114 delivers on schedule every 800u: 73.741/81.939/90.138/
  98.337M (8.198M insns apart), rearm units_adj=800, no f044bbbe
  spin; passes the old 98.2M halt point.
- Timeline shifts earlier-boot: NOR filesystem erase/format path
  51-85M (128 block erases vs 5 before; OS-time-triggered, identity
  not fully proven), so DSP handshake IRQ23 at 98.416M, D2M IRQ19
  99.416M, BT_OK activation 102.693M, M2D doorbells to #8,
  sleep migration + sig129 arm 104.241M (sig114 sleep cumulative
  9279t, would expire at 108.34M catch-up).
- New blocker at 105.950M: OS assert lr f011cc4b -> hw_reset(13)
  halt loop f029a25e. f011cbbc retries an ISI/DSP operation
  (f0481114/f0481078) 30x with ch36-timer waits, then asserts --
  consistent with missing DSP ISI response, not WD/timer. This is
  the next blocker; it pre-empts the 108.34M catch-up test, so
  sleep-list expiry under the fix is inferred from rate arithmetic
  + normal-list deliveries, not yet directly observed.
- LCD still white frame only (57616 data writes at 110M sample).
  Still no UI, no 2700 APK claim. Percent ~52.

## D2M response experiments (2026-12-17, idle_trace.py REACT + D2M_MSGS)

Harness changes (idle_trace.py): ISI dump widened to 96 B; large D2M
msgs (>14 B) implemented as type-0x16 shared-RAM cells (below);
`REACT=1` queues a canned D2M response 300k insns after a DSP-bound
isi_send (indications f2/0c, e6/1b, e6/48, 15/7c, 15/7a skipped;
e6/0d answered resource-0x15 msgid E6D_ID default 01 trans-echo;
others msgid+1). Full M2D payloads captured (internal LE len;
wire BE): f2 `007c00f2 0600 01 30 01 0c 0000`; e6 len0x3e
`007c00e6 3e00 06 30 01 1b 00 07` + 7 subblocks
`20 08 {00..06} {01,01,02,01,02,02,01} 00000000`;
15/7c len0x0a recv06 send3a trans01 payload `100000000000`;
15/7a len0x8e payload `5501f000885500000001000000f0...`;
e6/0d recv00 send33 trans01 payload 0000; e6/48 recv00 send3a
trans00 payload `0018...`. Header: media0 recvdev1 senddev2
resource3 len4-5 recvobj6 sendobj7 trans8 msgid9 (error builder
f0456426 preserves byte8/9, payload f0 14 = common error).
Object->task (ROM f0ed36da): 01->58, 06->56, 30->51, 33/3a->41.
Resource table ROM f0ed3ac4: 38->{dev00,obj30}, 15->{00,3a},
f2->{7c,01}, e6->{7c,06}.

### D2M cell format verdict
Small cell (send_msg cell[10]=0, cell[11]=4) is correct only for
total <=14 B (len field <=8): RX f04539f6 copies cell[0:10] and
cell[12:16] to slot[0:10]/[10:14], cell[10:12] are subtype/type,
not payload. Longer msgs need large cell type 0x16 (bits 1+2+4;
f0454148 asserts bit4): cell[0:6]=header, cell[11]=0x16,
cell[12:16]=shared-RAM offset; at struct[0xd80b43e8]+0x24 base +
offset: first word byte-swapped must equal cell word0, full ISI msg
at offset+4, ch6 type0 copies len+6 bytes. Implemented in
send_msg (offset 0x8000+sent*0x1000) but not yet exercised by a
>14 B injection. M2D caveat refined: small MCU->DSP msgs DO write
IRAM ring cells (15/64, 15/f0 cells seen at M2D#12-14, cell idx
advancing); large/indication sends still show no new cell contents,
consistent with shared-payload placement unmodelled on M2D side.

### Results (old timeline, pre-freecnt-fix; varA)
Ready + f2 ack `12007cf200063001010d0000` + e6 ack
`12007ce600063006011c0000` (GAP 400k): f2/0d silent (no reply,
no error); e6/1c rejected immediately with error
`127c0038 0a00 06 30 01 f0 01 1c 00000000`. No UI/FB change.

### Results (fixed boot.py timeline; handshake 98.4M, D2M 99.4M)
- W3 sequence ready, MON `12007c380006300100000000`,
  MTC `12007c1500063a0600010000`, f2 ack 0d, e6 ack 1c trans00,
  e6 ack `12007ce600063a06000e0000` (GAP 400k, to 130M, killed
  after assert): MON 38/00 accepted -> MCU sends
  `127c0038 0e00 01 30 00 01 06 0000000000000000` (38/01);
  MTC 15/01 no immediate reply; f2/0d silent; e6/1c rejected
  `38/f0 01 1c` as before; e6/0e rejected later
  `127c0015 0a00 06 3a 00 f0 01 0e...`. M2D to #12, mtc_reg
  (0x7c00,0xe6) 103.90M, MCU 15/64 `...06 3a 00 64 0500` at
  103.92M. Assert hw_reset(13) 106.289M (cf. 105.950M baseline).
- W4 ready+MON38/00+MTC15/01 + REACT (38/01->38/02,
  e6/0d->15/01 trans01, 15/64->15/65): 38/02 rejected
  `38/f0 01 02` (38/01 is indication, no ack); 15/01 answer to
  e6/0d made MCU resend 15/64 with trans01; 15/65 rejected
  `15/f0 01 65` both times. **No hw_reset assert to 115M**
  (pc idle f044b7a6, fb_nonff=0, shutdown list [(0x7c00,0xe6)],
  sig114/115 both state2 armed). No new ISI sends after 104.32M;
  LCD 0xc6 sequence 108.41M, white only. No UI claim.
- W5 MON38/0c + MTC15/02 + REACT: MON0c -> MCU 38/0d payload
  `0200`, ack 0e rejected; MTC02 changed first 15 msg to
  15/65 payload `0008` then 15/64; assert back at 106.174M.
- W6 ready-only + REACT: assert 106.247M. So initial
  MON38/00 + MTC15/01 indications (not the reactive acks alone)
  are what carried W4 past the 105.95M assert; which of the two,
  or payload bytes beyond msgid, is not yet isolated.
Next: W4 minus MON, W4 minus MTC (one variable each); MON38/23;
15/64 expected response (not 65; candidates small msgids
01-0a/0c/13-16/18 or f0 sub 01/02/0d/12/16); exercise large
type-0x16 D2M with a >14 B template. Percent ~52-53, no UI/APK.

## 2026-12-17 MON38/23 + MTC15/64 correct-response investigation

Static (RM-561 09.97 MCUSW, payload = ISI bytes from transaction):
- MON38/23 is a DSP->MCU **request**, not a response MCU waits for.
  MON dispatch f01ea722 matches (resource<<8)|msgid==0x3823 and calls
  handler f035d638(payload); dispatch tail f01eab18 sends the returned
  buffer back to the sender object. Handler reply payload is
  {transaction, 0x24, more_flag, 00, count_BE16, entries...}.
  Two request forms (payload byte2): ==1 explicit list:
  {trans,23,01,00,count_BE16,monitor_var_id_BE16...}, reply flag 0;
  !=1 paged list: {trans,23,00,00,start_id_BE16}, returns up to
  0x32=50 variables from start_id, reply flag 1 if more remain.
  Variable table (f035d22e) has 0x51=81 entries; first IDs
  0000,0001,0002,0003,0010,0011,001f,0020... Each reply entry is
  >=8 B (ID BE16, size/type bytes, value); unknown IDs get an 8 B
  placeholder entry. Same pattern as 38/00->38/01 and 38/0c->38/0d:
  MON reply msgid = request+1, so 38/01 and 38/24 must NOT be acked
  (W4's 38/02 was rejected 38/f0 01 02 for exactly this reason).
- MTC15/64 needs **no response at all**: it is MCU MTCServer's reply
  to an incoming DSP->MCU 15/01. MTC dispatch f044adf6 accepts small
  msgids 01-0a,0c,13-16,18 (payload length exactly 4) and f0 submsgids
  01,02,0d,12,16; reply msgid = request+0x63 (01->64, 02->65,
  04->67, 06->69, 0c->6f, 14->77, 15->78, 18->7b pattern). Reply
  builder f044a408 reuses the incoming buffer, preserves transaction,
  sets payload {trans,reply_msgid,status,00} (65 and 79 carry state
  bytes instead). That is why W4's 15/64->15/65 acks were rejected
  15/f0 01 65: 65 is the reply to a 15/02 request, not an ack.
- 15/01 handler f044acdc: payload {trans,01,mode,00}, state struct
  d80aaac0. Snapshot (new harness mtc_state entry) shows
  state+3=0x00, state+4=0x08 in the W4/W7 boot state, so mode byte 0
  takes the reply-64/status-5 path seen in W4 (64 payload 05 00).
  Mode 4/5 is only special when state+4==1; mode 8 or a validator-
  approved transition (f0b7c163 mode matrix) takes other paths.
  15/04 handler f044b50e and 15/18 handler f044a874 (payload byte2
  becomes state+3/state+4, broadcasts local 15/c0+c2 mode notices)
  are the plausible mode-progression requests; which sequence real
  DSP uses is not yet proven.
- Harness fix in idle_trace.py REACT: by default no longer acks MCU
  replies/indications (MON 38/01,38/0d,38/24; MTC 15/64-7c,15/c0-c3);
  REACT_ALL or REACT64 re-enables the old behaviour for experiments.
  e6/0d is still answered with 15/01. Added mtc_state snapshot.

Dynamic (same TIMER/FREECNT/BT_OK/DSP_HS env as W4, REACT=1):
- W4 reproduced exactly with old REACT: 38/02 and both 15/65 rejected,
  no hw_reset assert to 115M, fb_nonff=0, idle. So W4's assert
  avoidance never depended on those wrong acks.
- W7 = W4 + MON38/23 explicit count-0
  (D2M 12007c3800083001002301000000) with fixed REACT: accepted,
  MCU replied 38/24 at 100.622M, payload 00 24 00 00 00 00, exactly
  as constructed statically. 38/01, 38/24 and both 15/64 (status 05)
  were skipped with no error replies; no new M2D requests after
  104.01M, no new task/IRQ registrations (last IRQREG irq0 at
  108.43M, same as baseline class), no assert to 112M (pc idle
  f01646da, m2d=12, fb_writes=115200, fb_nonff=0, shutdown list
  [(0x7c00,0xe6)], mtc_state+3=0/+4=8). FB still white, no UI.
- W8 = W4 + MON38/23 paged list from ID 0
  (12007c3800083001002300000000) + MTC15/18 mode 8
  (12007c1500063a0600180800): MON23 accepted, MCU replied 38/24
  length 0x1ec at 100.756M, payload {00,24,01,00,00,32,...} =
  flag-more=1, count=50 entries starting 0000,0001,0002,0003,0010,
  as predicted. MTC18/8 set mtc_state+3=8 (snapshot +3=8,+4=8);
  later local 15/c0 broadcast at 109.464M, resource registrations
  and LCD 0xc6 activity, delayed 15/64 status 02 at 109.788M, then
  the known CBUS-retry assert (f011cbbc, lr f011cc4b, hw_reset 13)
  at 111.898M. m2d=13, fb_nonff=0. W8 changed two variables vs W7,
  so the wake-up/assert is attributed to MTC18/8 only provisionally;
  it may be correct-but-early (exposes the CBUS/energy blocker) or
  simply premature. No UI, no APK claim.

Next: isolate MTC18/8 alone vs W7; try 15/04 and 15/01 mode 8/4/5
one variable each with mtc_state snapshot; if MTC18/8 is the real
mode step, fix the CBUS operation f011cbbc retries (f0481114/
f0481078) instead of avoiding it. Large type-0x16 D2M still not
exercised here (explicit-list count>=1 MON23 is a ready >14 B test:
12007c38000a30010023010000010000). Percent: stay 53, no inflation;
correct MON/MTC semantics proven, boot stage unchanged, FB white.

## Large-cell D2M + UI wake probes (2026-12-17, idle_trace.py L1-L5)

Harness changes (idle_trace.py only, boot.py untouched): large-cell
offset counter separate from `sent`, cell[6:10] filled, send-failure
retry after GAP with give-up after 6 (halt-loop I-bit), `REACT64`
override for the 15/64 answer, `WAKE=1` handler-entry hooks for
registered IRQs, assert hook at f04cef32 (prints caller LR), final FB
byte scan in snapshot. Note a concurrent harness change during these
runs: default REACT now skips MCU replies/indications (38/01, 38/0d,
38/24; 15/64..7c, 15/c0..c3) unless `REACT_ALL=1` restores W4
behaviour; L3-L5 use REACT_ALL=1 for W4 comparability.
Common env: `TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 BT_OK=1
DSP_HS=1 REACT=1 D2M_GAP=400000 PRINT_FROM=98000000
HIST_FROM=999999999 MMIO_FROM=999999999`, W4 message sequence
ready + MON38/00 + MTC15/01 unless stated. Logs /tmp/rm561_L*.log.

### Large cell: cell[12:16] is a DSP-space address, not a small offset
- L1 (large MON 24 B `12007c38001230010000` + 14 zero bytes, old
  offset 0x8000): base_va=[0xd80b43e8+0x24]=0xd6900000,
  pa=xlate(0xd6908000)=0x8000, immediate hw_reset(13) in IRQ19 drain
  at 99.817M. Static cause: f0454148 computes VA=[struct+0x24]+cellval
  and f0453a88 range-checks VA in [struct+0x3c,struct+0x40) =
  [0xe0800000,0xe0900000) (1 MB shared RAM, VA 0xe0800000, size field
  [struct+0x14]=0x100000); [struct+0x24]=0xd6900000 is a translation
  bias, so cellval must be ~0x9f00000+shared_off. Default LARGE_OFF
  changed 0x8000 -> 0x9f08000.
- L2 (same large MON, LARGE_OFF=0x9f08000, default REACT): drain and
  parse PROVEN. isi_proc at 99.818M shows the full 24 B message
  byte-exact; MON accepted and MCU replied 38/01
  (`127c00380e000130000106...`) as with the small cell. Assert
  hw_reset(13) lr f011cc4b returned at 106.100M, but default REACT no
  longer answers 38/01->38/02 / 15/64->15/65 (see above), so this run
  alone does not isolate the large payload.
- L3 (large MON + REACT_ALL=1, W4 react restored, to 118.5M): same
  drain/parse and 38/01, 38/02 and 15/65 error replies as W4, yet
  assert lr f011cc4b at 106.277M (W4 small MON: no assert to 115M).
  So the 24 B zero-padded MON38/00 is NOT state-equivalent to the
  12 B small cell: MON handler reads payload beyond byte 9 (small-cell
  buffer tail is 0xff..., large padding was 0x00), or length itself
  matters. Large-cell transport works; this payload choice is wrong.
  Next MON variant if needed: 0xff padding.
- L4 (W4 small sequence + large nameservice name-add 22 B
  `12007cdc0010000000050000000000097c4402000000`, to 113M): large
  drain/parse PROVEN for resource 0xdc too. isi_ch6_36de r1=0x9f08004
  r2=0x16 (ch6 copy of cellval+4, 22 B), isi_proc shows the full
  message byte-exact, routed to PN task (media 0x92 delivery send).
  No assert to 113M (W4 survival preserved), no visible reply,
  broadcast, new ISI send, LCD sequence or FB change attributable to
  it; fb_final all 0xff (230400 B), fb_nonff=0. Nameservice static:
  PN task switch resource-0xd0, 0xdc case f0456122 -> f045717c,
  msgids 1 (f045701c), 5 (f0457414), 7 (inline); name word BE at
  msg+12, dev/obj/flags at msg+16/17/18 for msgid 5; register
  f0456dc2 broadcasts resource 0xdb msgid 3 to subscribers. Name
  table RAM 0xd80b4990, entries {name_word,dev,obj,flags} seeded from
  ROM resource table f0ed3ac4 (91 entries; DSP resources ed/ee->obj22,
  f0/f1/ec/f2->obj01, e6/e7/f3->obj06, e8->obj0b; local 0x09->obj44
  is the SIM candidate). Whether name 9/dev 0x7c/obj 0x44 was
  accepted, merged with the existing local entry, or silently
  dropped is not proven; no UI wake from it.

### UI wake: registered IRQs/tasks in idle state, IRQ injection
- Registered IRQs by idle (W4/L3/L4 IRQREG, fixed timeline): 44 ch44
  timer, 33/32 (8.16M, MTC-area queue handlers f044c2ff/f044c299,
  assert current-task low5==0x12), 36 ch36 generic timer (NOT CBUS;
  CBUS is IRQ216 handler f02a7a7f, registered 97.37M), 123
  f04814e5, 217 f03d36c9 (CBUS-like bit-scan), 139 f02eead9,
  204/215/200 f03d37dd (GPIO-bank-like), 23/21/19 DSP, 111/112,
  153/154, 216 CBUS, 88/207 BT UART, 0 f03d2d2b (108.44M, LCD-ish).
  No keypad IRQ ever registered and no SIM IRQ: keypad/SIM wake is
  impossible at this stage; SIM/modem is ISI-to-DSP only. Power-key
  would most plausibly arrive via CBUS/RETU (216/217), not a
  dedicated IRQ. All 69 tasks (0-68) exist in the task table; armed
  signal timers at idle snapshot: 0xda,0xdc,0xe4,0xe5,0xf6,0x10b,
  0x114,0x115,0x120,0x129 (state2), sig114/115 armed.
- L4 IRQ injection from idle loop (400k apart from 107M): IRQ216
  CBUS and IRQ217 handlers entered and returned, no new ISI/LCD/FB,
  idle loop continued. IRQ123 handler f04814e4 -> f0481808 ->
  f0481756 sets bit1 of [struct+0x24] then polls it clear at
  f048176e forever (HW status never clears in the model): CPU wedges
  in IRQ context, I-bit set, timers and all later IRQ injects
  blocked, pc f048176e to 113M, fb_nonff=0. IRQ123 is not a usable
  wake probe without modelling that status bit.
- FB evidence in every run: fb_writes=115200, fb_nonff=0, final FB
  230400 bytes all 0xff. No UI draw, no UI/APK claim.

## W4 isolation: MON38/00 and MTC15/01 are BOTH necessary (2026-12-17)

One variable each vs W4, to 115M, logs /tmp/w4b_{minus_mon,minus_mtc,
full}.log. Env: `TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 BT_OK=1
DSP_HS=1 REACT=1 REACT_ALL=1 D2M_GAP=400000 PRINT_FROM=99000000
idle_trace.py 115000000`, ready `12007cda000400000000` at 99.416M in
all three. REACT_ALL=1 pins original W4 REACT semantics (38/01->38/02,
e6/0d->15/01 trans-echo, 15/64->15/65) after the concurrent default-
REACT change noted above. Pitfall found: REACT sits behind the
PRINT_FROM early-return in the hook, so PRINT_FROM=100000000 silently
drops the 38/01->38/02 reaction (MON reply at 99.824M) and full W4
then asserts at 106.099M; PRINT_FROM must stay below ~99.8M for W4
comparability. That artefact also showed MON-only can survive to
115M when 38/02 is never sent, so isolation below is specifically
under exact W4 conditions, not a claim about all timings/reactions.

- W4 full control (MON 99.816M, MTC 100.216M): reproduced. No
  hw_reset assert to 114,999,998 insns, pc idle f044b7a6 (pc_hist
  f044b71c/f044be9a ~2.83M each), m2d=14, LCD 0xc6 seq 108.406M,
  fb_writes=115200 fb_nonff=0 (deliberate white), shutdown list
  [(0x7c00,0xe6)], sig114/115 state2 armed.
- W4 minus MON (ready + MTC15/01 99.816M + REACT): FAILS EARLIER and
  differently. No hw_reset assert, but INTR4 data abort at exactly
  104,751,364 insns, pc=0xd8d05a44 (heap) lr=0xf02d5a61, after REACT
  15/01 (103.985M) and both 15/65 (104.195M/104.289M), m2d=12,
  fb_nonff=0, shutdown list [(0x7c00,0xe6)], sig114/115 state2.
  Deterministic: identical insn count/pc in the PRINT_FROM=100M
  artefact run. So MTC15/01 alone is not sufficient; without MON
  the boot corrupts/aborts before even reaching the 105.95M assert.
- W4 minus MTC (ready + MON38/00 99.816M + REACT): FAILS with the
  known assert. MON accepted (MCU 38/01 99.824M, REACT 38/02
  100.124M rejected as in W4), REACT e6/0d->15/01 104.002M and
  15/64->15/65 104.307M, then hw_reset_generate(13) at 106,241,900
  insns (lr f04cef4d, retry caller class f011cc4b), halt pc
  f029a25e to 115M, m2d=12, fb_writes=115200 fb_nonff=0, shutdown
  list [(0x7c00,0xe6)], sig114/115 state2. So MON38/00 alone is
  not sufficient either.
- Verdict: under exact W4 conditions neither indication carries it
  alone; MON38/00 + MTC15/01 together are necessary for assert
  avoidance to 115M. Payload bytes beyond msgid still not isolated.
  Still idle/white FB, no UI, no 2700 APK claim. Percent: stay 53,
  no inflation (isolation knowledge only, boot stage unchanged).
Next: payload-byte variants of MON38/00 / MTC15/01 one at a time
(e.g. MTC mode byte), and the MTC18/8-alone / 15/04 probes above;
if a mode step is real, fix the f011cbbc CBUS-retry operation.
- L5 (same W4+NS baseline, IRQ139 first at 107M): handler entered,
  immediate assert lr f02eeba7 -> hw_reset(13); spurious IRQ139 with
  no HW status is fatal, remaining probes not reached.
- L6 (same baseline, IRQs 204/215/200 GPIO-bank, 111, 112, 0, 88,
  207 BT UART from 107M, 400k apart): all handlers entered and
  returned, no new ISI sends, no IRQREG (no keypad registration),
  LCD 0xc6 white sequence at the usual 108.414M, fb_nonff=0, final
  FB all 0xff. IRQ32 then asserted lr f044c2b9 (queue head==tail
  empty-queue assert in f044c298) -> hw_reset(13); IRQ33 not reached,
  same queue-handler family. Conclusion: no registered IRQ, injected
  bare with no MMIO status, wakes UI/startup; CBUS 216/217 (power-key
  candidates) are inert without RETU status bits, and 123/139/32 are
  fatal/wedging when spurious. UI wake is therefore not an IRQ
  problem at this stage: it waits on DSP/ISI state (MTC 15/64 answer,
  nameservice registration that subscribers accept, or MON/MTC
  payload-correct indications), consistent with no keypad/SIM IRQ
  existing yet.
Next: (1) large MON38/00 with 0xff padding vs zero padding to isolate
length-vs-payload; (2) nameservice msgid 5 variants (name/dev/obj for
DSP resources ed/ee/f2/e6, recvobj/sendobj) with name-table snapshot
at 0xd80b4990 before/after to prove registration + 0xdb broadcast;
(3) REACT64=f0 / small-msgid answers to 15/64; (4) CBUS RETU status
bits before IRQ216 if power-key is pursued. Percent: keep 53, no
inflation — large-cell transport is proven, UI still white-only.
Still no UI, no 2700 APK claim.

## MTC18 isolation + mode semantics + I2C model (2026-12-17)

Dynamic isolation (115M, fixed REACT, PRINT_FROM=98M, logs
/tmp/mtc18_A*.log): A1 W7+MTC18/8 reproduces W8 (15/c0 109.331M,
mtc 8/8, LCD, assert 111.738M lr f011cc4b) — MON23paged was not
the cause. A2 W4+MTC18/8 (no MON23) same c0/LCD/8/8 but no assert
to 115M (timing/MON23 interaction). A3 W7+MTC04: 15/67, mtc 0/8,
INTR3 abort 104.844M. A4 MTC01/8 replacing mode0: 15/64, mtc 0/8,
hw_reset(12) 104.031M. Both dead ends.

Static MTC semantics: mode enum 0=POWER_OFF 1=NORMAL 2=CHARGING
3=ALARM 4=TEST 5=LOCAL 8=SELFTEST_FAIL (oFono mtc.h, fits all
paths). State 0xd80aaac0 +3=current +4=target; boot 0/8 = off /
fail-safe target. 15/18 f044a874 forced-state: +3=+4=mode,
broadcasts 15/c0 src=4 (+c2 src4 on class change), no reply.
15/01 at boot cannot reach NORMAL (+3!=+4 gate, status5; only
mode8 proceeds). Validator f0b7c163 matrix f0ee4cd8: from 8 only
->0; 15/04 power-on rejected from 0/8 and 8/8. Startup gate
f0b908f4 requires 15/c0 mode=1 src=4 once-only -> resource 0xcf
msg7; only 15/18 mode=1 produces that from boot. So W8 mode8 was
SELFTEST_FAIL, not startup.

A5 W7+MTC18/1 (12007c1500063a0601180100): mtc 1/1, 15/c0
103.948M (~5.4M earlier than mode8), extra 0x47/1b/e6 traffic,
m2d=15, assert 106.141M lr f011cc4b. A6 W4+MTC18/1 replicates
(assert 105.984M); MON23 not required.

"CBUS retry" retired: f011cbbc is I2C LED/backlight client,
slave 0x60, HAL submits f0481078/f0481114 busy-check
[hw+8]&0x103f at controller PA 0x20032200; init W1C-clear write
0x3f read back forever in RAM model -> submit returns 2, 30
retries, hw_reset(13). IRQ123 handler f04814e4 status bits
0x10 TX / 0x08 RX / 0x04 completion / 0x02 stop / 0x01 error.

I2C model implemented env-gated I2C=1 in boot.py: +8 W1C status,
+4 mask, +0x18 len, +0x1c data (slave reg file, zeroed), +0x24
ctrl enable self-clear (TX 0x8601 / RX 0x8401 observed), +0x2c
slave; IRQ123 data-bit per byte then completion 0x04
(I2C_DONE overrides). A6+I2C to 120M (/tmp/mtc18_a6_i2c.log):
xfer#1 TX slave0x32 len13 at 96.462M (earlier client), LED probe
RX5/TX1/RX1/TX2 slave0x60 at 104.09-104.29M all complete,
NO assert, mtc 1/1, LCD 0xc6 seq 112.602M, idle pc f044b7aa at
120M, fb_writes=115200 fb_nonff=0 final FB all 0xff. Boot now
survives in NORMAL mode; UI still white, no UI/APK claim.
Next: what NORMAL idle waits on (DSP ISI responses beyond
MON/MTC, nameservice, SIM/modem indications, keypad IRQ
registration still absent); percent ~55.

## NORMAL-idle next step: cf gate corrected, e6/02, nameservice, energy (2026-12-18)

Baseline re-verified solo (log /tmp/rm561_cf120.log): env
`TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 BT_OK=1 DSP_HS=1 I2C=1
REACT=1 CF_TRACE=1 D2M_GAP=400000 PRINT_FROM=98000000
D2M_MSGS=ready,MON38/00,MTC15/01,MTC15/18-mode1` to 120M:
pc idle f044b7aa, m2d=14, fb_writes=115200 fb_nonff=0, FB final
230400 B all 0xff, mtc 1/1. Extended run (parallel load, timeout
900 s) reached 128.85M: only periodic sig_recv, sig114/115 rearm,
sig0xdc/0x10b rearm + LCD 0xc6 white seq again at 124.933M; no new
ISI after 112.59M. No late wake; idle is a true wait, not slow boot.

### Correction: f0b908f4 is NOT the UI startup gate
CF_TRACE hooks (idle_trace.py, env-gated: dispatcher f0b908f4, cf
handler f0b90548, cf senders f0b90d52/d72/db8, resource-send
f0b30a78 filtered cf/18, final f0b13050) produced ZERO hits in the
120M baseline. Static: descriptor at ROM f105ab14, subscription
list f105ab80 = {cf15,cf14,cf16,15c0}, name string f1204caf =
"T-Mobile client core"; resource 0xcf is local obj0x67 (ROM table
f0ed3ac4 entry57, dev00), obj->task f0ed36da[0x67]=23. So the
15/c0 mode1 -> cf/7 path is a carrier-client component that is
never instantiated in this boot (no cf traffic at all), not UI
startup. Earlier "startup gate f0b908f4 -> 0xcf msg7" framing is
retired; do not chase cf replies. 52 ROM words 0x15c0 exist
(many 15/c0 subscribers); UI Startup Control server string
f092baf4 / UIStartupCtrlSrv f11ffd60 are the real UI-startup
leads, not yet traced to a dispatcher.

### Post-NORMAL local traffic (what does run)
15/c0 broadcast sent 103.856M. Before/after: ba/00+ba/01
(103.56/103.60M, obj5d/55), e6/0d, e6/48, 15/7c, 15/7a, 15/64
status05, 47/02, 1b/07, then REACT 15/01 -> 15/64 status02
(103.924M), resource-0x10 msgs msgid0x84 to obj0x0c with UTF-16
payloads ("42H:1","0","6",...) 104.05M, 47/03,47/04 x3,47/06,
e6/02, 47/05 x3, 47/07 (104.18M), 80/c2 + 80/f0 (107.98M),
47/08 x3 (112.581M) immediately before the single LCD 0xc6 white
seq 112.602M + IRQ0 register/deregister. Armed signal timers at
120M snapshot: 0xdc,0xe4,0xe5,0xf6,0x10b,0x114,0x115,0x129
(state2). All 69 tasks exist; no keypad/SIM IRQ registered.
M2D ring still holds unacked MCU->DSP cells 15/64, e6/02, 1b/f0.

### e6/02 needs no reply (REACT answer was spurious, harmless)
MCU->DSP e6/02 trans0x40 payload0001 (104.127M) was answered by
generic REACT with e6/03, rejected 1b/f0 01 03. New env
REACT_SKIP=res:msgid,... in idle_trace.py; run REACT_SKIP=e6:02
(/tmp/rm561_skip_e602.log, PRINT_FROM=103000000, else baseline):
identical timeline, m2d=13 (no 1b/f0 error), fb_nonff=0, idle to
120M. e6/02 is an indication; its error reply was not the blocker.

### Nameservice DSP-resource adds: e6/f2 tolerated, ed fatal
One batch after MTC18/1, msgid5 large-cell adds
12007cdc0010000000050000000000{name}7c{obj}02000000 for
e6/obj06, f2/obj01, ed/obj22, ee/obj22, e8/obj0b (ROM-table
dev/obj), REACT_SKIP=e6:02 (/tmp/rm561_ns.log): e6 (101.016M)
and f2 (101.416M) adds produced no 0xdb broadcast/new ISI; ed add
(101.816M) -> hw_reset_generate(13) at 101.834M, lr f04545a5
(PN task), halt pc f029a25e, fb_nonff=0. So blind nameservice
registration of DSP resources is wrong/fatal (ed/ee obj0x22 in
particular); ROM-seeded entries already cover e6/f2. Name-table
snapshot added to idle_trace.py snapshot (0xd80b4990, 0x400 B):
contents are heap pointers, not a flat {name,dev,obj,flags}
array at that address -- earlier name-table address/format is
unproven and must be re-derived before further NS experiments.

### Battery/energy: polling alive, no proven gate
ADC hook counts baseline: ch3800 x540, ch1024 x530, both
lr f0165585, last ~119.90M -- energy/battery polling runs
through NORMAL idle (not stalled). CBUS last activity 112.578M
(dev1 reg8/0x17, dev2 reg6/8 at 95-104M); cbus_regs model seeds
charger-present bit (1,0x16)=0x100 etc, other regs read 0; ADC
MMIO is unmodelled (reads back RAM/0). No task was found blocked
on an energy reply; 47/08 periodic + LCD white at 112.58M is the
only late periodic pair. I2C: only slave0x32 TX13 at 96.462M and
LED slave0x60 probe 104.09-104.29M, regs read 0, no repeat.
Charging/alarm MTC variants remain ranked fallbacks only.

Percent: stay 55. No boot-stage progress (FB still deliberate
white, no keypad IRQ, no UI/APK claim); gains are blocker
precision: cf/T-Mobile dead end closed, e6/02 indication proven,
nameservice blind-add fatal, energy polling alive. Next: trace
UIStartupCtrlSrv component descriptor/subscriptions and who
sends resource-0x10/0x84 + 47/08; re-derive nameservice table;
SIM/NET (res09 obj44/task59, res0a obj84) indication formats
from static dispatch before injecting.
- Charging fallback tested 2026-12-18 (/tmp/rm561_chg.log):
  baseline + REACT_SKIP=e6:02, MTC15/18 mode2 (CHARGING) then
  mode1 (NORMAL), 400k gap: identical post-NORMAL timeline
  (15/64, 0x10/84, 47/03-08, 80/c2, LCD 0xc6 white 112.645M),
  mtc 1/1, fb_nonff=0, idle pc f044be9a at 120M. CHARGING-first
  does not wake UI; alarm mode3 not tried (no evidence for it).

## UIStartupCtrlSrv trace (2026-12-18, idle_trace.py UI_TRACE=1)
Descriptor f1030de4 {self, class f0ed40b4 ConnLayer, table f1030e3c,
0xc0004, name f11ffd60}; handler table {(0x9089,f092b739),
(0xc004,f092b569),(0xc006,f092b60f),(0xc009,f092b653)}; state global
0xd80e22d8. 0x9089 is a generic app event (228 descriptor subscribers),
not a UI-startup-specific trigger; c004/c006/c009 are lifecycle.
Neighbour startupApplication f1030a70 (PanelApp class f0f21f0c)
subscribes 0x6611,0x1a1a,0x7228,0x7229,0x7227 (72/27-29 = PanelApp
lifecycle, 295/128/131 subscribers). BOOTSTARTUP f0f8cbc0 subscribes
resource 0x65 msgs 01,0a,56,07,18; BootApp f0f8cd08 subscribes
65/02,04,56,8f,0c,15,53 + 9089/7228/1a1a.
Dynamic: UI_TRACE hooks on all UIStartupCtrlSrv/startupApplication/
BOOTSTARTUP handlers + resource-send f0b30a78 filtered
{0x90,0x65,0x66,0x72,0x1a}, NORMAL baseline to 120M
(/tmp/rm561_ui120.log, /tmp/rm561_ui2_120.log): ZERO hits, ui_state
all zero, fb_nonff=0, idle pc f044b7ae. None of the three startup
components is instantiated and no 65/66/72/90/1a resource send occurs
in NORMAL idle. So UIStartupCtrlSrv is not the gate; the gate is
upstream: whoever creates PanelApp instances / runs the resource-0x65
boot sequence (BootApp/BOOTSTARTUP) never starts. Next: find the
application-framework/boot sequencer that should send 65/01 or create
BootApp after MTC NORMAL, and what ISI/local indication it waits on
(SIM/NET res09/0a remain candidates). Percent: stay 55, no UI/APK claim.

## Imported other-Muse report verification/merge (2026-12-18)

Imported report: `imported-other-muse/2700-research-report.md` (~60%, reports
only, no code; same RM-561 09.97 file sizes). Verdict: **parallel trajectory,
not simply ahead** — it progresses audio/accessory/energy/PPM subsystems our
NORMAL line never reached, but never enters MTC NORMAL (mtc 0/8); our line
reaches NORMAL 1/1 but stalls before that stage. Merged honest percent
**~58%** (was 55; do not adopt imported 60). No UI/FB/keypad/SIM in any run:
fb_writes=115200 fb_nonff=0, final FB all 0xff. No UI/APK claim.

Static claims confirmed exact: ASIC struct checks (byte0 0x0a/0x0c, byte4
0x0b/0x0d, byte5>=5; our old HLE [1,0,0,0,0x0b,0,0,0] fails, imported
0a0000000b050000 passes); PPM flash 0x1520000 -> VA f14e0000, IMAGE
0x2160000 -> f2120000, L1 attrs 0x3a; f3 = DSP audio-control resource shared
CM_AUDIO obj0x49/task0x22 + CM_ACCESSORY obj0x35/task0x20 (correction:
obj0x3a/resource0x15 is CM_CORE_HI, not CM_AUDIO); energy slave0x60 RX
all-zero is valid type path; I2C HAL dispatch masks exact. Our I2C=1 model
flaw found: per-byte data IRQs overshoot 2-byte FIFO handlers, corrupting
complete-callback direction — why ours behaved like a bypass (xfers=5, no f3).

Env-gated knobs adopted into harness (defaults unchanged):
boot.py ASIC_BYTES, PPM_PTE(+PPM_PTE_AT), I2C_IRQ_DELAY, I2C_IMPORTED=1
proper model (2-byte FIFO events, RX odd-tail 0x8008, W1C bit15, start on
ctrl bit0 0->1, HW bit0 clear, STOP self-clear, next event only after W1C);
idle_trace.py REACT_IMPORTED=1 (REACT above PRINT_FROM gate; answers
f2/e6/15/7a/7c generic +1; e6/0d->e6/0e; defer cell when CPSR I set),
R15_DELAY, REACT_SKIP=f3, REACT_RETRY. Also: our MTC reply-skip range
0x64-0x7c misclassifies MCU->DSP 15/7a/7c requests as replies.

Runs: imported trajectory old-I2C reproduces bypass endpoint (95M, m2d=13,
xfers=5, mtc 0/8, fb_nonff=0). With I2C_IMPORTED+ASIC+PPM_PTE: energy
slave0x60 completes 73.44-73.58M, f3 obj0x49 64/1b/30 at 73.605-73.625M,
IRQ110 73.676M, ASIC/PPM stage passed, 15/7d+7b and f3 65/1c/31 accepted,
m2d=16 — then INTR3 stale-context pc=ffc01000 lr=f04ed383 at 75.304M,
xfers=21. Imported stable 95M/160M (xfers=38, IRQ123=87) NOT reproduced in
our harness. REACT_SKIP=f3: identical INTR3 75.279M — f3 responses neither
gate nor cause fault (f3 not blocker, consistent with imported).
Merged our-timebase (TICK250 + D2M ready/MON/MTC01/MTC18-mode1 + imported
I2C/REACT/ASIC/PPM_PTE_AT=99M) to 125M: stable idle, m2d=16, xfers=38
(exact imported count), IRQ123=85, f3 obj49+obj35 answered, IRQ110,
energy complete, fb_nonff=0 — but mtc snapshot 8/8, not NORMAL 1/1
(unresolved regression/interleaving). Merged imported-timebase: mtc 1/1
NORMAL but xfers=10, no f3/IRQ110 — early NORMAL diverts energy stage.
NORMAL + full audio/energy simultaneously not yet proven.
Next: trace mtc_state writes in merged TICK250 run; delay MTC18/1 until
after f3/energy on imported timebase; INTR3 injection timing (R15_DELAY /
REACT spacing); then waiter audit (UI/SIM).

## mtc_state write trace + delayed MTC18/1: NORMAL+f3/energy together (2026-12-18)

Harness (idle_trace.py, env-gated, defaults unchanged): `MTC_TRACE=1`
logs every write to mtc_state+0..+7 (VA 0xd80aaac0, PA 0x181aaac0)
with writer pc/lr and pre-write bytes; `D2M_GAP_LIST=a,b,c` sets the
gap after D2M msg0,msg1,... (default D2M_GAP). Common D2M sequence:
ready `12007cda000400000000`, MON38/00 `12007c380006300100000000`,
MTC15/01 `12007c1500063a0600010000`, MTC15/18-mode1
`12007c1500063a0601180100`. Common env unless stated: `TIMER=1
FREECNT=1 QUIET=1 BT_OK=1 DSP_HS=1 I2C=1 I2C_IMPORTED=1
I2C_IRQ_DELAY=5000 ASIC_BYTES=0a0000000b050000 PPM_PTE=1 REACT=1
REACT_IMPORTED=1 R15_DELAY=1000000 MTC_TRACE=1 D2M_GAP=400000
HIST_FROM=999999999 MMIO_FROM=999999999`.

### Merged TICK250 reproduced; regression is an internal 15/18/8
`TICK_INSNS=250 PPM_PTE_AT=99000000 PRINT_FROM=90000000` to 125M
(/tmp/rm561_mtc_tick250.log): insn_limit pc f044b71c, m2d=16,
xfers=38, IRQ123=85, fb_writes=115200 fb_nonff=0, final FB all 0xff,
mtc snapshot 8/8 — exact merged endpoint. MTCW trace: init
+3=0/+4=8 at 103.838M (pc f044a242/f044a248); our queued-100.616M
MTC18/1 delivered 103.922M -> +4=1/+3=1 (15/18 handler pc
f044a884/f044a886 lr f044afab), 15/c2+15/c0 mode1 broadcasts,
energy slave0x60 from 104.182M, f3 obj49 104.350M + obj35 105.615M
answered, xfer#38 at 106.371M. Then at 110.037M firmware itself
sends internal ISI `0000001506003a3a55180855` (resource15, recvobj=
sendobj=0x3a, trans0x55, msgid0x18, mode8; isi_send lr f0b7baf5),
delivered 110.077M -> +4=8/+3=8, 15/c0 mode8 broadcasts. So the
8/8 regression is not a lost/never-applied MTC18/1: NORMAL 1/1 was
reached and later forced to SELFTEST_FAIL by an internal sender.
Static: flush fn f0b7baa0 builds 15/18 with mode=[struct+3],
struct=0xd80aab10 (mtc_state+0x50), only when [struct+0]==0 and
[struct+0x24] not in {1,2}; preceded at 110.036M by sig_timer
0x111/0x320 (lr f0b7bc3f) and resource-0x10/84 sends 110.025M.
Nearby string f0ed23d8 "MTC:SD:Shutdown halted by object ID" —
MTC shutdown/selftest component; exact input that set struct+3=8
not yet isolated (do not claim a cause).

### Delayed MTC18/1 on imported timebase: 1/1 + xfers38, stable
`TICK_INSNS=500 FREECNT_MULT=2 PRINT_FROM=65000000
D2M_GAP_LIST=400000,400000,12000000` (PPM_PTE_AT default 74M) to
120M (/tmp/rm561_mtc_tick500_delay18.log): ready 67.508M, MON
67.908M, MTC01 68.308M (all before MTC init 73.197M +3=0/+4=8 —
early MON/MTC01 alone do NOT divert energy), energy slave0x60
from 73.464M, f3 obj49 64/1b/30 at 73.623-73.643M, IRQ110
73.694M, f3 obj35 1d x5 at 74.870-74.902M, all answered,
xfer#38 at 76.130M. Internal 15/18/8 (same msg/lr as above) at
79.188M -> 8/8 at 79.193M, i.e. the internal SELFTEST_FAIL flush
fires regardless of NORMAL and, in this ordering, before our
delayed MTC18/1 (queued 80.308M, delivered 85.085M -> +4=1/+3=1,
15/c0 mode1 broadcast 85.087M, LCD 0xc6 white seq 87.110M).
Final 120M: insn_limit pc f044b71c, m2d=16, xfers=38, IRQ123=85,
mtc 1/1 (no further MTCW after 85.085M), fb_writes=115200
fb_nonff=0, final FB 230400 B all 0xff. **NORMAL 1/1 + full
f3/energy (xfers=38) simultaneously is now proven and stable to
120M** — ordering rule: MTC18/1 must land after the internal
15/18/8 flush (~79.2M on this timebase; 12M gap after MTC01
suffices, delivery itself lagged queueing by ~4.8M). Still idle
white FB, no keypad/SIM/UI evidence, no UI/APK claim.
Percent: 58 -> ~60 (merged trajectory unified in one stable run;
boot stage otherwise unchanged — waiter audit UI/SIM is next,
plus what sets struct d80aab10+3=8 / whether a correct DSP
selftest result would prevent the internal 18/8 entirely).

## UI/SIM waiter audit (2026-12-18)

Static descriptor format (1651 self-pointer descriptors scanned in MCUSW):
{self,class,handler_table,flags=size<<16|count,name}; handler table
{msgid,handler|1} 0-terminated; 369 descriptors have a trailing ISI
subscription list {0,0,0xffff,msgid...} after the table, msgid =
(resource<<8)|sub. Dispatch resolver f04e8f24 walks descriptor->class
tables; wrappers f04e8f98/fba/fd8/ff4 = dispatch(self,msgid,...).
c003=create instance, c004=init, c009=ISI/event delivery
(self,c009,?,msgptr,stackarg=event_id u16).

Who sends 65/01: BootApp itself. BOOTSTARTUP f0f8cbc0 is the ONLY
65/01 subscriber (handler f08886e3); BootApp f0f8cd08 is the ONLY
65/02 subscriber. BootApp c009 handler f088ad4c, on event 0x09ed
(SIM res09 sub ed, in its subscription list {09ed,0e54,0a02,0010,
712c,430b}) with [self+0x55]==0, or event 0x09c1 with msg byte[3] in
{1,6}, calls f088b212: [self+0x20]=1; f0888698 creates BOOTSTARTUP
via c003 dispatch on descriptor f0f8cbc0 (f04e8f98(desc,0xc003,0,
BootApp_self)); then f04e8fd8(instance,0x6501). 65/01 handler sets
state bytes [self+0x6a/6b]=1 and sends a resource-0x65 msg with
string "NOKIA_DMAPP_PREDEF_GENERAL_PROVISIONED" via f0888cb6
(alloc f08096bc/set f08097a8/send f08096e4 trio). So 65/01 is NOT
sent by an app-framework sequencer after MTC NORMAL; it is gated on
BootApp existing AND receiving SIM indication 09/ed (or 09/c1).
BootApp c009 tree also handles 0x0a02 (NET res0a, ->f08868ee),
0x0e54, 0x0010, 0x712c/0x430b-class events, 0x091e, 0x096b, 0x2253.
startupApplication f1030a70 subscriptions {15c0,0810}; its c009
handler f092acd0 handles events 1f1c/1f1d/1f1f, 0810, 0812, 1860,
3501 (state byte [self+0x79] gated), NOT 15c0 directly (falls to
super). UIStartupCtrlSrv has no subscription trail. Resource table
f0ed3ac4 {resource,(type<<16)|(obj<<8)|dev}: res09->obj44/task59,
res0a->obj84/task19, res65->obj7b/task23, res66->obj65/task23,
res15->obj3a/task41 (obj->task bytes f0ed36da). SIM indication
subscribers (09e5-09ef cluster) include BootApp, NETServer,
class_serv_simatk, Security, LoCoS; NET 0a02 subscribers include
BootApp, NETServer-adjacent servers, SIMSONServer. c009 msgptr
payload bytes [2]/[3] are the first fields handlers inspect
(DIV Delegate f08a4184, BootApp 09c1 path); BootApp 09ed path
ignores payload entirely.

Dynamic (NORMAL baseline, resolver hook f04e8f24 + snapshot, to
110M, log /tmp/rm561audit/baseline110.log; first 120M attempt timed
out at ~115M before snapshot, rerun streamed): mtc 1/1 NORMAL,
m2d=14, fb_nonff=0, FB all 0xff, pc idle f044b7a6, ui_state zero.
Only ~20 components ever instantiate via c003/c004: MON, cPERM,
NVD, TIME, EM_SrvMgr, ST, Info_SrvMgr, LIGHT, LAR, Service Arch,
ISA Settings, Backupsrv, Security, MTCServer, KBD, lcif, sensor
(96-98M), then CLProxy x7 + AudioSrv + LTPDeleg after NORMAL
(103.6-104.2M), lifecycle c012/c013/c010 at ~104M. ZERO c009
deliveries, ZERO 65/66/72 dispatches, and NO BootApp, BOOTSTARTUP,
startupApplication, UIStartupCtrlSrv, MenuServer, NETServer,
SIMSONServer or class_serv_simatk instantiation at all. Each
created server is created by its own task entry (creator return
addresses are per-server init, e.g. MON f01ea447, MTC/Security via
resource/obj args r2/r3 = 15/3a, 08/48). Conclusion: injecting a
SIM 09/ed or NET 0a/02 ISI indication now cannot wake UI, because
neither BootApp nor the SIM/NET server components exist to receive
it; the gate is upstream task/component activation, not the
indication format.

Waiter audit at 110M NORMAL idle: all 69 tasks exist; task entry
byte+0xd state is 4 or 5 (waiting) for nearly all, task34 state3
with queued signal head 0xd80ae4ec, tasks 0/1 special. SIM task59
state4, NET task19 state5, res65/66 UI task23 state4. Armed
signal timers (state2) only: 0xdc owner task0x2a, 0xe4/0xe5/0xf6
owner 0x2b, 0x10b owner 0x31, 0x114 owner 0x35, 0x115 owner 0x36,
0x129 owner 0xff. Periodic sig_recv waiter sp d8d05a90 lr f015f9ad
(task43 stack range) dominates idle; no keypad/SIM IRQ registered
(IRQREG list ends at 216/215/88/207, no keypad/SIM). No task is
identifiably blocked on a UI/SIM signal; most tasks never ran
their component-creating entry.

Next: trace first sig_recv / entry PC for tasks 19 (NET), 23
(UI/res65), 59 (SIM) and the app-framework task, i.e. what signal
activates a task's component creation; compare with a created
server task (e.g. MTC task41, Security). Only after BootApp
exists does SIM 09/ed (payload-insensitive) become the trigger
for BOOTSTARTUP+65/01. Percent: stay 58, no UI/APK claim, FB
still white; gain is blocker precision (65/01 sender identified,
SIM-injection-now ruled out).

## MTC re-assert traced; NORMAL+f3/energy simultaneous (2026-12-18 eve)

Merged env (all runs): `TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1
BT_OK=1 DSP_HS=1 I2C=1 I2C_IMPORTED=1 I2C_IRQ_DELAY=5000 REACT=1
REACT_IMPORTED=1 R15_DELAY=1000000 ASIC_BYTES=0a0000000b050000
PPM_PTE=1 PPM_PTE_AT=99000000 D2M_GAP=400000 PRINT_FROM=98000000
MTC_TRACE=1`, D2M ready/MON38/00/MTC15/01/MTC15/18-mode1.
MTC_TRACE (idle_trace.py, env-gated) logs mtc_state+0..7 writes;
D2M_GAP_LIST (env-gated) sets per-message gaps. Defaults unchanged.

- mtc_state writes (merged TICK250, /tmp/rm561_mtc_tick250.log):
  0/0 init, 0/8 at 103.838M (pc f044a242, fail-safe target set),
  **1/1 NORMAL at 103.922M** (f044a884, our MTC18/1), then
  **8/8 at 110.077M** same writer — not a regression in our msg:
  internal local ISI 15/18 mode8 at 110.037M
  (`0000001506003a3a55180855`, sendobj=recvobj=0x3a) sent by MTC
  client f0b7baa0, which re-asserts stored desired mode
  [0xd80aab10+3]=8 when its registration completes (stack
  f0b7c4ef/f0b7c335). Our DSP-side forced NORMAL never updated the
  client struct, so it overwrites NORMAL ~6.15M later, after
  f3/energy already ran. End state 8/8, xfers=38, IRQ123=85,
  m2d=16, fb_nonff=0 to 125M.
- Delaying MTC18/1 (D2M_GAP_LIST=400000,400000,12000000, to 135M,
  /tmp/rm561_delay18_12m.log): NORMAL 1/1 at 112.220M and sticks
  to 135M (no mode8 re-assert), m2d=16, fb_nonff=0 — but xfers=12,
  IRQ123=33, no f3 requests: the f3/full-energy stage is gated on
  early NORMAL and its window is missed. Delay alone trades one
  half for the other.
- INTR3 timing: same merged run without R15_DELAY dies INTR3
  pc=ffc01000 at 105.048M (xfers=21); with R15_DELAY=1000000 it is
  stable. R15_DELAY is required on this timebase, not optional.
- **Second MTC18/1 after the re-assert** (5th D2M msg,
  D2M_GAP_LIST=400000,400000,400000,11000000, to 135M,
  /tmp/rm561_second18_r15.log): 1/1 at 103.922M, internal 8/8 at
  110.077M, second MTC18/1 queued 111.616M -> **1/1 restored
  111.620M and sticks to 135M**. Simultaneously: xfers=38,
  IRQ123=85, f3 requests x8 answered, IRQ110 registered 104.420M,
  m2d=16, pc idle f044b7aa, fb_writes=115200 fb_nonff=0, final FB
  230400 B all 0xff. **NORMAL + full audio/energy now proven in
  one run.** Still white FB, no keypad IRQ, no UI/APK claim.
Percent: stay 58, no inflation (merged-state blocker closed, boot
stage unchanged). Next: waiter audit from this exact state
(UI/SIM: who should send 65/01 / create BootApp; SIM/NET res09/0a
indication formats), then keypad IRQ registration as UI evidence.

## INTR3 imported-trajectory fault SOLVED: REACT spacing (2026-12-18)

Imported trajectory env (all runs below, idle_trace.py, logs
/tmp/intr3_*.log): `TIMER=1 FREECNT=1 FREECNT_MULT=2 TICK_INSNS=500
QUIET=1 BT_OK=1 DSP_HS=1 REACT=1 REACT_IMPORTED=1 R15_DELAY=1000000
I2C=1 I2C_IMPORTED=1 I2C_IRQ_DELAY=5000 ASIC_BYTES=0a0000000b050000
PPM_PTE=1 PRINT_FROM=999999999 HIST_FROM=999999999 MMIO_FROM=999999999`
(default D2M ready-only, REACT_DELAY=300000, REACT_RETRY unset =
D2M_GAP=2000000 unless stated).

- Baseline reproduced: INTR3 pc=ffc01000 lr=f04ed383 sp=d8cf5ba8 at
  75,279,274, m2d=16, xfers=21, fb_nonff=0. Mechanism found: f3
  responses (due 73.905/73.912/73.925M) sit behind the R15 head in
  the FIFO react queue; first send attempt after 15/7b (74.538M)
  hits CPSR I-bit (IRQ19 handler), send_msg defers (REACT_IMPORTED),
  and the retry penalty defaults to D2M_GAP=2M, so f3/65/1c/31 are
  never sent before the fault — exactly why REACT_SKIP=f3 gave the
  identical 75.279M fault. CPSR-I deferral itself is correct (no
  duplicate cell); the 2M retry penalty is the bug-shaped part.
- REACT_RETRY=1000 (to 95M): f3/65/1c/31 sent 74.539/74.540/74.541M,
  accepted, internal 1c/76 forwarding to obj35/obj49 as imported —
  but INTR3 still at 75,300,464, same pc/lr/sp, xfers=21, m2d=16.
  No obj35 f3/1d requests (imported: 74.88M). Loud run
  (PRINT_FROM=74400000, to 76M, /tmp/intr3_loud76.log) identical
  fault; last events resource task0x34 74.805/74.830M, timer IRQ
  75.092M, sig_recv 75.098M, then INTR3.
- R15_DELAY variants (REACT_RETRY=1000, to 82M): 500000 -> 7d/7b/f3
  sent 73.992/74.038/74.039-74.041M, INTR3 75,300,458 (6 insns from
  the 1M case); 2000000 -> INTR3 75,261,996 BEFORE 7d was even due
  (m2d=14). So the fault is timer-anchored ~75.26-75.30M and is not
  caused by 15/f3 response delivery; R15 timing alone cannot fix it
  on this trajectory (contrast merged timebase above, where
  R15_DELAY is required).
- REACT spacing is the fix: REACT_DELAY=0 (R15_DELAY=1000000,
  REACT_RETRY=1000, to 82M): f2/0d 67.532M, e6/1c 67.543M,
  e6/0e 73.052M, e6/49 73.185M, 15/7d 74.197M, 15/7b 74.243M,
  f3/65/1c/31 74.244-74.246M, obj35 f3/1d x5 -> 1e answers
  74.878-74.927M (imported 74.88M), energy retries xfer#22-38
  75.767-76.147M (imported 75.76-76.14M), stable insn_limit 82M,
  m2d=16, xfers=38, IRQ123=85, fb_writes=115200 fb_nonff=0,
  mtc 0/8. REACT_DELAY=1000000 instead: 1d answers appear
  75.842-75.876M but INTR4 data abort pc=f0da0374 lr=f0da035c at
  75,878,064, m2d=16, xfers=21. Spacing window is therefore
  REACT_DELAY=0 works / 300k INTR3 / 1M INTR4 (100k not tested).
- **160M confirmation** (REACT_DELAY=0 env above, to 160M,
  /tmp/intr3_react0_160.log): stop=insn_limit approx=159,999,999
  pc=f0d9fec0, m2d=16, xfers=38, IRQ123=85 (imported 87, minor
  count diff), REACT sent=14 (imported 14 queued), no INTR/assert/
  hw_reset, fb_writes=115200 fb_nonff=0, final FB 230400 B all 0xff,
  mtc_state +3=0/+4=8. Imported stable 95M/160M trajectory
  (xfers=38) is now reproduced in our harness. Still no UI, no
  keypad IRQ, no 2700 APK claim.
- D2M_GAP route: REACT_DELAY=0 + D2M_GAP=1000 with REACT_RETRY
  unset (to 82M) is bit-identical in outcome (insn_limit 82M,
  xfers=38, REACT sent=14, same send times) — D2M_GAP only matters
  here as the default REACT retry penalty for the single ready msg.
  Recommended imported-trajectory env: REACT_DELAY=0 +
  REACT_RETRY=1000 (or D2M_GAP=1000), R15_DELAY=1000000.
Percent: stay 58, no inflation (imported trajectory reproduced and
INTR3 closed, but boot stage unchanged: white FB, mtc 0/8 on this
trajectory, no UI/keypad/SIM). Next: waiter audit as above; if
REACT_DELAY=0 is adopted on the merged NORMAL run, re-verify that
run (its spacing was REACT_DELAY default + R15_DELAY).

## 2026-12-19 — REACT_DELAY=0 re-verify, task activation trace, SIM/NET injection (percent stays 60, no UI/APK)

### 1. Unified merged NORMAL with REACT_DELAY=0 REACT_RETRY=1000: PASS (caveat closed)
Env (rm561-research/): `TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 BT_OK=1 DSP_HS=1 I2C=1 I2C_IMPORTED=1 I2C_IRQ_DELAY=5000 REACT=1 REACT_IMPORTED=1 REACT_DELAY=0 REACT_RETRY=1000 R15_DELAY=1000000 ASIC_BYTES=0a0000000b050000 PPM_PTE=1 PPM_PTE_AT=99000000 D2M_GAP=400000 D2M_GAP_LIST=400000,400000,400000,11000000 D2M_MSGS=12007cda000400000000,12007c380006300100000000,12007c1500063a0600010000,12007c1500063a0601180100,12007c1500063a0601180100 PRINT_FROM=98000000 HIST_FROM=999999999 MMIO_FROM=999999999 MTC_TRACE=1 idle_trace.py 135000000`
Log `/tmp/rm561_unified_react0_135.log`. Result identical to 2026-12-18 unified run: stop=insn_limit 135M, pc=f044b7aa, m2d=16, I2C xfers=38, IRQ123=85, NORMAL 1/1 at 103.927M, internal 18/8 at 110.064M, second MTC18/1 restored 1/1 at 111.620M and stuck, REACT sent x14 (f2/e6/f3/15-7d/7b/35-1e series), IRQ110 registered 104.418M, fb_writes=115200 fb_nonff=0, fb_final 230400 bytes all 0xff. No INTR/assert/hw_reset. REACT_DELAY=0 is safe on the merged run.

### 2. Task activation trace (new TASK_TRACE=1 in idle_trace.py, env-gated, defaults unchanged)
Same unified env + `TASK_TRACE=1 PRINT_FROM=999999999`, 135M, log `/tmp/rm561_tasktrace_135.log`. Hooks: ROM task-table entries (f0ed25b0, tasks 2-68), cm_reg f04e764c, eb694 f04eb694, e89a0/e89bc, sig_send f04ecd08, sig_send2 f04ed4ba, sig_recv f04ee752, disp_sig f04ebec8, disp_local f04ef89a, disp_isi f04e8540, obj inits 44/84/65/7b/3a/30. Current task = byte [0xd80abe90+3].

Task start mechanism proved: start signal id == task index, sent via sig_send2. Two start phases run at ~95.4-96.3M from MTC task68:
- Phase A list at f0ee4d0e (29 tasks): 40,60,44,50,66,65,61,37,35,34,43,41,32,42,51,56,30,64,29,45,38,39,55,33,49,36,48,31,47.
- Phase B function f0d88252 via veneer f0490560 (called f044b794): 18,59,58,7,6,4,3,23,67,22,27,62,63,26,24,25,3,20,11,12,24,25,21,28,5,2,21. (53,54,57,46,68 start earlier, 8.2-9.6M.)
- Phase C function f0512e0e sends exactly the 9 never-started tasks: 8,9,10,13,14,15,16,17,19. It is called only from f04916f4 inside GSSServer c012 handler f0491578 (descriptor f0ed8664 "GSSServer", handlers c004=f04912cb c012=f0491579 c015=f04916ff c006=f0491801 c009=f049249d 1a1a=f0492e81; subscriptions {1b06,1b2d,09ee,4309,0a19,0b17,1c54,1c37}). That c012 handler is the modem-init: sends ISI res17 msg0e15, res09 msg29c0, rese6, res0a msg1f3a, calls f0491304, then starts phase-C tasks. It never runs in our boot: GSSServer is never created / never gets c012.

Per-task first signal/entry (unified run):
- NET task19 (entry f04850f0, CM_CS_MAIN f0ed59f0, objs 82/83/84/85): entry NEVER runs, state5 at 135M, start sig 0x13 never sent. Component creation cannot happen; obj84 init never fires.
- UI task23 (entry f063fd4c): starts 95.504M (sig 0x17), eb694(0xd800f3b0,4), cm_reg CM_UI f0ed5650 95.506M, blocks sig_recv. Receives disp_isi resource0x16 deliveries (96.505M, 101.918M, ...) but obj65/obj7b init never fires, no BootApp/BOOTSTARTUP creation, no 65/01.
- SIM task59 (entry f0449548): starts 95.489M (sig 0x3b), eb694(0xd800d08c,1), cm_reg CM_SIMSON_SERVER f0ed4bd8, sig_recv once 95.491M via f04494df, then zero deliveries ever. obj44 init never fires.
- Created-server contrast: MON task51 starts 95.462M, cm_reg CM_MONITOR, disp_isi 96.337M -> obj30_init 96.338M. MTC task41 starts 95.457M, cm_reg CM_CORE_HI f0ed4de8, local deliveries from 97.407M -> obj3a_init 97.728M. So creation is lazy on first delivery in the correct task (f04e6554), as suspected; 19/23/59 simply never get the right first delivery, and 19 is not even started.

### 3. SIM/NET ISI injection test: delivered, rejected/queued, no UI
Unified env + extra D2M after second MTC18/1 (gaps ...,2000000,2000000): SIM `12007c090006444400ed0000`, NET `12007c0a0006848400020000`; TASK_TRACE=1 UI_TRACE=1 PRINT_FROM=111000000, 140M, log `/tmp/rm561_simnet_inject_140.log`. Sendobj/trans/payload are a labelled probe (44/84, trans00, zero payload), not derived format.
- SIM 09/ed queued 113.616M, routed to task59, disp_isi cur=59 113.619M, disp_local 113.622M, NO obj44_init. Task59 replied ISI error `007c00090a00444400f014ed0000` (msgid f0, sub 14) — indication rejected in current (uninitialised) state. No BootApp, no 65/01, no c009 broadcast.
- NET 0a/02 queued 115.616M, routed resource_edc7a r0=0x13 (task19), then nothing: task19 entry never runs, no disp, no obj84_init. Message sits queued to an unstarted task; PN routing does not send the start signal.
- Run stable to 140M, sent=7/7, m2d=16, fb_writes=115200 fb_nonff=0, fb_final all 0xff, no keypad IRQ, no UI/APK. Percent stays 60.

### Next blocker (exact)
GSSServer creation + c012 lifecycle. Until f0491578 runs, phase-C tasks (incl NET 19) never start and SIM/NET ISI indications are rejected/queued. Next: find who creates GSSServer (descriptor f0ed8664; only other literal at f12274cc in a registry-like table with 0x10065/0x30066 entries) and who sends it c012 — candidates: Service Arch lifecycle at ~104M (c012 went only to already-created CLProxy/Audio/LTP), startupApplication/BootApp sequencing, or one of its subscription events {1b06,1b2d,09ee,4309,0a19,0b17,1c54,1c37}. Do not blind-inject more SIM/NET indications; they are proven insufficient before GSS init.

## 2026-12-19 — GSSServer creator/c012 sender traced (percent stays 60, no UI/APK)

- GSSServer = CM_GSS_SERVER template f0ed5908 (CM index/main-obj 41),
  obj 0x86, resource 0x32, owning task 18 GSS_SERVER_TASK entry
  f0492b28, obj-init f04912a8, descriptor f0ed8664, static instance
  d800da24. The f12274cc literal is the .data initial image of that
  static instance (VA-0x19219aa8=d800da24), not a registry table.
  Subscriptions {1b06,1b2d,09ee,4309,0a19,0b17,1c54,1c37} register
  only in c004 after creation; they cannot create GSS.
- Creation/c012 are resource-0x10 lifecycle lists handled in
  disp_isi f04e8540 -> f04e83fc: cmd80 f04e824a creates listed objs
  (c003/c004, no objtab flag check), cmd82 f04e8100 dispatches c012
  to already-created entries, cmd84 f04e8db0 c013. Replies go to
  task 52 MTC_CTRL_TASK (entry f0b7c314, state d80aab10) via
  f04edc7a(0x34,msg); sequencer is MTC_CTRL phase machine, not
  Service Arch/BootApp/startupApplication. Exact phase-entry->CM41
  mapping not yet decoded.
- Dynamic (unified env + GSS_TRACE=1 env-gated in idle_trace.py,
  defaults unchanged, 135M): task18 entry/cm_reg 95.488M only;
  zero GSS c003/c004/c012, zero disp in task18. Lifecycle reaches
  14 CMs (MONITOR..ADL) sub80/82/84; CM_GSS/SIMSON/APDU/CSD/
  SRVSCKT/BCS/GPRS/RLC/MAC never receive any phase.
- Probe res32/recvobj86 D2M at 113.616M: disp_isi task18,
  create6554 -> objinit8c7e -> error-reply f04e7708, no obj86_init/
  c003/c012/phase-C, stable 140M fb_nonff=0. First delivery does
  not create GSS (lazy path needs objtab byte+2 bit0).
- Next: MTC_CTRL phase machine — hook f04e83fc/f04e824a/f04e8100/
  f04edc7a + d80aab10 phase/list, decode phase-entry->CM mapping,
  why modem CMs excluded (DSP selftest-fail state / modem-ready
  ack candidates). Controlled res10 cmd80+cmd82 to task18/recvobj41
  list {0x86} would test gate directly. No SIM/NET/GSS indication
  injection; proven insufficient before lifecycle creation.

## 2026-12-19 — Controlled res10 cmd80+cmd82 to CM_GSS: GSS created, c012 ran, phase-C started (percent 60 -> ~65, no UI/APK)

Format decoded before injecting (static f04e83fc/f04e824a/f04e8100 +
dynamic lifecycle msgs to the 14 CMs, baseline unified env +
GSS_TRACE=1 TASK_TRACE=1 to 135M, log /tmp/rm561_gss_base_135.log):
internal msg `00000010 <lenLE16> <recvobj=CM main-obj> 00 <trans>
<cmd> 00 <count> <u16LE obj entries...>` e.g. CM_MONITOR
`0000001008000700018000013000`, CM_UI `...08001600058000015500`.
cmd80 f04e824a asserts phase-state [inst+0x3a]==0 and
recvobj==[cm+0x17], calls obj-init fn from CM obj list for each
entry, replies res10/81 to task52. cmd82 f04e8100 asserts
phase-state==0 (gate byte [0xd80b52a0]==0), sets 1->2, dispatches
c012 to each listed already-created instance (asserts if an entry
is neither created nor 0x8000-skipped). CM_GSS_SERVER f0ed5908:
main-obj [cm+0x17]=0x29 (41), single obj entry {0x86, init
f04912a9}, obj->task byte[0x29]=18.

Injection (unified env as 2026-12-19 section 1 + GSS_TRACE=1
TASK_TRACE=1 UI_TRACE=1, D2M_GAP_LIST=400000,400000,400000,
11000000,2000000,2000000, extra D2M msgs
`12007c1000082900078000018600` cmd80 and
`12007c1000082900078200018600` cmd82, trans07 both, to 150M,
log /tmp/rm561_gss_lc80_82_150.log). One well-formed attempt, no
retry needed:
- cmd80 queued 113.616M, routed task18, lc_83fc/lc_824a
  CM_GSS_SERVER cur=18 113.620M, obj86_init f04912a8 113.621M,
  GSSServer c003 113.620834M + c004 113.621068M (desc f0ed8664,
  self d800da24). GSS creation gate confirmed exactly as decoded.
- cmd82 queued 115.616M, lc_8100 cur=18 115.620M, gss_c012
  f0491578 115.620632M, phaseC_start f0512e0e 115.698834M.
  c012 sent res0b/2211, res43/1805, res09/29c0, rese6/1e10
  (REACT answered e6/1e11), res0a/1f3a, res17/0e15; GSS c009
  deliveries followed (incl. res09/res0a error replies f0 from
  uncreated SIM/NET objs, c019 x2).
- ALL 9 phase-C tasks started: 8,9,10,13,14,15,16,17,19 entries
  115.699-115.754M (NET task19 entry f04850f0 115.754312M);
  67/67 tasks 2-68 have now entered. CM_PH (task8) and
  CM_CS_MAIN (task19, objs 82/83/84...) registered 115.699M /
  115.755M. SIM task59 received GSS res09/29c0 and NET task19
  res0a/1f3a, but obj44_init/obj84_init still never fire (error
  f0 replies): SIMSON/CS_MAIN/etc. still need their own
  lifecycle creation, same as GSS did.
- Stable to 150M: stop=insn_limit pc=f044b7a6 idle, sent=7/7,
  m2d=16, mtc 1/1, no ASSERT/hw_reset/INTR, fb_writes=115200
  fb_nonff=0, fb_final 230400 B all 0xff, ui_state zero, zero
  UI_TRACE hits, no BootApp/65/01, no keypad IRQ, no UI/APK claim.
Percent: 60 -> ~65 (justified: GSS lifecycle gate proven and
phase-C — the named blocker — actually started; all tasks now
run). Not higher: FB still white, SIM/NET/UI components still
uncreated, no BootApp/UI. Next blocker: lifecycle cmd80/82(/84)
for the remaining modem CMs (SIMSON task59, CS_MAIN task19,
APDU/CSD/SRVSCKT/BCS/GPRS/RLC/MAC/PH) — decode each CM main-obj +
obj list from its template/cm_reg dump, controlled injection in
phase order; and/or MTC_CTRL phase machine decode to learn why
MTC_CTRL never sends these phases itself (DSP selftest/modem-ready
ack candidate). Also cmd84/c013 for GSS not yet sent.

## 2026-12-19 — MTC_CTRL phase machine decoded: SELFTEST_FAIL groups only; GSS cmd84 no-op (percent stays 65, no UI/APK)

### Phase machine (static + dynamic, new MTCCTRL_TRACE=1 in idle_trace.py, env-gated, defaults unchanged)
MTC_CTRL task52 entry f0b7c314, state d80aab10 (+2 req-mode, +3
desired, +4 prev, +0xa list idx, +0x18 msg, +0x1c cur list,
+0x20 new list, +0x24 status, +0x28 group-inst array). Signal
0xb1 = init (c496->c1d4 reads startup mode, builds mode msg);
ISI msg byte9=01 mode=byte10, 05/06 stop-ish, c3 special.
bea8 apply: c3ec create-list (from mode 0), be06/bc40 diff
(old vs new list: bb4a stop removed, bd88 start added),
bbea/bbc6 teardown; then baa0 sends internal 15/18 mode=[+3]
(only if [+0]==0, status not 1/2) — the 110.064M mode8 flush
is simply baa0 after group startup completes, not a DSP ack.
Mode->ISA-group lists ROM via RAM table d800d0a0 (index
mode-1, 0xffff-terminated): NORMAL(1) f0ed42a0 groups
{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,17,19,20,21,22,23,
24,25}; CHARGING(2) {0,1,2,3,12,13,14,15}; ALARM(3) +16;
TEST(4) {0,1,2,3,5,6,7,8,9,10,11,12,13,17,18}; LOCAL(5)
{0,1,2,5,6,7,13,18}; SELFTEST_FAIL(8) f0ed432a {0,1,2} only.
Groups (desc table f0ed4238, names f0ed41d0; entry =
{main-obj u16, obj-list ptr, obj count}): 0 BASIC_SERVERS_1,
1 BASIC_SERVERS_2, 2 BASIC_SERVERS_3, 3 UI_PLATFORM,
4 DISKWIPE, 5 SIM (main0x02 CM_SIMSON objs{44}, 0x08{41},
0x16{42,66}, 0x01 CM_APDU{43}, 0x1c{63}, 0x0f{40}), 6 WIM,
7 MTC_PS_WLAN (0 entries), 8 MTC_PS_BASIC (0x16{4e,e3},
0x29 CM_GSS{86}, 0x2a CM_GPRS{87}), 9 MTC_PS_STACK
(0x2f CM_PH{03}, 0x2b CM_GPRS_RLC{25}, 0x2c CM_GPRS_MAC
{15b}, 0x2a{15a}), 10 MTC_PS_SOCKET (0x28 CM_SRVSCKT
{7f,159}), 11 MTC_PS_CN (0x2e CM_CS_MAIN{84,82,83,85},
0x28{80}), 12 MTC_PS_CSD (0x2d{88}), 13 MTC_PS_CONTROL
(0x0d{3b}, 0x27 CM_BCS{7e}), 14 POWER_UI, 15 ENERGY,
16 ALARM_ONLY, 17 BASIC_SERVERS_TEST, 18 TEST_ONLY,
19 NORMAL_ENTRY, 20 FLIGHT_CHECK, 21 SECURITY,
22 MINIMAL_UI, 23 NORMAL_SERV, 24 NORMAL_UI (0x16 objs
{4f,6d,da,db,9e,58,110,...} etc), 25 MTC_DEFAULT (0x16
~140 objs incl 0x7b, 0x06{60,64}, 0x1f{73}).
Group manager f04633d8 create = cmd80 to each entry + wait
81 replies (f046329c state1); f046368a start = cmd82 + wait
83 (f04639b6; reply byte10=1 = failure -> stop) + cmd84
fire-and-forget (no reply; 85/87/89 are stop phases
cmd85/wait86, cmd87/wait88 in f0463510); sender f046335c
builds res0x10 msg trans=entry-index. Replies route to
task52 via f04edc7a(52,msg) (81 lr f04e83f3, 83 lr f04e6d09).
Dynamic (unified env + MTCCTRL_TRACE=1, 135M,
/tmp/rm561_mtcctrl_135.log): task52 entry 96.325M state zero,
signal 0xb1, bea8 +2=8, list f0ed432a, groups 0/1/2 only
(create 96.326M/104.149M/104.386M, cmd84s 104.138M/
104.384M/110.019M), baa0 110.019M state +2/+3/+4=8/8/8,
final state 00000808080005... list-idx3, only group0/1/2
instances exist, stable 135M fb_nonff=0. That is exactly
the 14-CM lifecycle set seen before: modem/UI groups are
excluded because desired mode is SELFTEST_FAIL, full stop.

### Why mode8: startup-mode determination f044b890, profile check result 0xc
f044b890 (lr f044b777, MTC idle task68) at 8.779M computes
startup mode [d80010dc] from boot/power bits (f029a3xx,
f04aa81e query 0x2b): initial mode was NORMAL 1. Then
f0474f0c()->f0476752 iterates product-profile records
(f049b578/f049b67c, entries byte+0x17==1, combined by
f047689c) and returns 0xc at 9.553M; f044ba60: result 1 or
0xc forces mode=8 SELFTEST_FAIL (result 0/0xa/0xb would
keep NORMAL, other = power-off). This is ~87M insns before
any DSP/MTC D2M delivery — not DSP selftest, not modem-ready
ack. Exact profile-record semantics (which record/field
yields 0xc in our harness: missing PPM/product-profile data
candidate) not yet decoded. Next blocker, exact: either
(a) supply correct product-profile input so f0474f0c
returns 0/0xa/0xb and NORMAL groups (SIM/MTC_PS_*/UI)
start themselves, or (b) controlled mode-1 request to
task52 (ISI msg byte9=01 byte10=01; sender format to derive
from c496/c356 template) after BASIC groups, one variable,
watch be06 diff start groups 3-25. Do not blind-inject
per-CM lifecycle for all modem CMs now that group tables
are known; group-order injection (SIM group5, MTC_PS_BASIC
8, STACK 9, SOCKET 10, CN 11, CSD 12, CONTROL 13 entries
above, cmd80/82/84 each) is the fallback if (a)/(b) fail.

### GSS cmd84 controlled test: c013 -> ConnLayer c010, no follow-on
Static first: cmd84 handler f04e8db0 same list format
(count byte msg+11, u16LE entries), sets inst state byte
+0xe=4, dispatches c013 via f04e8fd8; GSS desc f0ed8664
has no c013, parent ConnLayer f0ed40b4 c013=f04e381a ->
c010 arg1 (c010 handler f04e8f20 = bx lr nop). cmd84 has
no 85 reply (85 is stop phase, above).
Injection (unified+GSS env as previous section + extra
cmd84 `12007c1000082900078400018600`, gaps ...,2000000,
2000000,2000000, GSS/TASK/UI_TRACE=1, 150M,
/tmp/rm561_gss_lc80_82_84_150.log): cmd80 113.620M GSS
created, cmd82 115.620M c012+phase-C (as before), cmd84
queued 117.616M, lc_8db0 CM_GSS_SERVER 117.620M, resolve
GSSServer c013 117.620294M -> c010 117.620435M, disp_local
forward 117.620572M, then nothing: no obj44/obj84 init, no
UI_TRACE/BootApp/65/01, no keypad IRQ. Stable to 150M:
stop=insn_limit pc=f044b7ae, sent=8/8, m2d=16, mtc 1/1
(second MTC18/1 111.620M), no ASSERT/hw_reset/INTR,
fb_writes=115200 fb_nonff=0, fb_final 230400 B all 0xff,
ui_state zero. Percent: stays 65, no inflation (root cause
of modem exclusion decoded and cmd84 closed, but boot
stage unchanged: white FB, no SIM/NET/UI creation, no
UI/APK claim).

## 2026-12-19 — SIM/NET lifecycle created; MTC_CTRL root cause = SELFTEST_FAIL mode (percent 65 -> ~68, no UI/APK)

- CM lifecycle table decoded statically (all 40 CMs, template
  0x18B, main-obj [cm+0x17], obj list [cm+8] 8B entries):
  `rm561-research/cm_lifecycle_table.md`. Modem CMs: APDU main01
  {43} task58, SIMSON main02 {44} task59, BCS 27{7e}, SRVSCKT
  28{7f,80,159}, GPRS 2a{87,15a}, RLC 2b{25}, MAC 2c{15b},
  CSD 2d{88}, CS_MAIN 2e{82,83,84,85} task19, PH 2f{03} task8.
- MTC_CTRL phase machine decoded (MTCCTRL_TRACE=1 env-gated):
  mode->ISA-group lists; NORMAL(1) groups 0-15,17,19-25 incl
  SIM(5)/MTC_PS_BASIC(8)/STACK(9)/SOCKET(10)/CN(11)/CSD(12)/
  CONTROL(13)/UI_PLATFORM(3)/NORMAL_UI(24); SELFTEST_FAIL(8)
  groups {0,1,2} only = the 14-CM set. Desired mode 8 because
  product-profile check f0474f0c returns 0xc at 9.553M forcing
  mode=8 (initial mode was NORMAL 1; not DSP selftest/modem ack).
  Which profile record/field yields 0xc not yet decoded.
- GSS cmd84 controlled test: c013 -> c010 nop, no follow-on,
  stable 150M fb white (log /tmp/rm561_gss_lc80_82_84_150.log).
- SIM/NET lifecycle injection (unified env + GSS 80/82/84,
  SIMSON 80/82/84 `12007c1000080200078x00014400`, APDU 80/82/84
  main01{43}, CS_MAIN 80/82/84 group order {84,82,83,85}
  `12007c10000e2e00078x00048400820083008500`, gaps 2M, 160M,
  log /tmp/rm561_simnet_lc_160.log): obj44_init 119.621M cur59,
  SIMSONServer c003/c004/c012/c013; APDUServer created 125.621M;
  obj84_init 133.621M cur19, NETServer c003/c004/c012/c013 plus
  simatk_call/ss, call_gsm, SS, SMS sub-servers created.
  Stable 160M sent=17/17 mtc1/1 fb_writes=115200 fb_nonff=0,
  FB all 0xff, zero UI_TRACE, no BootApp/65/01/keypad IRQ.
- SIM 09/ed + NET 0a/02 re-injection after creation (175M, log
  /tmp/rm561_simnet_event_175.log): delivered to created
  SIMSON/NET (disp_isi cur59/cur19, no f0 error reply), but
  generic REACT auto-answered 09/ed->ee->ef->f0 chain
  (REACT_SKIP=09,0a needed for clean test) and still no
  BootApp/UI/FB change, stable 175M fb all white.
Percent 65 -> ~68: SIM/NET servers now actually instantiate
(named blocker closed), root cause of missing groups decoded.
Not higher: FB white, UI groups (UI_PLATFORM/NORMAL_UI/
MTC_DEFAULT obj65/7b) still uncreated, no BootApp.
Next: (a) product-profile f0474f0c return 0xc decode -> NORMAL
groups start themselves (cleanest), or controlled mode-1
request to MTC_CTRL task52; (b) fallback group-order lifecycle
for UI groups + remaining modem CMs (PH/GPRS/RLC/MAC/CSD/BCS/
SRVSCKT group subsets in cm_lifecycle_table.md / group tables
above); (c) clean SIM event test with REACT_SKIP=09,0a.

## 2026-12-19 — Mode-1 request sender derived; D2M 15/01 rejected (target=8), harness a408(1,1) starts NORMAL groups, stuck group3 CM_UI cmd82 (percent 65 -> ~70, no UI/APK)

### Sender format (static)
No ISI obj maps to task52 (obj->task table f0ed36da has zero
52 entries), so D2M ISI cannot route to MTC_CTRL directly.
Real sender chain: MTCServer a408(event,arg) builds 12-byte
zero msg byte9=event byte10=arg (events 1/5/6/66/6b...) ->
c336 -> edc7a(52,msg); c496 byte9=01 sets req-mode=byte10.
a408(1,mode) is reached via a73a(1,mode) -> b2ba (when
mtc_state+0xa==0) from 15/01 handler acdc, or b50e/b04e/b68e.
Transition matrix f0ee4cd8: c162(8,1)=0 (SELFTEST_FAIL ->
NORMAL forbidden), c162(0,1)=1, c162(1,8)=1.

### D2M 15/01 mode1 test: rejected, exact reason
One variable vs unified env: D2M msg4 15/18 mode1 replaced
by 15/01 mode1 `12007c1500063a0600010100` (new env-gated
MTCSERV_TRACE=1 in idle_trace.py, defaults unchanged;
150/170M log /tmp/rm561_mode1_170.log, trace rerun 130M
/tmp/rm561_mode1_trace_130.log). Both 15/01 msgs queue
100.216M/100.616M, deliver after MTCServer c012 103.837M
sets mtc +3=0 +4=8 (target=SELFTEST_FAIL from startup
mode): acdc 103.922M/103.927M -> a408(0x64,5) rejection
(current != target, mode != 8). No send52 mode msg, no
bea8 mode1, groups 0/1/2 only, fb_nonff=0, hw_reset
watchdog 168.867M. Conclusion: legit DSP mode-1 request
is gated by profile-forced target=8; root cause remains
f0474f0c result 0xc (record combine f047689c: type1
records, max of record byte unless gate byte in
{0,3,4,0xd}; exact record source f049b67c not yet decoded).

### Controlled a408(1,1) after BASIC groups: NORMAL starts
New env-gated MODE_REQ_AT/MODE_REQ_MODE in idle_trace.py
(defaults off): harness calls firmware's own a408(1,1)
once from mtc_idle f044be9a entry with full reg save/
restore (sentinel f044bad4). NOT DSP-originated; tests
whether NORMAL groups start once request reaches task52,
bypassing profile/MTCServer gate. Unified env +
MTCCTRL/MTCSERV/GSS/UI_TRACE=1 MODE_REQ_AT=112000000,
190M, /tmp/rm561_modereq3_190.log (two prior attempts
INTR3 from Thumb-state PC bug in harness, fixed PC|1):
- MODE_REQ 113.666M, send52 msg byte9=01 byte10=01
  113.666M, c496 -> bea8_apply mode1 113.667M, state
  +2/+3/+4=01/08/01, new list f0ed42a0 NORMAL.
- be06 diff: groups 0/1/2 already exist (bd88 no-op
  checks), group3 UI_PLATFORM create 113.668M: CM_UI
  objs created incl MessageParser obj50, DrawLog,
  CoreWidget/RootPanel/Panel/widgets, SoftNotifAppl,
  SoftIndApp, UIStartupCtrlSrv c004 114.594M
  (ui_state nonzero e40d03f1...61000b00...), CM_TUNE-
  CONTROL obj4b. cmd80 replies 11/81 113.692M, 16/81
  114.680M. grp_start cmd82 114.682M: 11/83 reply
  114.694M, CM_UI 16/83 NEVER replies; last c012
  dispatch MessageParser f066e4a7 114.712M cur23.
  Groups 4-25 (DISKWIPE/SIM/MTC_PS_*/UI) never start;
  SIM/NET components not created, no BootApp/65/01.
- Stable-ish to 190M insn_limit, sent=5/5, m2d=16, no
  ASSERT, fb_writes=115200 fb_nonff=0, fb_final all
  0xff, hw_reset watchdog 165.831M (also seen 168.867M
  in D2M mode1 run; baseline >160M unknown).
Percent: 65 -> ~70 (justified: NORMAL mode applied,
UI_PLATFORM group created incl UIStartupCtrlSrv — boot
stage actually advanced). Not higher: stuck group3
CM_UI cmd82, SIM/NET groups unreached, FB white, no
BootApp/UI/APK claim. Next blocker, exact: why
MessageParser c012 f066e4a7 (or a later CM_UI c012 in
group3 list) never completes cmd82/83 — trace task23
after 114.712M (sig_recv wait / ISI send awaiting REACT
reply / subscription event), one variable. Parallel
root-cause path: decode f049b67c record source so
f0474f0c returns 0/0xa/0xb and target=1 from boot.

## 2026-12-19 — group3 CM_UI cmd82 stall was a harness sentinel bug; fixed, groups 3/4 complete, group5 SIM starting (no UI/APK)

### Reproduction + new hooks
Unified env (2026-12-19 section 1) + `MTCCTRL/MTCSERV/GSS/UI_TRACE=1
MODE_REQ_AT=112000000 MODE_REQ_MODE=1`, 130M, log
`/tmp/rm561_ui23_130.log`. New env-gated `UI23_TRACE=1`
(`UI23_FROM`, default 113500000) in idle_trace.py, defaults
unchanged: task23 sig_recv entry + loop return sites
(f063fd78/fd84/fd90/fd96/fd9e/fda6/fdaa/fdb6), sig_send/send2
(owner or cur 23), disp_isi/local/sig cur23, resolve f04e8f24
cur23 (desc name/msgid), isi/res/resource sends + timer arms
cur23, CM reply mapper f063fdf0 (msgid 0x114->81, 0x11e->83,
0x122->82), MessageParser c012 f066e4a6 entry, exit f066e53c,
every callee return site, poll f066e53e.
Reproduced exactly: MODE_REQ 113.666M, group3 UI_PLATFORM
cmd80, 11/81 + 16/81, grp_start cmd82 114.682M, 11/83
114.694M, MessageParser c012 entry 114.712517M cur23
(self d80d7cfc), 16/83 never, fb white.

### Root cause: MODE_REQ sentinel f044bad4 is a real code address
MessageParser c012 does not wait on anything: e464 returns
114.784389M (r0=0xfa000f), f040116c returns r4=1 at
114.784397M, next call is `bl f044bad0` (f066e4ba) — a trivial
getter `ldr r0,[lit]; ldrb r0,[r0]; bx lr` whose `bx lr` is at
**f044bad4, the MODE_REQ sentinel address**. a408 yields to
task52 on its send, so a408 had not returned when task23
executed bad4 at 114.784400M; the sentinel mistook it for the
a408 return, restored the saved idle-task68 registers
(sp d8d19a30) and set PC=f044be9a, destroying task23
mid-c012. Hence no mp_ret_bad0, no 16/83, groups 4+ never
started, watchdog reset in the 190M run. The stall was
harness-inflicted, not firmware, DSP, REACT, or subscription.

### Fix + rerun (one variable, same env, 130M, /tmp/rm561_ui23b_130.log)
Sentinel now restores only in idle context (cur task byte
[0xd80abe90+3]==68 and SP==saved SP); other bad4 executions
log `MODE_REQ sentinel spurious ... ignored`. Result:
- Spurious hits ignored 114.784400M (cur23, lr f066e4bf) and
  115.109149M (cur23, lr f0657987). Genuine a408 return still
  not observed by 130M (idle context not resumed; armed flag
  remains set — watch this on longer runs).
- MessageParser c012 completes: bad0 r0=8, 8fd8a/b/c/d/e,
  650bb4, b1b0, 659036, 683130 all return, mp_exit
  115.192171M r0=0. Task23 keeps dispatching (24 sig_recv/
  disp_isi loop iterations, 1850 resolve cur23 in window).
- **16/83 replies 120.908824M**; grp_send cmd84 group3
  120.910044M. Group4 DISKWIPE create 120.913M, cmd82 start
  123.179M, 16/83 123.187M, cmd84 123.189M.
- Group5 SIM create 123.190M; cmd80 replies 01/02/08/1c/16/0f
  (81) by 127.895M; grp_start cmd82 127.897M; 83 replies
  01/02/08/1c/16 by 128.170M; **0f/83 still outstanding at
  the 130M cutoff** (may be slow c012 work, not yet a stall).
- stop=insn_limit 130M pc=f02e3142, sent=5/5, m2d=16, no
  ASSERT/hw_reset. fb_writes=422400 (was 115200), fb_final
  230400 B all 0x00 (black fill, was all 0xff white;
  fb_nonff=0 because the hook excludes 0), extra lcd_seq
  arg 0xc7 at 128.682M. No BootApp/65/01, no UI drawn, no
  APK claim. Percent: real stage advance (groups 3+4 done,
  SIM group starting) — parent to re-rate from 70.

### Next experiment
Same env + fixed sentinel, extend to ~170-190M: does 0f/83
reply, do groups 6+ (MTC_PS_*/UI) start, does the genuine
MODE_REQ return ever fire, watchdog behaviour past 165M,
FB contents beyond black fill. If 0f/83 stalls, trace its
owning task the same way (UI23-style hooks retargeted).
Parallel root-cause path unchanged: f049b67c record source
so target=1 from boot without the harness a408 call.

## 2026-12-19 — MODE_REQ 190M: stall is group5 CM_CAMERA 0f/83 (I2C slave 0x10 probe), watchdog hw_reset(7) 155.5M (no UI/APK)

Run: unified env (2026-12-19 section 1) + `MTCCTRL/MTCSERV/GSS/
UI_TRACE=1 MODE_REQ_AT=112000000 MODE_REQ_MODE=1` to 190M,
log `/tmp/rm561_modereq190.log`. Reproduces the 130M fixed-
sentinel run exactly (MODE_REQ 113.666M, spurious sentinel
hits ignored 114.784M/115.109M cur23, group3 cmd84
120.910M, group4 cmd84 123.189M, group5 SIM cmd80
123.191M, cmd82 127.897M), then:
- Group5 83 replies: 01 (APDU) 127.907M, 02 (SIMSON)
  127.952M, 08 127.963M, 1c (CM_PND) 127.973M, 16 (CM_UI)
  128.170M. **0f/83 never replies**; no group5 cmd84, groups
  6+ (WIM/MTC_PS_*/NORMAL_UI/MTC_DEFAULT) never start, no
  BootApp/65/01 (only UI hit in whole run: ui_c004
  114.594M), no keypad IRQ.
- Genuine MODE_REQ return never fires by 190M (idle task68
  context with saved SP never resumes; armed flag stays set,
  no ill effect observed beyond that).
- Watchdog: `hw_reset_generate(7)` 155.548M (lr f044bd3b,
  MTC WD), halt loop pc=f029a25e to the 190M insn_limit.
  sent=5/5, m2d=16, no ASSERT/INTR. fb_writes=422400,
  fb_final 230400 B all 0x00 (black fill only, fb_nonff=0
  by hook definition), ui_state nonzero but static.

### Exact waiter: CM_CAMERA c012 -> camera HW probe, I2C slave 0x10
0f = CM_CAMERA (template f0ed4e60, main-obj 0x0f, obj 0x40,
task38). New env-gated `CAM_TRACE=1` in idle_trace.py
(defaults unchanged; task38 sig/disp/resolve/send hooks +
Camera Server c012 callee return sites), rerun same env
PRINT_FROM=127M to 140M, log `/tmp/rm561_cam140.log`:
- cmd80: c003/c004 127.891M, 0f/81 reply 127.895M.
- cmd82 lc_8100 cur38 128.182270M; Camera Server c012
  f02d0fac entry 128.182788M (self d80a81c0); callees
  f04e64c4, f04ef2f6(0x230), f04ec20c all return by
  128.188M; **f02d7de8 never returns** (cam_ret_7de8 /
  cam_exit / 0f/83 absent to 140M and 190M).
- Inside f02d7de8 chain: disp_local cur38 128.194893M
  (lr f02e032d, msg `2b010000...`), IRQ115 handler
  f0403433 registered 128.195501M (lr f02e2def), then I2C
  probe of slave 0x10: xfers #39-44 128.620-128.676M
  (TX2/RX2, TX2/RX1, TX2/RX1), each completing IRQ123
  status 0x10/0x8/0x8008 + 0x4 **except the last**: xfer#44
  RX len1 gets status 0x8008 at 128.681M and no final 0x4
  completion. No further task38 activity of any kind after
  128.195M (no sig_recv/disp/send/resolve cur38).
- I2C RX data in the harness model is the register file
  default 0 (boot.py `_ic['regs'].get(...,0)`), so the
  sensor-ID reads return 0; whether the stall is the
  missing final I2C completion event, a zero sensor ID
  rejection loop, or an IRQ115 (camera HW interrupt) that
  never fires is not yet separated. Next experiment, one
  variable each: (a) trace I2C TX/RX bytes + driver callback
  f0481674 for slave 0x10 and the f02d7de8 sub-callees
  f02d6724/f02e0332/f02e0908 return sites; (b) inject
  IRQ115 after xfer#44; (c) preset I2C regs for slave 0x10
  ID registers once the TX pointer bytes are known.
  Do not skip CM_CAMERA lifecycle blindly: group5 cmd82
  waits all entries, so any bypass must be a labelled
  harness experiment, not a boot claim.
Percent suggestion: 70 -> ~72 (groups 3+4 complete, SIM
group 5/6 entries incl. SIMSON/APDU c012 done via the real
group sequencer; capped because boot then stalls on camera
HW probe and watchdog-resets at 155.5M, FB black only, no
BootApp/UI/APK claim). Parallel root-cause path unchanged:
f049b67c product-profile record source so target=1 from
boot without harness a408.

## 2026-12-19 — Camera I2C trace (task A): stall is harness IRQ123 requeue deadlock, not zero sensor ID / IRQ115 (percent stays 72, no UI/APK)

New env-gated `CAM2_TRACE=1` (`CAM2_FROM`, default 127M) in
idle_trace.py, defaults unchanged: f02d7de8 sub-callee return
sites, f02e0908 dispatch, probe f0403468, read8 f0402958 /
read16 f0402b82, i2c_read f02e30c6 submit/spin/exit, driver
submit f0481078/f0481114, IRQ dispatch f0481808, FIFO
f0481512/f0481588, complete f0481674 + callback site
f048170a, client callback f02e308a case sites, I2C MMIO
PA/VA mem hooks. One run, unified env (2026-12-19 section 1)
+ `MTCCTRL/MTCSERV/GSS/UI_TRACE=1 CAM_TRACE=1 CAM2_TRACE=1
MODE_REQ_AT=112000000 MODE_REQ_MODE=1 PRINT_FROM=127000000`
to 140M, log `/tmp/rm561_camA_140.log`. Reproduces stall:
stop=insn_limit pc=f02e3142 (RX spin), fb_final 230400 B
all 0x00, no ret_0908/7de8_exit/0f/83.

### Chain + exact bytes (static + dynamic agree)
- f02d7de8 entry 128.188217M; f02d6724 (alloc/init) returns
  r0=0 128.194338M; f02e0332 (config loader) returns r0=8
  128.195332M; f02e0908 dispatch idx byte [d800c026]=0,
  table f0e4d1ac[0]=f0403469, probe entry 128.195398M.
  0908 tries only candidate 0: probe r0=0 = success, r0!=0
  logs and returns it; f02d7de8 ignores 0908's return value
  either way (next call f02d7db0). No rejection loop here.
- Probe f0403468 (SMIA: `cam_*_SMIA` strings): registers
  IRQ115 handler f0403432, delay 0x249f0, sets client state
  d80a88a4 = [done, err, 0x20, 0x21] (write/read slave
  bytes; >>1 = 0x10 both). ID reads, status byte [sp+0x14]=0:
  read16 reg 0x0000 -> [d80a884a] model, read8 reg 0x0002
  -> [d80a884c], read8 reg 0x0003 -> [d80a8848], then
  (not reached) read16 0x1008 -> [d80a877c], 0x100a ->
  [d80a877e]. read8/16 call i2c_read f02e30c6(reg,len,dest)
  only while status byte==0, set it 8 if i2c_read != 1,
  then overlay config entries [d80a876c+0x80] {reg16be,val8}.
- i2c_read: TX buf = [reg>>8, reg&0xff], retry <100 while
  err byte==1: submit_tx f0481078(1,1,slave0x10,len2,buf,
  cb f02e308b), on ret1 err=0, spin done==1 at f02e3108;
  then submit_rx f0481114(1,1,slave0x10,len,dest,cb), spin
  done==1 at f02e3142; return 1 iff err==0; len2 dest
  byte-swapped (sensor BE -> LE u16).
- Dynamic xfers #39-44: TX buf `0000` FIFO data-reg write
  0x0000, RX2 bytes 00 00 -> model [884a]=0x0000;
  TX `0002` FIFO write 0x0200, RX1 byte 00 -> [884c]=0;
  TX `0003` FIFO write 0x0300, RX1 (xfer#44, dest 8848)
  never completes. All RX bytes read back are 0 (harness
  reg-file default), sens struct d80a8848.. all zero.
- Driver: dispatch f0481808 table masks {0x10:f0481512
  TXfifo, 0x08:f0481588 RXfifo, 0x04:f0481674 complete,
  0x02:f0481756, 0x01:f04817e4, 0x20:f0481502}, snapshot
  status&0x603f, W1C mask after each handler (0x8000 has
  no entry; harness 0x8008 = RX-len1 FIFO flag + 0x08).
  Complete f0481674: chan d80bb540, chan+0x20 bit10 set
  and [chan+0x3c]==0 -> callback [chan+0x10]=f02e308b at
  f048170a with (r0=2 TX / 1 RX, r1=0x10 slave, r2=0);
  callback success path cb_setdone f02e30b8 only:
  i2cst 00002021 -> 01002021. Counts to stall:
  irq_dispatch x10, fifo_rx x2, complete x5, callback x5
  (TX x3, RX x2), all correct. Xfer#44 gets none of these.

### Exact stall: status ORed before IRQ injection, requeue gated by that status
Xfer#44 RX submit ret1 128.676302M, spin f02e3142.
`[128681288] I2C IRQ123 status=0x8008` printed, but **no
IRQ inject line at that approx and no irq_dispatch/
fifo_rx/complete/callback after it** (next inject
128682907M is another IRQ; spin pc f02e3142 still at
140M). In boot.py block hook the event is popped and
`status |= 0x8008` before the CPSR check; no inject line
proves CPSR I-bit was set at delivery, so the event is
reinserted at queue head with due+2000 — but redelivery
is gated by `not (I2C_IMPORTED and status)`, and status
is now 0x8008, clearable only by the driver W1C that
never runs because IRQ123 was never injected. Queue
[0x8008, 0x04] is permanently gated; final 0x04 is
never reached (a bypass keyed on queue head==0x04 alone
cannot fire: head is the requeued 0x8008). This is a
harness delivery race (I-bit set at the 5000-insn due
point, coincident with lcd/other IRQ activity), not
firmware, sensor, or IRQ115: earlier identical RX-len1
xfer#42 completed because I-bit was clear at delivery.

### Zero-ID expectation (for the follow-up preset experiment)
Classify f040302c pairs (reg3 byte [8848], model u16
[884a]): (9, 0x5b1f) [stop-path check uses 0x5a1f],
(1, 0x02f2), (1, 0x022e), (0x0c, 0x2134); delay pairs
elsewhere (6, 0x1500), (0x0a, 0x0210). With ID 0/0/0,
302c matches nothing, logs, returns status 0; probe
then does config lookup f02e0492 / type [876c+0x70] in
{0xa,0x14,0x1e} / [876c+0xc]==1 checks and bounded
polls (read8 0xc0==1?, 0xc1 count, read16 0xc2+2i vs
0x0808, write/poll reg 0x0100), returning status byte
[sp+0x14]. Zero ID is not itself a spin/rejection at
probe/0908/7de8 level; whether probe returns 0 or 8
with zero ID is only observable once completion works.
Next experiment, one variable: fix/pend IRQ123 delivery
in boot.py (do not pop/OR status until injectable, or
exempt the requeued event from the status gate, cf.
TIMER_PENDING) and rerun same env — expect fifo_rx +
complete + callback for xfer#44, reads 0x1008/0x100a,
probe/0908/7de8 returns, possibly 0f/83 + group6+.
Only if probe then fails on zero ID, preset slave 0x10
regs {0x0000:model BE, 0x0002:rev, 0x0003:mfr} from a
pair above as a separate labelled variable.
Percent: stays 72 (root cause exact and harness-side,
but boot stage unchanged in this run: FB black, group5
stuck, no BootApp/UI/APK claim).

## 2026-12-19 — f0474f0c decoded: NOT product-profile/PPM, it is the power-on SELFTEST table; UEM loopback + CBUS ID model returns 0xa, target=1 from boot, NORMAL groups start without a408 (no UI/APK)

### Record source (static)
f0474f0c -> f0476752 (type-1) / f0474f14 -> f04767a2 (type-4,
called from MTC task entry f044b79e; no type-4 records exist).
f049b578 = init-once: state S=d80bb434, if S[0x1b]==0 memset
gate/result bytes S+0x60..+0x74 to 3, S[0x75]=4 sentinel.
f049b67c(buf,&gateptr,idx): idx>=0x15 returns 0; else copies
16B record from ROM table **f0ed6594** (21 records, right
before "Selftest server (c) NMP" string f0ed6700) and returns
gateptr=S+0x60+idx; name word replaced by *(f0ed66e8) if 0.
Record = {fn|1, name_ptr, b8, b9, id=b10, type=b11,
sev=b12 (0xa/0xc), pad}. Full table: 0 ST_EAR_DATA_LOOP_TEST
id3 t1 sev c; 1 ST_SIM_CLK_LOOP_TEST id0c t1 c; 2
ST_SIM_IO_CTRL_LOOP_TEST id0d t1 c; 3 ST_SLEEP_X_LOOP_TEST
id0f t1 c; 4 ST_UEM_CBUS_IF_TEST id2e t1 c; 5
ST_KEYBOARD_STUCK_TEST t2 a; 6 ST_CAMERA_IF_TEST t0 a; 7
ST_BACKUP_BATT_TEST t0 a; 8 ST_LCD_TEST t2 a; 9
ST_LPRF_IF_TEST t0 a; 10 ST_LPRF_AUDIO_LINES_TEST t0 a; 11
ST_CURRENT_CONS_TEST t2 a; 12 ST_RADIO_TEST t0 a; 13
ST_BACKLIGHT_TEST id45 t1 a; 14 ST_SIM_LOCK_TEST t2 c; 15
ST_SECURITY_TEST t2 c; 16 ST_BT_WAKEUP_TEST t0 a; 17
ST_HOOKINT_TEST t0 a; 18 ST_TAHVOINT_TEST id58 t1 a; 19
ST_BTEMP_TEST t0 a; 20 ST_IIC_TEST t0 a.
Loop: for each record with type==1, f04758a6 runs the test
fn(gateptr) (gate preset 3; fn writes result: 0 pass, 1 fail,
4 skip, 5/6 other-fail, 0xd disabled in some wrappers), then
f047689c combine(acc,sev,gateptr): gate in {0,3,4,0xd} ->
acc unchanged, else acc=max(acc,sev). So result 0xc iff any
sev-c type-1 test fails; 0xa iff only sev-a type-1 fail;
0 iff all pass/skip. No PPM/product-profile/PMM data is read
anywhere in this path — the earlier "product-profile"
framing was wrong. f049b748/f049b6b6 are the selftest-server
ISI config/iterator (S+0xa/+0xb/+0x14/+0x19/+0x38/+0x3c);
they do not gate the startup type-1 run.

### Which records yield 0xc in the harness (dynamic)
New env-gated PROF_TRACE=1 in idle_trace.py (defaults
unchanged; hooks b578/b67c/6752/58a6/689c/test call+ret/
loop f04796e6/gate-byte + GPIO/CBUS mem writes). Unified env
to 30M, log /tmp/rm561_profC_30.log: prof_4f0c 8.817M, all
five sev-c type-1 tests FAIL: EAR gate6, SIM_CLK gate6,
SIM_IO gate6, SLEEP_X gate1, UEM_CBUS gate1; BACKLIGHT
(sev a) gate0 pass; TAHVOINT (sev a) gate1 after ~693k-insn
IRQ-flag timeout (8.856M->9.549M). Combine acc=0xc from the
first record on. Any one of the five alone forces mode8.

### Correct HW input per failing test (static)
- EAR/SIM_CLK/SIM_IO/SLEEP_X: GPIO loopback helper
  f04796e6(out_idx,in_idx): drive out bit in VA ffd31cd4
  (pin table f0ed6770: out1=0x8000,out2=0x10000,out4=
  0x20000,out8=0x100000), delay, in bit in ffd31dc8
  (in0=0x10000,in3=0x20000,in7=0x40000) must be SET, undrive
  via ffd31cd8, in bit must clear. Conduction is through
  UEM/RETU CBUS pinmux (f02a7994 = CBUS dev1 bit-write,
  reg=pin>>16): EAR gated by dev1 reg0x19&0x2000 (second
  phase clears it and must NOT conduct), SIM/SLEEP by dev1
  reg0x0e&0x2000 (SIM second phase clears it / writes
  ffd31cd8=0xe0040000 and must not conduct). In the harness
  ffd31dc8 is plain zero memory and never follows the drive,
  so first loop returns 0 -> helper 2 -> gate6 (SLEEP also
  ORs CBUS dev2 reg2&0x80, currently 0, and ASIC-id check:
  byte12 in {0xb,0xd} would skip with gate4).
- UEM_CBUS f0479b4a: CBUS ID check f03d2bba(dev,reg0,15):
  dev1 reg0 &0xf00 must ==0x200 and dev2 reg0 &0x1f00 must
  ==0x300 (ASIC byte0=0x0a; ==0xb00 if byte0==0xc). Harness
  presets (1,0)=(2,0)=0x600 fail both. (Changing the boot.py
  presets globally was NOT done — other consumers unknown.)
- TAHVOINT: waits IRQ-set flag byte, sev-a only; may fail.

### Labelled experiment PROF_FIX=1: result 0xa, NORMAL from boot
Env-gated PROF_FIX=1 (inside PROF_TRACE block, defaults
off): tracks CBUS dev1 pinmux writes + GPIO cd4 drive
(newly-set bits; cd8 undrives), drives dc8 in-bits per the
mapping/gating above, and overrides CBUS ID reads
(1,0)=0x200/(2,0)=0x300. This is a harness HW model, not
firmware data. 12M log /tmp/rm561_profC_fix12b.log: all five
sev-c tests gate0, BACKLIGHT gate0, TAHVOINT gate1 ->
combine acc=0xa. Unified env + MTCCTRL/PROF_TRACE/PROF_FIX,
NO MODE_REQ/a408, 135M, log /tmp/rm561_profC_fix135.log:
profile_result_ba3a r0=0xa 9.532M, mode_final r1=1 NORMAL;
MTC_CTRL bea8_apply mode1 103.130M with desired=1 from boot
(no mode8, no re-assert), groups 0/1/2/3/4 create+start+
cmd84 in order (group3 UI_PLATFORM cmd84 122.313M, group4
124.690M), group5 SIM cmd80 124.693M, cmd82 129.285M, still
waiting 0f/83 at the 135M cutoff (same CM_CAMERA stall as
the MODE_REQ path, other agents on that). sent=5/5, m2d=16,
no ASSERT/hw_reset/INTR, fb_final 230400 B all 0x00 black
fill, ui_state nonzero, mtc_state +3/+4=1/1. No
BootApp/UI/APK claim.
Percent suggestion: 72 -> ~73 (root cause closed and the
harness a408 dependency removed — NORMAL now starts from
boot under a labelled HW model; capped because boot stage
is unchanged: group5 camera stall, FB black only). Next:
adopt PROF_FIX model into boot.py CBUS/GPIO defaults only
after checking CBUS ID preset consumers; TAHVOINT IRQ for
result 0; camera group5 remains the blocker.

## 2026-12-19 — CM_CAMERA stall root cause = I2C redelivery gate deadlock (harness); IRQ115 alone no, force-done slave 0x10 unblocks groups 5-15, INTR3 in group17 (no UI/APK)

Env all runs: unified (2026-12-19 section 1) +
`MTCCTRL/MTCSERV/GSS/UI_TRACE=1 CAM_TRACE=1
MODE_REQ_AT=112000000 MODE_REQ_MODE=1 PRINT_FROM=127000000
HIST_FROM=999999999 MMIO_FROM=999999999`. Baseline 145M
`/tmp/rm561_camB_base145.log` reproduced exactly: xfer#44 RX
slave 0x10 len1 128.676286M, status 0x8008 128.681288M, no
0x04, no 0f/83, fb_final all 0x00, stop insn_limit pc
f02e3142.

### (1) IRQ115 inject after xfer#44: handler runs, no unblock
One variable `IRQ_INJECT=115@128700000`, 145M,
`/tmp/rm561_camB_irq115_145.log`: inject 128.700002M, handler
f0403432 entered 128.700054M (cur49), sig_send sig 0xc0
owner38 128.700839M — but no cam_ret_7de8/cam_exit, no 0f/83,
no group5 cmd84, groups 6+ never start, fb all 0x00,
insn_limit 145M pc f02e3142. IRQ115 is not the missing event
(single injection at this point; task38 stays blocked).

### Root cause of missing 0x04 (from baseline log timing)
Timer IRQ inject 128.679810M (tmr36 handler 128.679871M);
xfer#44's 0x8008 came due 128.681288M while CPSR I-bit was
set. boot.py popped it, ORed status=0x8008, printed IRQ123,
then the I-bit path requeued it — after which the
I2C_IMPORTED gate (deliver only if status==0) deadlocked its
redelivery: driver never saw/cleared 0x8008, so the queued
final 0x04 never delivered. Contrast xfer#42 RX len1
128.658960M: 0x8008 injected immediately, 0x04 followed
128.663961M. This is a harness I2C model bug (any slave can
hit it when an event comes due in IRQ context), not camera
HW, sensor-ID (RX bytes are 0), or IRQ115.

### (2) Force completion, slave 0x10 only: unblocks
New env-gated `I2C_SLAVE10_FORCE_DONE=1` in boot.py (default
off): bypasses the status gate for slave 0x10 events only.
First version (bypass only queue-head 0x04) changed nothing
(145M `/tmp/rm561_camB_forcedone145.log`, identical stall) —
confirming the blocked head was the requeued 0x8008, not
0x04. Widened to any slave-0x10 head + `I2C_TRACE_BYTES=1`
(txbytes/rx_ptr/queue in xfer print, default off), 175M
`/tmp/rm561_camB_forcedone175.log`:
- xfer#44 completes; probe continues xfers #45-58 (TX/RX
  pairs, rx_ptr 0x10/0x00), cam_ret_7de8 129.307447M r0=0,
  cam_exit 129.309082M, **0f/83 reply 129.309996M**,
  group5 SIM cmd84 129.311254M.
- Groups then complete in order (cmd80/82/84): 6 WIM
  cmd84 129.981M, 7 MTC_PS_WLAN 129.985M, 8 MTC_PS_BASIC
  130.323M, 9 MTC_PS_STACK 130.438M, 10 MTC_PS_SOCKET
  130.917M, 11 MTC_PS_CN 131.919M (CM_CAMERA c013/c010
  131.405M), 12 MTC_PS_CSD 132.066M, 13 MTC_PS_CONTROL
  132.262M, 14 POWER_UI 132.381M, 15 ENERGY 132.506M.
  Group17 BASIC_SERVERS_TEST cmd80 132.509M, cmd82
  134.198M, no cmd84 by fault.
- **INTR3 139.154561M pc ffc01000 lr f04ed383 sp d8ced0f8**
  (same pc/lr as the old imported-trajectory INTR3; last
  activity service-registry ISI sends ~138.3M, lcd_seq arg
  0xc6 139.073M). sent=5/5, m2d=16, fb_writes=422400,
  fb_final 230400 B all 0x00 black, ui_state nonzero, only
  UI hit still ui_c004 114.594M, no BootApp/65/01, no
  keypad IRQ, no UI/APK claim. Groups 19-25
  (NORMAL_ENTRY/SECURITY/NORMAL_UI/MTC_DEFAULT) unreached.
Percent suggestion: 72 -> ~75 (camera blocker closed as
harness model bug, SIM+modem+PS+POWER_UI+ENERGY groups
complete via real sequencer; capped by INTR3 in group17,
FB black only, no BootApp/UI). Parent to combine with the
profile-fix 73 suggestion above. Next: (a) proper general
I2C fix — redeliver an event whose status bits are already
set instead of gate-deadlocking (all slaves, not just 0x10
env bypass), re-verify; (b) INTR3 at 139.155M in group17
cmd82 window (stale-context/timer candidate, lr f04ed383);
(c) combined PROF_FIX + I2C fix run, no MODE_REQ.

## 2026-12-19 — I2C_PEND general fix replaces slave10 bypass; INTR3 gone, group17 complete + group19 start (MODE_REQ); combined PROF_FIX+I2C_PEND stalls group5 CM_UI/task23 (no UI/APK)

### (1) Proper general I2C redelivery fix: I2C_PEND=1 (boot.py, default off)
Env-gated `I2C_PEND=1` in rm561-research/boot.py block hook,
defaults unchanged: while CPSR I-bit is set, the due I2C event
is pended — queue/status/due untouched, nothing popped, no
status bits ORed — and pop+OR+IRQ123 inject happen in the same
block once I-bit clears (cf. TIMER_PENDING). One `I2C PEND`
log line per pended event. Defensive rollback in the old
requeue branch: if ever reached under I2C_PEND, the requeued
event's bits are cleared from status so the I2C_IMPORTED
status==0 gate cannot deadlock redelivery. This is general
(all slaves), unlike I2C_SLAVE10_FORCE_DONE gate bypass.
Also env-gated `INTR3_TRACE=1` (`INTR3_FROM`, default 130M)
in idle_trace.py, defaults unchanged: ring of scheduler
f04ed04e entry / exit pop f04ed382 / signal blx f04ed36c /
sig_send/timer/resource/sig_recv, lc_cmd82 f04e8100 +
lc_reply f04e6d04 prints, first wild-PC fetch in
ffb00000-ffc0ffff dumps the ring.

Verify run (unified env 2026-12-19 section 1 +
MTCCTRL/MTCSERV/GSS/UI_TRACE/CAM_TRACE=1
MODE_REQ_AT=112000000 MODE_REQ_MODE=1 I2C_PEND=1
INTR3_TRACE=1 INTR3_FROM=124000000 PRINT_FROM=127000000,
NO I2C_SLAVE10_FORCE_DONE, 175M,
/tmp/rm561_combined_pend_verify175.log):
- Exactly one pend, at the known deadlock point:
  `[128681288] I2C PEND IRQ123 event=0x8008 slave=0x10 len=1
  status=0x0 queue=['0x8008','0x4'] pends=1`, delivered
  128681736 (448 insns later, when I-bit cleared; the force
  bypass could only redeliver at requeue due+2000), final
  0x04 at 128686742. Camera completes, 0f/83 129310260,
  group5 SIM cmd84 129311524.
- Groups complete in order 0-15 (cmd84: 6 WIM 129976819,
  7 WLAN 129980699, 8 BASIC 130313218, 9 STACK 130428058,
  10 SOCKET 130907504, 11 CN 131909397, 12 CSD 132056069,
  13 CONTROL 132251984, 14 POWER_UI 132370672,
  15 ENERGY 132496362), **group17 BASIC_SERVERS_TEST
  cmd82 134187380, cmd84 140406224 — complete**, group19
  NORMAL_ENTRY create 140408902, cmd82 142401827.
  **No INTR3** (force-bypass run faulted 139.155M in group17
  cmd82 window). Groups 20-25 unreached.
- Group19 stall: cmd82 entries obj08/83 reply 142407001,
  CM_UI 16 cmd82 142412072 (count1 obj0xf0) -> demo_mode_appl
  c012 142412999, creates CM_UI obj0x65 142435701, ISI
  15/16 + SIM res09/c0 sends, msg_srv_startup_dlgApplication
  c003/c004 — but **16/83 never replies**, no group19 cmd84.
  No BootApp/BOOTSTARTUP creation, zero 0x6501 dispatches,
  only ui_c004 114593854. hw_reset_generate(9) 165842271
  (lr f04537df, r1=0x12b), halt pc f029a25e to 175M
  insn_limit. sent=5/5, m2d=16, mtc_state +3/+4=1/1,
  fb_writes=422400, fb_final 230400 B all 0x00 black,
  ui_state nonzero static. No UI/APK claim.

### INTR3 immediate cause (static + absence under I2C_PEND)
lr f04ed383 is scheduler f04ed04e's exit `pop {r1-r7,pc}`
at f04ed382 (+1 Thumb), so the faulting pc ffc01000 was a
popped saved-context PC, not a call target. In the prior
force-bypass log the timer IRQ-inject PCs before the fault
march through peripheral VA (ffb49400 138.714M, ffb91800,
ffbd9c00, ffbe5c00) — a wild context executing zero Thumb
NOPs until the no-access ffc01000 prefetch abort (INTR3).
Under I2C_PEND (delivery ~1.5k insns earlier at xfer#44,
downstream timing shifted) there is no INTR3, no
INTR3_TRACE wild-PC/sched_pop-WILD/sched_blx-WILD hit, and
group17 completes: INTR3 was a timing-sensitive
stale/wild-context artifact of the bypass delivery timing,
not deterministic group17 logic. Exact context corruption
in the force trajectory remains unisolated; do not chase it
unless it recurs under I2C_PEND (hooks now in place).

### (2) Combined run: PROF_FIX + I2C_PEND, no MODE_REQ, no slave10 force
Unified env + MTCCTRL/MTCSERV/GSS/UI_TRACE/CAM_TRACE=1
PROF_TRACE=1 PROF_FIX=1 (PROF_FIX is nested in PROF_TRACE)
I2C_PEND=1 INTR3_TRACE=1 INTR3_FROM=124000000
PRINT_FROM=127000000, NO MODE_REQ, NO
I2C_SLAVE10_FORCE_DONE, 175M,
/tmp/rm561_combined_prof_pend175.log:
- profile_result r0=0xa 9532051, mode_final r1=1 NORMAL,
  bea8_apply mode1 103130343 from boot (no a408). Groups
  0/1/2/3/4 complete (cmd84 106915546/107160220/
  112741960/122312793/124690494), group5 SIM create
  124692004, cmd82 129285470.
- Camera I2C completes cleanly with **zero I2C PENDs** on
  this trajectory (xfer#44 0x8008 130028803, 0x04
  130033804, xfers to #58, cam_exit 130630666, 0f/83
  lc_reply 130631574). Other group5 83s: 01 129295399,
  02 129339604, 08 129345470, 1c 129355657.
- **Stall: CM_UI 16 cmd82 is never delivered** (no
  lc_cmd82 cur23 in group5 window; verify run delivered it
  128167479, msg count2 objs 42/66, 16/83 128169526), so
  no group5 cmd84, groups 6+ never start. Task23
  MessageParser last sig_recv 129215132, LoopingPanel
  1a1a dispatch 129215917, sig_timer 0x8b 129216459, then
  no cur23 activity at all to 175M (final task23 entry
  words nonzero queue ptrs d80ae71c/d80ac41c, unlike verify
  run's 0/ffffffff). Exact task23 block (LoopingPanel 1a1a
  handler wait vs lost wakeup) not yet separated.
- No INTR3, no BootApp, zero 0x6501, only ui_c004
  113618334. hw_reset_generate(9) 173180950 (same
  lr f04537df/r1=0x12b as verify), halt pc f029a25e,
  insn_limit 175M, sent=5/5, m2d=16, mtc_state +3/+4=1/1,
  fb_writes=426764 fb_nonff=2802 transient but fb_final
  230400 B all 0x00 black, ui_state nonzero static.
  No UI/APK claim.
Percent suggestion: 75 -> ~76 overall, parent to re-rate.
Justified: general I2C fix proven (replaces bypass, INTR3
gone, group17 complete + group19 NORMAL_ENTRY/demo_mode
reached on MODE_REQ trajectory). Capped hard: the clean
combined PROF_FIX+I2C_PEND trajectory stalls earlier, at
group5 CM_UI/task23, so groups 6-19 are NOT yet proven
without MODE_REQ; FB black only, hw_reset(9), no
BootApp/65/01/UI/APK. Next: (a) trace task23 after
LoopingPanel 1a1a 129.216M in combined env (sig_recv
wait set, timer 0x8b expiry/delivery, queued CM_UI cmd82
msg in task23 queue) — one variable vs verify trajectory;
(b) group19 demo_mode_appl c012 waiter (obj0xf0, what
event completes 16/83) on MODE_REQ trajectory;
(c) hw_reset(9) lr f04537df cause in both trajectories.

## 2026-12-19 — task23 = LCD sem 0x8d self-deadlock (clean run past group5-13 with env-gated recursive allowance, hw_reset22 group14); demo_mode waits SIM state; hw_reset(9) = DSP-alive watchdog, REACT_DA model (percent 76 -> ~77, no UI/APK)

All three traces merged env-gated into rm561-research/idle_trace.py
(defaults unchanged, py_compile clean): A_TRACE/A_FIX_LCDREC,
DEMO_TRACE/DEMO_SIM_RET (probe only), RST9_TRACE/REACT_DA.

### (A) Combined PROF_FIX+I2C_PEND group5 stall: task23 self-deadlock
LoopingPanel 1a1a handler f065d390 returns normally 129216004;
sig_timer 0x8b 129216459 is periodic re-arm, unrelated. Task23
already holds LCD semaphore 0x8d (reserve 129201874, sem_wait
f04efe7e via f0222d30/f021fc28, "LCD: Semaphore reserve/release"
f021fe84). Redraw mp_poll f066e53e 129227930 -> f066d9d6 r1=1 ->
Panel/LoopingPanel 6e22 x3 -> LCD op f0222a58 -> nested
sem_wait(0x8d) 129276797 count=0 owner=23=waiter: self-deadlock,
state3 sem-wait (setter f04efff0, wait list f04ecbd4). CM_UI 16
cmd82 IS sent/queued (grp_send 129285470, isi_send 129288481 objs
42/66, resource_send dest23 129288933) but task23 state3 != 4 so
no wake; msg sits undelivered. MODE_REQ contrast: redraw r1=0, no
Panel 6e22/nested reserve, task23 sig_recv state4, cmd82 delivered.
Why real HW avoids nested reserve (release timing/panel-dirty/LCD
recursion guard) is the open modelling question; nested reserve is
guest code.
Env-gated A_FIX_LCDREC=1 (sem_wait 0x8d, count0+owner==cur ->
count=1; fired 129276797 + 131256488): CM_UI cmd82 delivered
132097225, group5 cmd84 133170994, groups 6-13 complete, group14
POWER_UI cmd82 136388267, then hw_reset(0x16=22) 136390719
(cur52, lr f01eeb9b). Coordinator re-verify merged code, combined
env + A_TRACE/A_FIX_LCDREC/RST9_TRACE/REACT_DA=1, 150M,
/tmp/rm561_coord_comb_lcdrec_reactda150.log: identical insns,
fb_final 230400 B all 0x00 black, no BootApp/65/01. Logs
/tmp/rm561A_comb_*.log, patch merged from /tmp/rm561A_idle_trace.patch.

### (B) Group19 demo_mode_appl c012 waiter: SIM status poll (MODE_REQ)
Correction: obj0x65 MessagingServer is not the waiter (resolved
group17 cmd84 142377755). Demo desc f10301d0, c012 f092852a returns
0, HSM f1030188: B event-2 lifecycle pending f04e6d68(self,2);
C event3 gate = SIM-status query f0422104(0): ret1/3 -> G (B-exit
f04e6d68(self,0), instance 2->3, 16/83 reply); ret0 -> timer
f04ebf24(0x14) + 1a1a poll loop in C; ret2 -> D/E dialog path.
Dynamic: demo c012 142413032, mode1 reason8, query 142414530 -> 0,
poll ~every 208k insns, no c009/9089/D-G, no 16/83.
SIM query decode: byte [[d80aaabc struct+0x1c]+9]=4 and
struct+0x85=0 => return 0 every poll (byte4 returns 2 iff +0x85).
+0x85 setter only f0447c26 from SIM handlers f0433ebe/f0433f2e
(modem/SIM ISI indications to SIMSONServer task59 res09 obj44);
only SIMSON delivery 129964322 did not set it. Exact missing
indication (D2M SIM vs REACT gap vs internal event) not yet
identified — next blocker on this trajectory.
Labelled probe DEMO_SIM_RET=1 (force query ret1, NOT a fix):
16/83 142416091, group19 cmd84 142417921, group20 complete
164472620, group21 SECURITY cmd82 165148247 stalls, no hw_reset,
FB black, groups22-25 unreached. Log /tmp/rm561_B_demo175.log +
/tmp/rm561_B_demo_simret1_175.log.

### (C) hw_reset(9): DSP-alive resource-0xda watchdog, both trajectories
dist_loop f04537c0 = task50 MDI distributor; any signal to task50
is fatal (r1=0x12b is range bound, not an arg). Only task50 signal
0x10e: WD task53 kick handler f044c172, 8th counted kick ->
f04535ac arms sig0x10e 200 units (0.25s) + sends DSP poll ISI
media12/res0xda. Expected D2M 0xda -> isi_proc f0453676 ->
sig_send(0x10e) cancels timer. No reply -> expiry queues 0x10e to
task50 -> hw_reset(9). MODE_REQ arm 163782742/reset 165842271;
combined arm 171131666/reset 173180950; first poll each run, WD
phase timing, independent of both stalls (fixing stalls would not
avoid it; poll periodic ~8s). Harness gap: REACT never answers
MDI-direct 0xda poll. Env-gated REACT_DA=1 (queue proven initial
D2M 12007cda000400000000 100k after arm; nested in RST9_TRACE):
isi_da 171233272, sig_send cancels timer, no hw_reset past
173180950 to 182M, FB black, stall unchanged. Real DSP reply
model, not masking. Logs /tmp/rm561_rst9_*.log. Adopt REACT_DA in
long runs (ideally retrigger on M2D 0xda send).

Percent: 76 -> ~77. Justified: all three named blockers root-caused;
clean combined trajectory now proven past group5 through group13
(with labelled LCD recursive allowance, not yet proven-correct
modelling) and hw_reset(9) modelled. Capped hard: hw_reset(22) in
group14 clean / SIM indication missing group19 MODE_REQ (group21
stall behind it), FB black only, no BootApp/65/01/UI/APK.
Next: (a) hw_reset(22) cur52 lr f01eeb9b in group14 POWER_UI cmd82
window + whether LCDREC is correct model vs panel-dirty state;
(b) SIM indication driving f0433ebe/f0433f2e (+0x85) / state out
of 4; (c) group21 cmd82 stall behind demo probe.

## 2026-12-19 — hw_reset(22)=LCDREC double-post (depth model); SIM indication = res48/18; combined clean boot through group20, INTR3 group21 (percent 77 -> ~79, no UI/APK)

### (A) Group14 hw_reset(22): A_FIX_LCDREC side effect, not POWER_UI
f01eeb32 = OS fatal handler -> hw_reset(0x16) lr f01eeb9b, error -127.
Caller sem_post f04f0046: LCD sem 0x8d entry d80ae71c {count,max=1,owner}
binary; count>1+max1 -> fatal -127 f04f0132. Trace clean env +
A_FIX_LCDREC/GRP14_TRACE 137.5M /tmp/rm561_grp14_trace137.log
reproduced 136390719: each A_FIX count-bump inflates count; inner
posts free sem while outer hold outstanding; LCD update-complete IRQ
release 136390563 posts already-free sem 1->2 -> fatal. Not missing
DSP/ISI/I2C/GPIO reply; group14 cmd82 coincident timing.
Env-gated GRP14_FIX_LCDREC2=1 in idle_trace.py (use INSTEAD of
A_FIX_LCDREC; defaults unchanged): nested sem_wait(0x8d) count0/
owner==cur returns without count bump (depth++), matching owner
sem_post swallowed depth--, other-task post = real release. Caveat:
sem left count0/owner23 after final swallow; why real HW avoids
nested reserve still unproven (labelled model).

### (B) SIM indication: resource 0x48 msg 0x18, proven dynamically
Factory f0489038 key (res<<8)|msgid: 0x4818->f0433f10->handler
f0433ebe; 0x4816->f0433f2e; 0x4819->f0433f72 (SIMSON descriptor
4818/4816/4819). f0433ebe: unless state 0x0f, f0447c26 sets
ctx+0x85=1; buf[4]=05/06/0a -> state event3, 08->event6.
f0433f2e also sets +0x85. No res09/res48 M2D request observed:
unsolicited modem D2M indication harness was not sending. Res17/0b
ruled out dynamically (generic handler, no +0x85).
Labelled D2M 12007c4800084400001800000500 (res48 len8 recvobj44
msgid18 payload 00000500, buf[4]=05) injected MODE_REQ group19
142.5M, no DEMO_SIM_RET, /tmp/rm561_sim_48_18_g19_175.log:
factory 142504930, handler buf 001800000500, +0x85 00->01, state
04->03, demo sim_query ret0->1 142628943, 16/83 reply, c013/c010,
later INTR3 165488461 pc03070306 lr f0177485, FB black. Payload
proven sufficient, exact real-modem no-SIM payload semantics unproven.
Env-gated SIM_TRACE/SIM_INJECT_AT/SIM_INJECT_MSG in idle_trace.py.

### (C) Combined clean verification (coordinator)
Unified env + MTCCTRL/MTCSERV/GSS/UI/CAM_TRACE PROF_TRACE/PROF_FIX
I2C_PEND GRP14_TRACE/GRP14_FIX_LCDREC2 RST9_TRACE/REACT_DA SIM_TRACE
DEMO_TRACE SIM_INJECT_AT=146600000
SIM_INJECT_MSG=12007c4800084400001800000500, NO MODE_REQ, NO
A_FIX_LCDREC, 190M, /tmp/rm561_combined_grp14_sim_190.log:
zero hw_reset; groups 0-15,17 complete (14 POWER_UI cmd84
136459989, 15 ENERGY 136579503, 17 cmd84 144622720), group19
NORMAL_ENTRY cmd82 146540801, sim_query ret0 146553537, SIM_INJECT
146600003, ret1 146760958, 16/83, group19 cmd84 146767139,
group20 FLIGHT_CHECK cmd84 168665390, group21 SECURITY cmd82
169309707, then INTR3 169469715 pc=0x03070306 lr=f0177485 (same
pc/lr as MODE_REQ SIM run), fb_writes=580364 fb_nonff=2802 transient,
fb_final 230400 B all 0x00 black, sent=5/5 m2d=16. No BootApp/
65/01/UI/APK claim.
Percent 77 -> ~79: both named blockers closed, clean trajectory
(no MODE_REQ) proven through group20; capped by group21 INTR3,
FB black only, no BootApp/UI/APK. Next: group21 SECURITY INTR3
pc03070306/lr f0177485 (wild context vs security HW/ISI wait);
earlier/real-timing SIM 48/16+48/18 sequence; LCD nested-reserve
real-HW modelling.

## Group21 SECURITY INTR3 root-caused: keypad GPIO idle (2026-12-19)

INTR3 pc=0x03070306 lr=f0177485 is NOT security HW/ISI and NOT a
wild scheduler context. It is a guest stack-buffer overflow in
ST_KEYBOARD_STUCK_TEST caused by unmodelled keypad column inputs.

Chain (static + dynamic, SEC21_TRACE=1, /tmp/rm561_sec21_trace172.log):
group21 cmd82 169309605 -> startupApplication c012 -> selftest
server obj0x37 -> prof_init r1=84/81 -> prof_get idx0-5 -> first
type-2 test idx5 ST_KEYBOARD_STUCK_TEST fn f0476aff (table
f0ed6594) -> f01773ba(0) -> f0177744 stuck_check ->
f0177454(sp) scan_read. f0177454 writes (index,3) pairs for every
key-state byte ==3 in d803c60a[20] into caller buffer BEFORE its
count>3 check (returns 0xfe only after writing). Caller buffer is
the saved-reg area push{r2,r3,r4,lr}: pairs 6-7 overwrite saved LR
with bytes 06 03 07 03 = 0x03070306; pop{...,pc} -> prefetch
abort INTR3 169469715, lr f0177485 = return after bl f02a95b6
inside f0177454. Dynamic: scan_read_ret r4=0x14 (20 stuck),
spmem pairs 00 03 01 03 ... 06 03 07 03.

Why 20 stuck: matrix scan f0177492 (106768339, cur41) drives rows
pins 0x20-0x24, reads cols pins 0x27-0x2a via f02a7c58 ->
f02a7c14 reading GPIO input bank VA ffd31d88 / PA 0x20031d88,
bits 7-10; bit clear = pressed (state3), bit set = released
(state2). Harness PA 0x20031d88 is plain zero RAM, so all cols
read low, all 20 keys "pressed". Earlier scan_read 114183353
with a larger buffer survived count 0x14, proving the array was
already all-03 long before group21.

Model (labelled, env-gated, defaults unchanged): SEC21_TRACE=1
SEC21_KBD_IDLE=1 in idle_trace.py sets bits 7-10 (0x780) in PA
0x20031d88 before matrix_scan and before kbd_query = keypad
columns idle high / no key pressed. Unproven: exact electrical
behaviour of other pins/consumers of bank ffd31d88 (only bits
7-10 touched, other consumers not fully audited); real row-drive
coupling not modelled (columns constant high).

Verification (combined clean env as in (C) + SEC21_TRACE=1
SEC21_KBD_IDLE=1, 230M, /tmp/rm561_sec21_kbdidle230.log):
KBD_IDLE 106768339 d88 0x0->0x780; key array after scan 02x20;
scan_read_ret 114183567 r4=0; groups 0-15,17,19,20 cmd84
complete (no regression; small timing shifts from 106M key path);
group21 cmd82 169309605; keyboard test gate 3->0 pass 169469562,
test_ret 169469568; type-2 selftests complete idx5-15:
KEYBOARD gate0, LCD gate1, CURRENT_CONS gate1, SIM_LOCK gate0,
SECURITY gate1 (sev12, combine acc=0xc); all group21 c012
dispatched incl EditorApp/swvers/ihf_gsm/ack_alarm/Dial/
InCall/sec_query 169959475/sec_core 169968489. Zero INTR.
Next blocker: hw_reset(12) 172674309 cur41 lr f0b7c3eb
(f0b7c3be deliberate reset path, blx f0bd77f8 r0=0xc;
hw_reset_generate(12) OSLOG 172674337), halt loop pc f029a25e
to insn_limit 229999999. Group21 cmd84 / 16/83 reply NOT reached.
sent=5/5 m2d=16 fb_writes=668463 fb_nonff=2802 transient,
fb_final 230400 B all 0x00 black. No BootApp/UI/APK claim.

Percent 79 -> ~80: INTR3 closed with principled GPIO model,
group21 c012 list fully dispatched; capped by hw_reset(12)
before group21 completion, SECURITY/LCD/CURRENT selftest gate1
failures, FB black only, no BootApp/UI/APK. Next: root-cause
hw_reset(12) caller chain (likely sev12 SECURITY gate1 /
SELFTEST_FAIL mode8 path, unproven) and ST_SECURITY_TEST ISI
response (res08 req 06 1b 00 09, pass needs resp byte1=0x1c
byte2=1; current REACT generic reply gives gate1), LCD/CURRENT
gate1, then group21 83 reply / cmd84.

### Dynamic timing-variation audit (group21 INTR3, independent re-run)
Baseline combined env (C) + SEC21_TRACE/INTR3_TRACE
(INTR3_FROM/MMIO_FROM/PRINT_FROM=168M), 175M,
/tmp/rm561_dyn_base175.log: exact reproduction, INTR3
169469715 pc=0x03070306 lr=f0177485 sp=d8d053e0, group21
cmd82 169309707 (fault = cmd82+160008), cur42,
ST_KEYBOARD_STUCK_TEST, scan_read_ret r4=0x14, d88=0,
fb_writes=580364, fb_final all 0x00. Last MMIO >=168M is
timer bank 0x20040128/168/490/494 (last 169468549) + IRQ
ack/doorbell 169462877-968; no keypad GPIO MMIO in window
(d88 read is via VA ffd31d88 plain RAM, outside MMIO hook
range) — consistent with unmodelled-input root cause, not
a late ISI/MMIO waiter. Last ISI: res0xe6 req/reply
169462826-169465891, then sig_timer 0xdb 169468429,
prof_init/run_test 169469051-442, fault.
Variations (lean trace set: MTCCTRL/PROF/RST9/SEC21/
INTR3 only, same guest env otherwise):
- SIM_INJECT_AT=160000000 (late, /tmp/rm561_dyn_simlate.log,
  190M): fault moves with group21 — cmd82 182649454,
  INTR3 182809492 (cmd82+160038), same pc/lr/sp,
  fb_writes=580364 identical. Fault is anchored to
  group21/selftest execution, not absolute insn time.
- SIM_INJECT_AT=130000000 (early, /tmp/rm561_dyn_simearly.log,
  180M): group19 cmd82 146586343, no cmd84 to insn_limit
  180M pc=f044b71c, no INTR3 — indication consumed before
  demo query window; SIM timing window is load-bearing,
  earlier is not better. Group21 unreached.
- REACT_DELAY=10000 (/tmp/rm561_dyn_react10k.log): breaks
  earlier, hw_reset(22) 140562707 cur22 lr=f01eeb9b (LCD
  sem fatal) in group17 cmd82 window, halt pc=f029a25e;
  run terminated in halt loop. REACT_DELAY=0 spacing is
  load-bearing; GRP14 depth model is timing-sensitive.
- TICK_INSNS=500 (/tmp/rm561_dyn_tick500.log): breaks at
  INTR4 78505739 pc=f061fd78 lr=f061fdaf after group1,
  sent=4/5. Tick timebase is load-bearing, not a free
  variation.
Conclusion: no timing variation avoids the group21 fault
while preserving the trajectory; only the SEC21_KBD_IDLE
GPIO model above does. Percent unchanged (~80, capped by
hw_reset(12), FB black, no BootApp/UI/APK).

## hw_reset(12) dynamic: SECURITY gate is the sev12 trigger; SEC_DATA_OK model removes reset, startupApplication pending is next blocker (2026-12-19)

Combined env as (C) above + SEC21_TRACE/SEC21_KBD_IDLE=1
(PROF_FIX+I2C_PEND+GRP14_FIX_LCDREC2+RST9_TRACE/REACT_DA
SIM_INJECT_AT=146600000), RST12_TRACE=1 env-gated in
idle_trace.py, defaults unchanged.

Baseline reproduce (/tmp/rm561_rst12_trace175b.log, 175M,
identical to sec21_kbdidle230 trajectory): group21 cmd82
169309605, lc_cmd82 169313029, 11 c012 dispatched
(startupApplication 169314001, EditorApp, swvers, ihf_gsm,
ack_alarm, Dial GSM App/Common, Outgoing call (+c010),
InCallApp, sec_query 169959475, sec_core 169968489), no
16/83, no group21 cmd84. Pending lifecycle: only
startupApplication instance d80e2200 goes pending,
lc_transition(d80e2200,2) 169713437, never transition(.,0);
other c012s complete synchronously (no lc_transition).
Selftests (task42, async, rerun): KEYBOARD idx5 gate0,
LCD idx8 gate1 sev10 (lcd_gate f04794c8), CURRENT idx11
gate1 first pass then gate0 on rerun 169617364, SIM_LOCK
idx14 gate0, SECURITY idx15 gate1 sev12. Final gates
00000000000003030103030003000001030301030304 (idx8=1,
idx15=1). ST_SECURITY_TEST request res08 obj37->48 payload
06 1b 00 09 (169629089); response obj48->37
061c00010000000c.. resp[1]=0x1c resp[2]=0x00, sec_gate_fail
f04778aa 169705238, S=d80bb434 byte0 0->8. STServer 1a1a
172556008: combine LCD acc0->10, SECURITY acc10 sev12
gate1 -> combine_exit 0xc 172558578, send_1501_mode8
172558814, acdc/c162(1,8)/a408(0x64,0)/c3be(8), hw_reset(12)
172674309 cur41 lr f0b7c3eb, halt f029a25e, fb_final
230400 B all 0x00 black, sent=5/5 m2d=16. So hw_reset(12)
is exactly the sev12 SECURITY gate (acc==0xc), not LCD/
CURRENT (sev10) and not a pending-lifecycle timeout.

Labelled model test RST12_SEC_DATA_OK=1 (preferred over
RST12_SEC_RESP1 byte patch; security-data read f03f2636
forced ret1 = valid security block, only from resp builder
f03f31c8 lr f03f31d7, guest computes resp byte2 via
integrity f03f1cd2; exact PMM/RSA input still unmodelled),
230M /tmp/rm561_rst12_secdataok230.log: SEC_DATA_OK fired
169514653 + 169595744; first async evaluation still
sec_gate_fail 169556901 (stale resp 0a1201..), rerun
resp=061c0100.. sec_gate_pass f04778a6 169635321, SECURITY
combine gate0 acc0, S byte0 stays 0. Same 11 c012s
(startup pending lc_transition(.,2) 169637390), STServer
1a1a 172551619 combine LCD only acc0->10, NO send_1501_
mode8, NO hw_reset/INTR to 230M insn_limit pc f0d9dbcc,
sent=5/5 m2d=16 fb_writes=833268 fb_nonff=2802 transient,
fb_final 230400 B all 0x00 black. RST12_SEC_RESP1 not
needed/run (DATA_OK is the principled model; RESP1 remains
a labelled probe only).

Exact next blocker: startupApplication pending state2
never completes — no lc_transition(d80e2200,0), no 16/83
reply, no group21 cmd84, groups 22-25 unreached, group21
inst head still 0000000000000000.. at 230M, FB black, no
BootApp/65/01/UI/APK claim. Candidates, unproven: LCD
idx8 gate1 sev10 verdict (acc10 at STServer 1a1a), or a
further startup indication/query result startupApplication
waits on after c00f 169907777. Percent: parent to re-rate;
hw_reset(12) closed under labelled SEC_DATA_OK model, but
group21 still incomplete, so do not claim UI. Next: trace
startupApplication c012 handler waiter (what event calls
lc_transition(.,0)) + ST_LCD_TEST gate1 cause f04794c8;
model PMM security block properly instead of ret1 force.
Percent recommendation: 80 -> 82 (hw_reset(12) closed and
boot activity continues to 228M/PanelApp widgets 177M, but
group21 incomplete, FB black, no BootApp/UI/APK).

## 2026-12-20 — group21 startupApplication waiter root-caused: ST reply arrives, then waits 0810/15c0 at substate 0xb (percent stays 82, no UI/APK)

Env: unified (2026-12-19 section 1) + PROF_TRACE/PROF_FIX
I2C_PEND GRP14_FIX_LCDREC2 RST9_TRACE/REACT_DA
SIM_INJECT_AT=146600000 SIM_INJECT_MSG=12007c4800084400001800000500
SEC21_TRACE/SEC21_KBD_IDLE RST12_TRACE/RST12_SEC_DATA_OK
MTCCTRL_TRACE/UI_TRACE, NO MODE_REQ, NO A_FIX_LCDREC.
Baseline 230M /tmp/rm561_sua_base230.log reproduced exactly:
group21 cmd82 169309605, zero hw_reset/INTR, insn_limit
229999999 pc f0d9dbcc, sent=5/5 m2d=16, fb_writes=833268
fb_nonff=2802 transient, fb_final 230400 B all 0x00 black,
group21 inst head still zeroed, no cmd84/groups22-25.
New env-gated SUA21_TRACE=1 (+ INJECT2_AT/MSG probe) in
rm561-research/idle_trace.py, defaults unchanged, py_compile
clean; trace run /tmp/rm561_sua21_230.log identical outcome.

### startupApplication state machine (static + dynamic)
Desc f1030a70, static instance d80e2200, PanelApp class,
handlers c004 f092a328, c012 f092ac42, c014 f092ac56
(event9), 6611 f092ac6a (event4 iff self+0x79==0xc),
1a1a f092ac7e, c009 f092acd0, 7228/29/27
f092ad6a/adc0/ae00; subscriptions {15c0,0810} (correction:
c009 DOES handle 15c0 -> event8, msg stored self+0x3c;
0810 -> event3 iff +0x79==0xb, 0812 -> event2 iff
+0x79==0xa, 1f1c/1d/1f -> event5/7/6 gated +0x79 7/7/8,
3501 -> event12 iff +0x79==2). SM f092a5a6(self,event),
state stack at self+0x12 (count/max9/u16 entries, push
f098316c / pop f0983182), substate self+0x79. Complete
path f092a798: popped state 0x1a/0x1b -> push 0x11 +
lc_transition(self,0) iff self+0x74==0. c012 = sm event0
+ lc_transition(self,2) via veneer f0b13050->f04e6d68.

Dynamic sequence (all cur23 unless noted):
- c004 169020316, c012 169314054, sm event0 169314078:
  push 0x18, self+0x73=1, sends res1f msg01 169439668,
  res0e msg90 169451267, substate=2, sends res35 msg02
  169454601 (obj37 STServer; msg 00000200... "nokia.ph"
  tail). lc_transition(self,2) 169637390 (pending).
  c00f resolve 169907777, c009 1f?? 170311386 (no sm event).
- STServer (task42) runs type-2 tests, 1a1a type3
  172551655, combine LCD idx8 gate1 sev10 acc10
  172553773 (lcd_gate r0=2: f0222c38(1)&0xf==2; pass=3,
  skip=0, gate3=1) — LCD gate1 does NOT block the reply.
- **3501 reply arrives**: sua c009 177223919, sm event12
  177223959, pop 0x18 push 0x17, substate 2->0xa, sends
  res08 msg11 177224477 (obj48 Security), sm_exit
  177238574. c009 0e91 177253497 (no sm event).
- **0812 reply arrives**: sua c009 177257519 (msg
  00120763...), sm event2 177257558, sm_exit 177257588
  with substate 0xa->**0xb**, stack [0x17], self+0x38=
  0812 msg ptr. Event2 sends nothing (msg[2]=7 != 5 path
  f092aa5c->aa84->aa88 substate=0xb).
- **No further sua handler/sm/lc_transition event to
  230M.** So the pending waiter is NOT STServer/LCD and
  NOT a timer/semaphore inside startupApplication: at
  substate 0xb the only c009 inputs that advance it are
  0810 -> event3 (self+0x38 msg) or 15c0 -> event8
  (self+0x3c msg); 6611 needs substate 0xc. Neither
  indication is ever delivered in the harness.

### SIM res09 probe: insufficient as injected
Security desc f0ecbcf0 c009 f03efdea, subscriptions
{09ef,09ee} — candidate source of 0810 after a SIM
indication. Labelled probe INJECT2_AT=178000000
INJECT2_MSG=12007c090006444400ee0000,
12007c090006444400ef0000,12007c090006444400ed0000
(recvobj/sendobj44, zero payload, 2M spacing),
/tmp/rm561_sua21_sim09_230.log, 230M: all three queued/
sent 178/180/182M (REACT generic replies additionally
sent 09ef/09f0/09ee at 182M), zero hw_reset/INTR,
fb_final all 0x00 black, group21 head zeroed, no cmd84 —
but **no sua c009/sm event at all after injection**.
Zero-payload res09 ee/ef/ed in that format/timing does
not make Security emit 0810 (payload semantics, exact
sender obj/trans, or a prior SIMSON state sequence may
be wrong; not proven that res09 is irrelevant).

Percent: stays **82** (blocker precisely root-caused and
two reply stages proven to arrive, but group21 still
incomplete, FB black only, no BootApp/65/01/UI/APK).
Next: (a) trace Security c009 09ee/09ef handling +
0810 construction/sender (msg byte1=0x10 res08 broadcast
via f04e8f76 c011 or f0b30a78) and what SIM payload/state
gates it; (b) 15c0 sender (MTC res15 msg c0 broadcast,
32 subscribers) as alternate advance; (c) only then
model the missing indication with derived format, not
zero-payload guessing. LCD gate1 (f0222c38 panel status
2 vs pass 3) remains a separate sev10 modelling item.

## 2026-12-20 Security 0810 sender traced; group21-23 complete under labelled SIM indication model

### Sender chain (static, MCUSW base f0100000)
- Correction: Security c009 entry is f03efdba (desc f0ecbcf0,
  subs {09ef,09ee}), not f03efdea (mid-dispatch).
- 0810 = res08 msgid 0x10, broadcast by Security via
  f04e70ea(self,payload) (recvobj=0, resource=[self+4]=8),
  delivered to subscribers via f04e78fe. Payload builders
  f03f0a86(0x10,struct) copy struct[2..7] to payload[2..7].
- startupApplication SM event3 (0810 at substate 0xb) only
  advances if payload byte2==5 (f092aa8e: byte2!=5 -> substate
  stays 0xb; byte2==5, byte4==0x16 -> self+0x74=0, substate
  0x9; byte4!=0x16 -> self+0x74=1, substate 0x9).
- Byte2=5 builder: f03f0c60(self), payload
  {00,10,05,63,16,self+0xc,gate,00} (byte4=0x16 iff
  self+0x81==0; else 0x63), gated f03f11d4(self)==0
  (self+0xc not in {1a,1e,1f}; ours 0x63), sets self+0x12=1.
  Callers: f03f0cd2 tail (byte2=2 broadcast first, then c60
  iff flags self+0x10==0) and 0807-handler f03ef518
  (self+0x12==0 and flags&~0x50==0).
- f03f0cd2 sole caller f03f0fa6, in 09ee/09ef handler
  f03f0dde, code=(payload[3]<<8)|payload[2]==0x3563 path
  f03f0f72: requires payload[4]!=1 or byte3!=0x35 (here
  byte3=0x35 so payload[4]!=1) and self+0x81!=0 (c004 init
  f03ee556 sets self+0x81=2). It sets self+0xc=0x16,
  flags=0, then cd2 -> 0810 byte2=2, then c60 -> 0810
  byte2=5/byte4=0x16.
- Other 0810 variants do NOT advance SUA: 09ee/09ef codes
  0201/0297/0405/0497/0505/0605/0705/2705 -> byte2=1;
  09c1 payload[3] in {8,0xa} (f03f1134) -> byte2=2.
  This explains the earlier zero-payload ee/ef/ed probe
  failure (code 0 exits, no 0810).

### Why it never arrives (baseline, SEC08_TRACE added env-gated)
- New env-gated SEC08_TRACE block in idle_trace.py (defaults
  unchanged): sec c009/c004/c012, disp_isi/bcast/deliver
  filtered res08 10/11/12, res15 c0, res09 ee/ef/ed,
  objsend/ressend. Baseline 230M run (timed out 600s at
  217.6M, /tmp/rm561_sec08_230.log, logs lost in VM restart
  after capture): Security c009 deliveries only 0811
  (135699531,136210332,141865199,169716750,169856909,
  169888321,177228328), 081b (169514541,169595632), and
  09ee 146706122 payload 00ee633701010000 (code 0x3763).
  No 09ef, no 09c1, no 0810 ever.
- Chain: single injected res48/18 buf4=05 at 146.6M ->
  SIMSON broadcasts ee {63,37,01,01} (code 0x3763, SIM
  not-ready class) -> Security ignores for 0810 -> SUA
  stuck substate 0xb from 177257519. 15c0 broadcasts at
  ~107.4-135.5M, long before substate 0xb, so missed.

### Probes (labelled models, derived format, defaults unchanged)
Env: unified + PROF_TRACE/PROF_FIX I2C_PEND
GRP14_FIX_LCDREC2 RST9_TRACE/REACT_DA SIM_INJECT_AT=146600000
SIM_INJECT_MSG=12007c4800084400001800000500 SEC21_TRACE/
SEC21_KBD_IDLE RST12_TRACE/RST12_SEC_DATA_OK MTCCTRL_TRACE
SUA21_TRACE SEC08_TRACE (UI_TRACE/MTC_TRACE off in probes).
Note SEC21_KBD_IDLE is nested in SEC21_TRACE; unsetting
SEC21_TRACE alone reintroduces INTR3 at 169469715.
1. INJECT2_AT=178000000 ef {00,ef,97,04,08,01,00,00} to
   obj48 (12007c09000a484400ef970408010000), 280M: sec_c009
   09ef 178004898, 0810 broadcast {00,10,01,08,63,63,00,00}
   to SUA 178026066, sm event3 178026103, sm_exit substate
   0xb unchanged. No lc_transition/cmd84/groups22-25,
   fb_final 230400 B all 0x00 black, sent=5/5 m2d=16.
2. Same + 09c1 {00,c1,00,08,00,00,00,00}: second 0810
   {00,10,02,63,11,63,63,00}, SUA event3 188811632, exit
   substate 0xb. No advance to 258M (run stopped).
3. INJECT2_AT=178000000 ee {00,ee,63,35,00,01,00,00} to
   obj48 (12007c09000a484400ee633500010000), 320M target:
   sec_c009 09ee 178004898; 0810 byte2=2
   {00,10,02,63,11,63,00,00} SUA 178062591 event3 exit
   0xb; then 0810 byte2=5 {00,10,05,63,16,16,00,00} SUA
   178083254 event3, substate advances; sm event1
   179110415, event7 179312241, event10 201760049,
   lc_transition(self,0) 202071244, **group21 SECURITY
   cmd84 202077348**, group22 MINIMAL_UI cmd80 202079578 /
   cmd82 202311529 / cmd84 202356828, group23 NORMAL_SERV
   cmd80 202359072 / cmd82 205275184 / cmd84 216170460,
   group24 NORMAL_UI cmd80 216181671, then OS-ASSERT
   handler f04cef32 lr=f075082d r0=0 at 224644324 and
   **hw_reset(13) 224644842** cur23. No group24 cmd82,
   no group25. Run killed by VM restart at ~230M SAMPLE
   (pc f029a25e idle loop); fb_final not captured, no FB/UI
   claim. Logs in /tmp lost in restart; counts above from
   captured output.

### Honest status
- The ee {63,35,00} indication is a labelled model of the
  missing SIMSON/modem state transition (observed SIMSON
  ee is {63,37,01,01}; byte3 0x37->0x35 and byte4 01->00
  are derived from Security's decoder, not proven modem
  output). Preferred fix: drive SIMSON ctx to the state
  that itself emits ee 63/35 via a fuller res48 modem
  sequence, instead of injecting res09 directly.
- Percent: **85** under this labelled model (groups 21-23
  complete, 24 NORMAL_UI started); unmodelled baseline
  remains 82. Screen: no proven FB change/UI/APK; do not
  claim UI.
- Exact next blocker: group24 NORMAL_UI assert
  lr=f075082d -> hw_reset(13) at 224644842, before cmd82.
  Trace f075082d assert condition / what NORMAL_UI waits
  for; also replace ee35 injection with SIMSON-driven
  sequence. LCD gate1 sev10 item unchanged.

## 2026-12-20 — group24 PA_CRYPT_FIX tested: DrmApp passes, cmd82 reached, INTR4 in MenuServer c012 (percent stays 85 modelled / 82 unmodelled, no UI/APK)

### Prior reproduce facts (root cause, before this test)
Group24 NORMAL_UI assert root-caused: DrmApp obj0xaf DRM DB init
f07507f0 -> f03f297a(buf d8012f98, len0x10, id0xf, sub1) ->
wrapper f0401bb2 -> PA_CRYPT lookup f040166c returns 0 at
f0401bda (r6=0, r1=0x18006438 table base, r2='PA_C' 0x435f4150),
secure gate never reached, wrapper returns -1, f03f297a returns
0, assert lr=f075082d (cmp r0,#0x10 bhs) at 224644324,
hw_reset(13) 224644842 cur23, FB black, no group24 cmd82/cmd84,
no group25. Env-gated GRP24_TRACE + PA_CRYPT_FIX (lookup r6
0->0x18006438 at f0401bda; gate hook writes resp status=1
len=0x10 zero key) were implemented in idle_trace.py but untested.

### Env (all runs below)
Unified env (2026-12-19 section 1) + `PROF_TRACE=1 PROF_FIX=1
I2C_PEND=1 GRP14_FIX_LCDREC2=1 RST9_TRACE=1 REACT_DA=1
SIM_INJECT_AT=146600000
SIM_INJECT_MSG=12007c4800084400001800000500 SEC21_TRACE=1
SEC21_KBD_IDLE=1 RST12_TRACE=1 RST12_SEC_DATA_OK=1
MTCCTRL_TRACE=1 SUA21_TRACE=1 SEC08_TRACE=1
INJECT2_AT=178000000
INJECT2_MSG=12007c09000a484400ee633500010000 GRP24_TRACE=1
PA_CRYPT_FIX=1 GRP24_FROM=214000000 PRINT_FROM=214000000`,
`../.venv/bin/python -u idle_trace.py 290000000` (system python3
has no unicorn module). Logs /tmp/rm561_grp24_pacrypt_290*.log.

### Run 1: gate hook crash at 9.53M (model bug, fixed)
Stop UcError WRITE_UNMAPPED pc=f0401a82 approx=9533841,
fb_final all 0xff. Cause: r1=0x1f is the generic secure-gate
service, not PA_CRYPT-specific; the gate hook fired for early
callers lr=f04015e7 (6.1M) and lr=f0401a83 (9.53M) which have no
req/resp stack, and wrote status to stack[4]=1 as resp_pa.
Disasm: only wrapper f0401bb2's gate call (blx f0401c34, return
lr=f0401c37, resp VA sp+0x10, stack[0]=req_pa stack[4]=resp_pa)
has the assumed layout. Fix (env-gated, defaults unchanged):
gate hook only lr==0xf0401c37 and approx>=GRP24_FROM, resp/out
PA validated to SDRAM 0x18000000-0x1a000000; lookup fix likewise
gated to >=GRP24_FROM. py_compile clean.

### Run 2: lookup fix fired, assert unchanged (CPSR Z bug, fixed)
Reproduced prior trajectory exactly: group21 cmd84 202077348,
group22 cmd80/82/84 202079578/202311529/202356828, group23
cmd80/82/84 202359072/205275184/216170460, group24 cmd80
216181671, drm_init obj0xaf 224606839, pmm_read 224608395,
pacrypt_lookup 224609765, lookup_ret r0=0 r6=0 224642798 and
PA_CRYPT_FIX lookup r6 0->0x18006438 fired — but gate never
reached, pmm_ret r0=0 224644316, assert lr=f075082d 224644324,
hw_reset(13) 224644842 (run killed after assert; log
/tmp/rm561_grp24_pacrypt_290b.log). Cause: f0401bd8 `movs r6,r0`
set CPSR Z (r0=0); rewriting r6 in the hook left Z=1, so
`beq f0401bda` still branched to return -1. Fix: hook also
clears CPSR N/Z, as `movs r6,#0x18006438` would. Handle value
0x18006438 and gate stack layout were not the failure.

### Run 3 (fixed model): DrmApp completes, group24 cmd82, INTR4
Log /tmp/rm561_grp24_pacrypt_290c.log, exit=0,
stop=intr4 approx=256071760 pc=f0694284, sent=5/5 m2d=16,
fb_writes=1194764 fb_nonff=2802 transient, fb_final 230400 B
all 0x00 black. No assert/hw_reset at 224.64M.
- PA_CRYPT_FIX fired: lookup r6 0->0x18006438 224642798;
  pacrypt_gate 224644137 pc=ffff0808 r2=0x18006438
  lr=f0401c37 req_pa=0x18ded1dc resp_pa=0x18ded1d0
  resp=00000000 9436c218 d8d9a9d8 00000c00; fix wrote
  status=1 len=0x10, zero key at alloc base and alloc+0x20
  (out_pa=0x18c23694); postgate resp status=1 len=0x10.
- DrmApp DRM init completes: pmm_ret r0=0x10 224645186 (passes
  cmp>=0x10), then predefineddrmrights/drm2.db/DRM2~1.DB file
  activity; DrmApp c003 252725098 / c004 252725332 during the
  long group24 cmd80 app-creation sequence (216-255M, many
  PanelApp apps c003/c004: Gallery, Flash_Menu, UCSK, im_app,
  rtc, usb_appl, etc.).
- **Group24 cmd82 reached**: grp_start 255812160, grp_send
  cmd82 255812381; lc_cmd82 dispatches versit_vMain c012
  255820355, NAP Control c012 255860748, CM_UI lc_cmd82
  255929055 -> MenuServer c012 255930252.
- **No group24 cmd84, no group25** (group24 inst head second
  word still 0 at stop; groups 0-23 complete heads =1).
- No BootApp, no 65/01 (zero msgid 0x6501 resolves), no UI;
  FB black only. Do not claim UI/APK.
- Next blocker: **INTR4 data abort 256071760 pc=f0694284
  lr=f069427f sp=d8ced118 cur23**, in MenuServer c012 path
  after predefinedmenus / C:\predefhiddenfolder\
  menussettings.xml reads and resource0x39 send 256000512.
  Disasm: fn f0694234 loop, r6=0x80 branch, `ldr r0,[sp,#0xc]`
  (out-param of f068ffc0 called f069427a) then faulting
  `ldrb r0,[r0,#3]` at f0694284 — out-param pointer null/wild.
  Next: trace f068ffc0/f06904d0 out-params and MenuServer menu
  data source; why [sp+0xc] is not a valid struct.

### Honest status
PA_CRYPT labelled model works as modelled (handle + gate resp);
real secure-side registration/key remain unmodelled, as do the
SIM ee{63,35} indication and earlier labelled models. Percent
stays **85 modelled / 82 unmodelled**: group24 cmd82 is real
progress but group24 does not complete (no cmd84/group25,
INTR4, FB black, no BootApp/65/01/UI/APK), so no raise.

### Addendum (task-1 static/env reconciliation, 2026-12-20)
- Assert handler f04cef32: push{r4,lr}; r4=[sp,#4]=saved LR;
  logs "Assertion failed @ LR = 0x%08X" (f01eeb9c/f0502780),
  then hw_reset(0xd) f029a208. r0=0 at entry is not an assert
  code: it is f03f297a's failure return (success returns
  len 0x10 and *outptr=alloc VA; wrapper -1 or resp status!=1
  returns 0), failing `cmp r0,#0x10; bhs` at f0750824.
- Caller chain: group24 cmd80 -> CM_UI (desc f0ed5650, task23)
  object list incl 0xaf -> handler f07565aa -> drm_init
  f07507f0 (sem 0x3b f04efe7e, global d80da23c, key buf
  d8012f98) -> pmm_read f03f297a(len0x10,id0xf,sub1) ->
  PA_CRYPT wrapper f0401bb2. NORMAL_UI was not waiting on an
  ISI/broadcast: cmd80 app creation ran 216-255M and died
  synchronously in DRM DB init on the missing secure service.
- Why lookup returns 0: PASUBTOC in firmware does contain
  PA_CRYPT (entry offset 0x100, name+0x14, value 0x6f10, size
  0x7f2; TOC placed PA 0x18001000 in boot.py), but runtime
  table base [d80aa098]=0x18006438 does not point at the TOC
  start, so f040166c's 0x20-stride name scan never matches.
  Preferred real fix: model secure-table registration/base
  correctly (handle would be base+0x6f10) instead of the
  labelled r6=0x18006438 + CPSR-clear + gate resp/zero-key
  model; exact PMM id15/sub1 key bytes remain unmodelled.
- Env reconciliation: 290c run used unified env incl
  MTC_TRACE=1 (trace-only) + flags above, PRINT_FROM=214000000;
  HIST_FROM/MMIO_FROM were not raised in that script (heavy
  trace set). A leaner duplicate run (no MTC_TRACE/MTCCTRL/
  SUA21/SEC08, HIST/MMIO=999999999, PA_CRYPT_FIX pre-CPSR-fix)
  reproduced assert/hw_reset(13) exactly at
  224644324/224644842 and was killed in the halt loop;
  /tmp/rm561_grp24_pacrypt_300.log. No VM restart in this
  addendum; earlier 290/290b logs retained in /tmp.

## 2026-12-20 coordinator merge: SIMSON-driven ee35 + PA_CRYPT_FIX combined verified; group24 cmd82, INTR4 MenuServer (percent stays 85 modelled / 82 unmodelled)

### SIMSON-driven ee{63,35} (replaces direct ee injection)
Static: SIMSON ctx global d80aaabc / instance d8ba96d4; +0x85
SIM-present (set by 48/18 f0433ebe and 48/16 f0433f2e via
f0447c26), +0x89 = ee35 payload[4] source (init 5; 48/19
f0433f72 buf[4]=0x40 sets 5 + event19; e5 f0448814 / ee37-variant
f04488be set 1 = PIN-required, Security ignores). Dispatch
f044803a switch table f0448052 (count 0x18, entries f0448053):
e3->+0x18, e13->+0x3c, e19->+0x50. Trajectory: state4b
(ctor f04485c0,id04) -e3-> state3 (ctor f0448444), enter
f04483fa broadcasts ee37 {00,ee,63,37,01,01,00,00} -e19->
state4d (ctor f0448600,id04), enter f0448502 broadcasts ee35
{00,ee,63,35,ctx+0x89,01,objbyte,00} + ef. 48/18 buf[4]=05/06/0a
->event3, 08->event6; 48/16 buf[4]=0x16->event23 else event13
(static-only alternate 48/16-first path to ee35, unprobed);
48/19 buf[4]=0x0b->timer f0449868, 0x40->ctx+0x89=5,event19,
does not set +0x85.
Probes (no direct ee injection, hooks only in
/tmp/simson_idle_trace.py, repo untouched by that task):
48/18 at 146.6M + 48/19 buf4=0x40
INJECT2_MSG=12007c4800084400001900004000 at 178M
(/tmp/simson_probe1.log, 215M): ee37 builder 146611592;
48/19 handler 178006606 state03, event19, state4d 178008593,
ee35 builder 178009822, broadcast ee {00,ee,63,35,05,01,01,00}
(payload[4]=05=ctx+0x89, not 00; Security gate only needs !=1);
Security 09ee 178260473, 0810 byte2=2 178264285, byte2=5
{0010056316160000} 178273015, delivered cur23 179045161, no
hw_reset to 215M, FB black. Early variant INJECT2_AT=148M also
works (ee35 148009784, 0810 byte2=5 148071159, no reset to
190M); late 178M timing kept for proven group21 trajectory.
Labelled res48 modem model: 48/18 buf4=05 + 48/19 buf4=0x40 are
decoder-derived, not proven real-modem output/timing.

### Combined verification (coordinator, this section)
Env: unified + PROF_TRACE/PROF_FIX I2C_PEND GRP14_FIX_LCDREC2
RST9_TRACE/REACT_DA SIM_INJECT_AT=146600000
SIM_INJECT_MSG=12007c4800084400001800000500 SEC21_TRACE/
SEC21_KBD_IDLE RST12_TRACE/RST12_SEC_DATA_OK SEC08_TRACE
INJECT2_AT=178000000
INJECT2_MSG=12007c4800084400001900004000 GRP24_TRACE
PA_CRYPT_FIX GRP24_FROM=214000000 PRINT_FROM=214000000
HIST/MMIO_FROM=999999999, 270M target,
/tmp/rm561_combined_simson_pacrypt_270.log, exit0.
SIMSON ee37 {00ee633701010000} sec_c009 146706122; SIMSON
ee35 {00ee633505010100} sec_c009 178260473 (identical counts
to probe1). Trajectory then runs ~5.86M earlier than direct-ee
model: PA_CRYPT lookup_ret r6=0 218778151, fix r6=0x18006438
+CPSR N/Z clear, pacrypt_gate 218779490, pmm_ret r0=0x10
218780539 — past assert/hw_reset(13) (224644324/224644842 in
baseline), no assert/reset thereafter. Group24 cmd82
grp_send 250007905, CM_UI lc_cmd82 250124679, then INTR4 data
abort 250257816 pc=f0694284 lr=f069427f sp=d8ced118 (same
pc/lr/sp as direct-ee run at 256071760, MenuServer c012 path,
[sp+0xc] out-param of f068ffc0 null/wild, ldrb [r0,#3] faults).
No group24 cmd84, no group25, no BootApp/65/01.
FB: fb_writes=1194764 fb_nonff=2802 transient, fb_final
230400 B all 0x00 black. No UI/APK claim. py_compile clean,
defaults unchanged (GRP24_TRACE/PA_CRYPT_FIX env-gated).
No VM restart/log loss this round.

Percent stays **85 modelled / 82 unmodelled**: hw_reset(13)
closed under labelled PA_CRYPT model and group24 cmd82 reached
in combined SIMSON+PA_CRYPT run, and ee35 is now generated by
SIMSON's own state machine (stronger model), but group24 does
not complete (INTR4 MenuServer, no cmd84/group25), FB black,
no BootApp/UI/APK, and res48 inputs + PA_CRYPT handle/gate/key
remain labelled models. Next: trace f068ffc0/f06904d0
out-params + MenuServer menu data source (predefinedmenus /
menussettings.xml); model secure-table registration/base
properly (handle base+0x6f10) instead of PA_CRYPT_FIX.

## 2026-12-20 — MenuServer INTR4 root cause: resource id1 reload empty, [sp+0xc]=0 type5 (percent stays 85 modelled / 82 unmodelled)

Env-gated MENU_TRACE/MENU_FIX added to idle_trace.py (defaults
unchanged, py_compile clean): entry/return of f068ffc0/f06904d0
(args, out-mem before/after), caller f0694234 entry + loop
f069426a + continuations, resource loader f069004e/f04aa9ea/
f04aa81e, ffc0 traversal guest regs, OSLOG menu/predef/xml
filter. Combined env (coordinator section above) +
MENU_TRACE=1 MENU_FROM=214000000, 270M,
/tmp/rm561_menu_270.log; same + MENU_FIX=1, 290M,
/tmp/rm561_menu_fix_290.log. Both exit 0.

### Static decode
Caller f0694234(flag): r7=d80d8534 (MenuServer instance);
f069004e([r7+0x74]=desc d8a9d144 id3,&sp18),
f069004e([r7+0x70]=desc d8a9d1c4 id1,&sp14);
f06904d0([sp18],key 0x636,&sp10,&sp8) copies matching entry
(chain walk by ldrh[+4], alloc+memcpy, *out_off=cumulative
offset; not-found *out=0). Loop r4=0..byte3([sp10])-1:
id=ldrh[[sp10]+6+r4*2], f068ffc0([sp14],id,&sp0c,&sp4,
stack=&sp8), then unchecked ldrb[[sp0c]+3] (r6=0x80: bit7
clear -> f0690236 hide; r6=8: bit4 set -> f0690236).
f068ffc0 walks subentries (ldrh id, advance by type byte+2:
1:+0xc, 2/3:+ldrh[+4], 4:+8); found *out_entry=entry,
*out_type=type, *out_off=entry-base; not-found f068ffee
*out_entry=0, *out_type=5, *out_off=0. Callers f0694400
(flag 0x80, once, byte [glob_c]+0x13) / f0694472 (flag 8).
f0690236 by contrast checks type 1/3/4 before deref.

### Dynamic reproduce (270M log)
MenuServer c012 resolve 250125876 cur23; group24 cmd82
grp_send 250007905 (as combined run). Loader id4
250190712/250194213, resource0x39 send 250195868, id3 load
250241091 + 04d0 key0x636 found 250245014 (lr f068af65) and
again in caller: caller_entry flag0x80 250248323
lr=f0694405 sp=d8ced148; id3 load 250248329 desc
03000000a802000000000000ffffffff, id1 load 250252249 desc
010000000808000000000000ffffffff (id1, size0x808, cache0;
aa9ea(0xfa,1) 250252262, aa81e(0xfa,1,0,-1) 250254274,
no assert so aa81e returned 0); 04d0 entry 250256500
base=[sp18]=d8c99824 key0x636 out_before 0/0, ret
250257771 *out=[sp10]=d8c00724 raw
3606094f a600 6a00 9f00 5400 3806... (id0x636 type9
count0x4f=79 size0xa6), *off=[sp8]=0x156. Loop r4=0
250257786 r6=0x80 locals sp4=0 sp8=0x156 sp0c=0
sp10=d8c00724 sp14=d9d0f6ec sp18=d8c99824, next_id=0x6a.
ffc0(0x6a) ret type5 *out_entry=[sp0c]=0 *out_off=0
(fix log entry 250257792 / ret 250257810, lr f069427f);
cont 250257812 locals sp4=5 sp8=0 sp0c=0; INTR4
250257816 pc=f0694284 lr=f069427f sp=d8ced118. Exact
out-param value is 0 (not wild), from ffc0 not-found path.
No MENU oslog lines and no predefinedmenus/menussettings
strings anywhere in either log (OSLOG filter + grep = 0);
near-crash data path in this harness is resource loads
type0xfa ids 4/3/1, not visible file opens.

### Why: id1 resource buffer empty on this reload
Traversal guest regs (fix log): every ffc0 call sees first
entry id=0 at base d9d0f6ec (r4=id at f068ffcc hook = 0,
type byte invalid -> immediate not-found), for all 79 ids.
Earlier same descriptor id1 was valid: cached base
d9d0f50c at 214M (desc 01000101080800000cf5d0d9ffffffff),
ffc0 id0x6a found 214050997->214052565 entry d9d0f88c
offset0x380 type4; only not-found ffc0 rets in fix log are
the 79 at 250257810+. Descriptor byte2/3 1,1 -> 0,0 and
cache cleared by 217M reloads (which still worked), id3
reload at 250248329 also works (valid 0x636 list), but id1
reload 250252249-250254274 fills a zero/empty 0x808 buffer
(first id0) with aa81e success. So root cause is upstream
resource-id1 (type0xfa) data source returning empty at
MenuServer c012 time (content/predefinedmenus/
menussettings rebuild, variant/language, or NOR FS state
unproven), not a missing single menu id and not caller
arithmetic. Caveat: rd()/xlate returns zeros for heap VA
0xd9xxxxxx even when guest data is valid (214M base_raw),
so base_raw zeros alone are not evidence; guest traversal
id=0 + type5/79-of-79 is.

### MENU_FIX labelled probe (290M log)
MENU_FIX=1: at f0694282/f069429c if [sp+0xc]==0 point it
at dummy sp-0x40 byte3=0x80 (skip both flag branches).
Fired 79x, loop r4=0..78 completes (last 250261326),
caller returns — but INTR4 again 250273099 pc=f0696334
lr=f02d5a61 sp=d8ced0c0: f0696304 loads id3, f069615e
lookup key0x634 in same empty id1 base d9d0f6ec
(trav want0x634 first id0 250272456) returns null out
sp+0x14, unchecked ldrb[r0,#3]. No group24 cmd84, no
group25, no BootApp/65/01, fb_writes=1194764
fb_nonff=2802 transient, fb_final 230400 B all 0x00
black. Dummy-struct model is not a fix; percent stays
85 modelled / 82 unmodelled, no UI/APK claim. Next: trace
aa81e/aa9ea resource type0xfa id1 fill source (PPM chunk
vs content file) and why it returns empty at c012 while
id3/id4 and earlier id1 loads succeed; check
predefinedmenus/menussettings.xml FS state at that point.

## 2026-12-20 — FS/content angle: id1 IS menusettings-built; empty at 250M is NOR chunk-eviction loss, not FS (percent stays 85 modelled / 82 unmodelled)

### Static xrefs (MCUSW base f0100000)
- UTF-16LE `\menusettings.xml` f0f28682 (also `\menu_settings.xml`
  f0f2865c); sole literal xref f069511c in MenuServer module,
  loaded f0695036 by f069501e: path = [d805abf4] base +
  `\menusettings.xml`, parse f05766d6(path, 0x123456, 1).
  Sibling f0694f7e loads table ptr f0f286a8-0x26 = same
  f0f28682, parse f057600a(path, &out). Callers: f0690e58 ->
  f0694f7e, f0691038 -> f069501e, both in menu init f0690e10.
- f0690e10 sets desc ids: [inst+0x70]=1, [+0x58]=2,
  [+0x74]=3, [+0x38]=4 (type 0xfa), file-check f0690dd4,
  f0694f7e, builds id2/id4, then id1 via f0690666 and id3 via
  f0690980, then (iff file-check flag r5) f069501e +
  f068ff06/fdc2/fd30 rebuild. So id1/id3 are built in RAM
  (kind2) from internal tables with menusettings.xml overlay.
- `C:\predefhiddenfolder\predefmenus` f120d10c, literal in
  predef table f121e770 (entry {path, 6, name-ptr, 0,0,0},
  alongside predefbt/predefdrmrights/predefs40browser):
  factory-copy table, not a direct code xref.
- Factory file re-verified in image FAT16 (PA 0x2160000):
  LFN menusettings.xml / MENUSE~1.XML dir entry PA 0x21a3d80,
  cluster 19697, size 3119; content `<menu_settings>` at
  PA 0x2b65973, 49 `<menuitem>`, 3 `<submenu>`.

### Dynamic FS trace (/tmp copy only, repo defaults unchanged)
FS_TRACE hooks added only to /tmp/rm561fs/idle_trace.py copy
(menu_init f0690e10, filecheck f0690dd4, f0694f7e, f069501e,
parsers f057600a/f05766d6 with UTF-16 path, evict f019d714,
wb f0304c76); combined env + RES_TRACE/NOR_WATCH, 252M,
/tmp/rm561_fs_252.log, exit 0, stop=intr4 250257816
pc=f0694284 (exact reproduce), fb_final all 0x00 black.
- Content volume mounted/readable well before 214M: 71
  f057600a parses of C:\predefhiddenfolder\... paths from
  108M; menu_init 210587160, filecheck 210587167,
  f0694f7e 210588263 -> f057600a 210589787 path exactly
  `C:\predefhiddenfolder\predefmenus\menusettings.xml`;
  f069501e 211984135 -> f05766d6 211985658 same path,
  return 212011216 r0=0x123456 (success magic). File opened
  and parsed twice, successfully. No further menusettings
  parse/filecheck/menu_init between 212M and 250M (counts
  1/1/1/1 for the whole run; menusettings path count = 2).
- id1 then valid RAM kind2: table k02/s03 at 210636458,
  sub increments s06/s0a/s0b/s0c/s0d/s0f through 217736603
  (rebuilds), reloads at 217M work; still kind2 at 214M
  (valid traversal, prior section). No FS rebuild/delete of
  predefmenus is visible between 214M and 250M.

### Why empty at 250M: eviction to NOR chunk, payload lost
- Evict/flush f019d714 -> f0304c76(entry) -> register
  f019c4bc kind8/sub5: wb_4c76 type0xfa id2 size0x80
  249969422, id3 0x2a8 249978875, id4 0x28 249987954,
  id1 0x808 249992555 (entry src d9d0dcb8, len 0x808,
  tail fe010502); registrations
  249981734/249990813/249995414. Table flips id1 k02/s0f ->
  k08/s05 only at 250254274 load. This is generic resource
  cache eviction (446 wb_4c76 in run), not an FS re-read.
- Kind8 source is a sequential NOR chunk package VA
  c1de3c6c (PA 0x1de3c6c, in the gap after PPM end
  0x1a3b4c0, before image 0x2160000; not in any supplied
  firmware region, so guest-programmed): id3 hdr c1de3c6c
  data c1de3c7c len0x2a8 valid (53000217...), id4 hdr
  c1de3f24 data c1de3f34 len0x28 valid (bdd91a4c...), id1
  hdr c1de3f5c data c1de3f6c len0x808 all-zero
  (copy49de 250255274 src_raw 32 zero bytes; guest
  traversal first id0, 79/79 not-found). Headers + id3/id4
  payloads flushed; only the largest/last id1 payload is
  zero. aa9ea still returns size 0x808 from registration.
- NOR erases: 128 blocks PA 0x2c00000-0x3be0000 at
  33.1-91.8M only (C: format/factory copy area, after image
  end 0x2c20000); zero erases after 200M, none touching
  image (0x2160000) or chunk PA 0x1de3c6c. NOR_WATCH (PA
  hook, >200M, 0x1de0000-0x1e00000) logged 0 lines: chunk
  program writes evidently go via VA c1dexxxx path
  (hook_nor), so program events were not captured by that
  instrument — do not read as "no programming".

### Conclusion / next
Resource type0xfa id1 (0x808) IS built from
predefmenus/menusettings.xml content (plus internal tables)
and the FS side is healthy: mounted, file present, parsed
twice successfully at 210.6/212.0M, valid in RAM through
217M. Empty buffer at 250M is unrelated to FS content,
mount, deletes or rebuilds: it is the 249.99M kind2->kind8
NOR chunk eviction losing the id1 payload (zero at
PA 0x1de3f6c) while headers/id3/id4 survive — suspect NOR
write-buffer/program model for the 0x808 chunk (VA-path
writes), not menusettings. Next: watch VA c1de0000 writes /
f0304c76->f0304be2/f0304aba program loop for id1 vs id3,
fix NOR wb model; do not re-probe FS/XML. No group24
cmd84/group25, FB black, no BootApp/UI/APK; percent stays
85 modelled / 82 unmodelled.

## 2026-12-20 — MenuServer descriptor cache lifecycle: eviction routine, reloads worked at 217M (percent stays 85 modelled / 82 unmodelled)

Env-gated DESC_TRACE/DESC_FROM added to idle_trace.py (defaults
unchanged, py_compile clean): descriptor snapshots at loader
f069004e entry/return (aggregated caller/state/size/first-entry),
flush f068fc72, rebuild f068fb5e, writeback aa494, free
f06887f4, guest first-entry id via ffc0 f068fffc / 04d0
f06904ec. Combined env + MENU_TRACE/MENU_FROM=214000000
RES_TRACE/RES_FROM=190000000 DESC_TRACE/DESC_FROM=190000000,
270M, /tmp/rm561_desc_270.log, exit0, stop=intr4
approx=250257816 pc=f0694284 (exact reproduce), sent=5/5
m2d=16, fb_final 230400 B all 0x00 black. No group24
cmd84/group25, no BootApp/65/01/UI/APK. Caveat: rd()/xlate
first-entry reads zero for some heap VA 0xd9xxxxxx bases whose
guest traversal is valid (e.g. base d9d0ecf0), so guest_first
is authoritative for id1; rd first_id=0 rows below are that
artifact unless guest_first also 0. Descriptor mem-write hook
initially used PA range and never fired (unicorn hook address
is guest VA; fixed to VA range after the run, untested);
writer PCs below are static + fn-entry descriptor snapshots.

### Static lifecycle
Descriptor {id u16, byte2, byte3, size u32, cache, -1};
id1 d8a9d1c4, id3 d8a9d144. Loader f069004e: cache hit
returns desc+8; miss aa9ea(0xfa,id,&desc+4), alloc size,
aa81e fill, desc+8=alloc; never touches byte2/3. Flush
f068fc72: strb byte2=0 on glob+0x70/+0x58/+0x74/+0x38
descriptors (id1 at f068fc7c, id3 at f068fc84), then per
descriptor if cache!=0 and byte3==1 f068fb5e(desc,0,size,
size): rebuild buffer, byte3=1 (f068fc36), if byte2==0
aa494(0xfa,id,cache,size) writeback/register, on r0==0
cache=0 (f068fc64) and byte3=0 (f068fc66); finally
f06887f4(desc+8) free+zero all (f0688804). Same fb5e path
with byte2=1 (build/append) skips aa494. Per-use release
f06887f4(desc+8) caller lr=f068ff45 also clears cache.

### Origin: generated in RAM, not a first-load fetch
210631021-210639013: aa494 registers fa ids 2/5/4/1/3
empty (id1 210635078 dest0 size0, id3 210638177), descriptors
byte2=1 byte3=0 size0 cache0, table id1 k02/s03, id3 k02/s04.
fb5e appends/builds incrementally (150 fb5e calls in run):
id1 size 0xc (first HIT load 210643065 lr=f0690899, first
entry id0 type5 header) growing to 0x808, id3 to 0x2a8,
byte3=1, byte2=1 throughout, guest first-entry 0x53 once
built. So source data is one-time/generated at build
(210.6-212.0M, menusettings parse per prior section), then
held only via descriptor cache / kind2 registration.

### Who clears byte2/3 + cache, when
Single flush in run: f068fc72 217130514 lr=f0691077, entry
id1=01000101080800000cf5d0d9ffffffff
id3=03000101a80200002498c9d8ffffffff. By fb5e id1 entry
217130537 byte2 already 0, byte3=1, cache d9d0f50c; aa494
id1 217130905 (dest d9d0f50c size0x808) ret0 217131695;
by fb5e id3 entry 217131738 id1=0100000008080000
00000000ffffffff (cache+byte3 cleared in fb5e). Id3 same:
aa494 217132106 dest d8c99824 size0x2a8 ret0, cache+byte3
0 by 217134099. Flush frees are no-ops (cache already 0),
flush_ret r0=1 217134132. Registration sub advances
id1 s03->s06, id3 s04->s07 (kind2 writeback re-register,
buffer ownership to registry, not freed).
Afterwards cache eviction is routine, not one-off:
free_87f4(desc+8) lr=f068ff45 x158 in run clears cache
after individual uses; fb5e delete/rebuild lr=f06902cb
(r2=r3=8) aa494 re-registers id1 whole 0x808 repeatedly
217233029/217330007/217427535/217525261/217726351/
217819273, sub s0a->s0b->s0c->s0d->s0f, cache=0 each time,
all aa494 ret0. No flush/fb5e/load for id1/id3 between
217820364 and 250190712 (id4 only at 250.19M); descriptors
stay flags0,0 cache0, sizes 0x808/0x2a8 unchanged to the
250M loads. Nothing descriptor-side clears at 250M.

### All id1/id3 loads (aggregated; size constant post-build)
Totals from DESC summary: id1 504 loads (483 HIT, 21 MISS),
id3 238 (221 HIT, 17 MISS). HIT phase flags1,1 size
0x808/0x2a8, guest first 0x53: id1 callers lr f069617b x170
(212089175-217009974), f068f0bb x78, f0696221 x78,
f068f553 x15, f0690251 x15, f0696357 x14 (rows span the
214M cut; last HITs 217012194/217013134, just before flush);
id3 lr f068f013 x78, f068f115 x78, f068af55 x32,
f0696323 x14. Post-flush flags0,0 MISS reloads all worked
at 217M, guest first 0x53, size unchanged: id1 lr f069617b
x7 (217145472-217755310), f0696357 x6, f068f553 x6,
f06963fb x1, plus HIT f0690251 x6; bases d9d0ecf0/
d9d37b4c/d9d10d48/d9d1052c/d9d0e4d4/d9d0dcb8 all guest
first 0x53. Id3 MISS lr f0696323 x6, f068af55 x9 (incl
250M), f06963e5 x1, f0694255 x1 at 250248329, plus HIT
f068af55 x6; every id3 reload first 0x53, incl 250M
out d8c99824 raw 530002173600af00... Only failing load in
the whole run: id1 MISS 250252249 lr=f069425d, out
d9d0f6ec, guest first 0, size still 0x808 (aa9ea returns
registered size), then INTR4 250257816 as before.

### Conclusion
Cache eviction/invalidation does NOT by itself lose the
data: 20/20 id1 MISS reloads at 217M and 16/17 id3 MISS
reloads refetched valid first-entry 0x53 from the kind2
registration created by aa494 writeback of the generated
buffer. Reload fails only after the registry source itself
changes: table id1 k02/s0f at 217818964 -> k08/s05 at
250252262 (249.99M NOR chunk eviction, prior section),
whose id1 payload is zero while id3/id4 payloads survive.
Id3 lifecycle is identical to id1 (build, flush, writeback,
per-use free, MISS reload); it differs only in size
(0x2a8 vs 0x808) and in its evicted chunk payload surviving.
So descriptor byte2/3/cache clearing is expected firmware
behaviour and not the bug; do not model around it (e.g.
pinning cache / skipping flush would mask, not fix). Next
remains the kind2->kind8 NOR program/eviction model for
the 0x808 id1 chunk. Percent stays **85 modelled / 82
unmodelled**, FB black, no UI/APK claim.

## 2026-12-20 — aa81e/aa9ea fill decoded: loss is in NORPROG HLE source read, not CFI write-buffer; RES_RESTORE probe passes MenuServer, no cmd84 (percent stays 85 modelled / 82 unmodelled)

### Static decode (MCUSW base f0100000)
aa9ea(type,id,out_size): builds struct {+4 type u16,+8 id u16,
+0xa kind=0,+0x14 len=0}, f019ca40 fills kind/sub, kind2 size
f019ccda / kind8/9 size f019ccec, *out=len. aa81e(type,id,off,
len,dest_on_stack): same struct (+0 dest,+0x14 len), kind2 copy
f019cb12 (byte loop from registered entry d805b268+sub*0x1c
{+0 src,+0x10 size}), kind8/9 f019cb56: handle=f019d6c0(tidx,
id) (chunk VA table), hdr f03049c0, copy f03049de(dest,
handle+0x10+off,len). f019ca40: tidx via f03046d2 (type0xfa ->
68), f019c49e idx=u16[d805b912+68*2=6218]+id,
kind=[d805b9e4+idx], sub=[d805d54e+idx]. So fill source is
registry state, not a file open at load time: kind2 = RAM buffer
registered by MenuServer build (menusettings, prior sections),
kind8 = guest-programmed NOR chunk package.

### Dynamic (combined env + RES_TRACE/MENU_TRACE, 270-290M)
Table fa: id1/id3/id4 k02 (subs advancing on rebuilds) through
217.8M, all reloads valid; evictions 249.97-249.995M flip
id3/id4/id1 to k08/s05. Reloads: id4 copy49de src c1de3f34
len0x28 nz20/40, id3 src c1de3c7c len0x2a8 nz435/680 first
53000217, id1 src c1de3f6c len0x808 nz15/2056 (nz only at
0x1e4-0x1f0,0x1f8-0x1f9), hdr ff30fa000100ffff0808000018080000
valid. aa81e returns 0 (success) in all cases; size 0x808 from
registration. INTR4 250257816 as before, FB black.

### Exact loss point: NORPROG HLE, before CFI
NOR_WATCH=1 (VA c1de0000 + PA 1de0000 hooks): zero CFI writes
captured — chunk programming is the boot.py HLE f01990aa
(dest,src,len), bypassing CFI hooks entirely. NOR_WB_VA=1
(CFI write-buffer via VA model) tested 290M: identical
trajectory, copy nz15/2056, INTR4 250257816 — not the fix,
do not re-probe CFI write-buffer for this chunk.
NORPROG_HLE trace (env NOR_WATCH, boot.py): id3 dest c1de3c7c
src d8c99824 len0x2a8 data_nz435/680; id4 dest c1de3f34 src
d8b23784 len0x28 nz20/40; id1 dest c1de3f6c src d9d0dcb8
len0x808 data_nz15/2056, first32 zero, lr f0304979 — the data
read by the HLE from the source buffer is already empty, with
the same nz tail as the later chunk copy. Chunk header writes
(len2/len0x10, src d8d0e138/d8d0e130) are valid. So payload is
lost at/before the eviction source read, not in NOR program,
erase, FS, variant/language, or descriptor cache.
Source translation: src d9d0dcb8, L1[d9d]=18008c31 (coarse),
L2[0xd]=19e0055d, PA 19e00cb8; candidates 19d0dcb8 all zero,
18d0dcb8 0x55-filled, no section-L1 alias for d9d in
18000000-18200000 scan, pattern 530004 not found in SDRAM at
that instant. Caveat: harness xlate()/rd() reads of d9 heap
VA are demonstrably unreliable (same dest reads nz15, nz462,
nz1632, nz1669 at different checks; first byte 0 vs 0x53), so
whether guest VA d9d0dcb8 itself is zero at eviction, or only
the HLE read_va translation is wrong, is not yet proven.
Next: guest-side read of entry src at wb_4c76 time (hook
f0304c76/f0304972 args, guest regs), or watch writes to
PA 19e00cb8 page 217.8-249.99M; fix read_va/xlate for coarse
L2 heap pages if that is the divergence. Do not model around
descriptor cache or CFI.

### RES_RESTORE_ID1 labelled probe (env-gated, defaults off)
idle_trace.py RES block: snapshot last valid fa/id1 0x808 fill
(first 53000100540c01d8, nz1669/2056 at 217.26M), restore into
dest when a later fill's first byte reads 0 (fired 217.28M,
217.31M, 217.75M, 250256484 dest d9d0f6ec, 250507722,
250710067; note xlate caveat above — some 217M restores may
have been false positives). Combined env + RES_TRACE
RES_FROM=200M RES_RESTORE_ID1=1, 290M,
/tmp/rm561_res_restore_290.log (log lost in VM restart after
capture): exit0 stop=insn_limit 289999997 pc f04e8f46, zero
INTR/hw_reset/assert, MenuServer c012 completes, CM_UI c012
sequence continues (WTA_Manager, ACC_APPL, accset, int_cdtimer,
help, rssi, oplogo, ftd, FileReceive, fd_FileDownloadApp,
feature_control, CertDownload, CertManager, WIMManager,
btmoapp, DrmApp c012 259072258, FtsAppl c012 254831049),
menu id1 fills valid through 289.7M (nz1670-1679, first
53000100). BUT group24 grp_send only cmd82 250007905, no
group24 cmd84, no group25, no BootApp/65/01, fb_writes=
1194764 fb_nonff=2802 transient, fb_final 230400 B all 0x00
black. So restoring id1 fill removes INTR4 and lets NORMAL_UI
app creation proceed, but group24 still does not complete by
290M (next waiter unidentified; lc_cmd82 dispatches continue
to 254.8M then app c012s to ~259M, activity to 290M).
Percent stays **85 modelled / 82 unmodelled**: probe is a
snapshot restore, not a fix; no cmd84/group25/BootApp/UI/APK.
Next: (a) guest-side eviction source read to pin xlate vs
genuine buffer loss; (b) with restore probe, trace group24
cmd84 waiter past 290M.

## 2026-12-20 — group24 waiter was CM_RB_WAE1/task24 (slow, not stuck): cmd84 + group25 complete, BootApp c012, FB date/time UI drawn, then INTR4 394.3M (percent 90 modelled / 82 unmodelled)

### Harness + run
New env-gated `GRP24_WAIT_TRACE=1` (`GRP24_WAIT_FROM`, default
214M) in idle_trace.py, defaults unchanged, py_compile clean:
grp_create/start/stop/send/wait/wait2 with group name, lc_cmd80/
82/84 per CM, res10 cmd80-88 ISI/resource sends (index byte8,
cmd byte9), c012/c013/6501 resolve by name, lc_transition/
lc_reply/lc_fail, per-task last activity + ISI/signal aggregates,
hw_reset/assert, end summary, and FB dump to
/tmp/rm561_grp24_fb.{bin,ppm} iff final FB non-black.
Static decode used: grp_send f046335c builds res10 msg per group
entry (msg[6]=main-obj, msg[8]=entry index, msg[9]=cmd,
state[index]=5); grp_wait f046329c/grp_wait2 f04639b6 collect
83 replies (state[index]=2) until all entries match; lc_cmd82
f04e8100 dispatches c012 per listed obj (entry state 1->2 /
else->3 before, 3=complete after; lc_transition(.,2) 3->2
pending, lc_transition(.,0) 2->3 then reply check); reply 83
via f04e6d04/f04edc7a(52) lr f04e6d09. Group24 NORMAL_UI
desc f0ed4a28, 5 entries: [0] main16 CM_UI 33 objs, [1] main19
CM_VERSIT {5a}, [2] main1e CM_RB_WAE1 {6e,6f} task24,
[3] main14 CM_FILE {8b}, [4] main23 CM_APPL_PROT_HI {158}.
Run: combined env (coordinator SIMSON+PA_CRYPT section) +
RES_TRACE=1 RES_FROM=200000000 RES_RESTORE_ID1=1
MTCCTRL_TRACE=1 GRP24_WAIT_TRACE=1 GRP24_WAIT_FROM=214000000,
lean PRINT_FROM=999999999 HIST/MMIO_FROM=999999999 (trajectory
identical: lc_cmd84 CM_SYNCML 220322508 as 290M restore run),
500M target, /tmp/rm561_grp24wait_500.log (3.3M), exit0,
stop=intr4 approx=394300967 (below), sent=5/5 m2d=16.
RES_RESTORE fired 217285174/217312055/217755305/250256484/
250507722/250710067 as before; menu id1 fills valid after.

### Exact group24 waiter
grp_start24 250007684, grp_send cmd82 250007905, grp_wait2
250014373 (task52). lc_cmd82 + 83 replies: [1] CM_VERSIT
250015409 -> 83 sendobj19/index1 250051706; [4]
CM_APPL_PROT_HI 250055676 (NAP Control c012) -> 83 index4
250057530; [0] CM_UI 250124679, MenuServer c012 250125876
then remaining 32 c012s 258448459-261634934 (im_app last),
all synchronous — zero lc_transition calls in whole GW window,
pending set empty at end — -> 83 index0 261636061; [3]
CM_FILE 254830572 (FtsAppl c012 254831049) -> 83 index3
254831999. Missing exactly one: **[2] CM_RB_WAE1 main1e
task24**: lc_cmd80 only dispatched 249997557 (RbWae1Server
6e c003/c004 249998083/249998298, ConnLayer c004, NW_ORB_
Broker_OOC 6f c003/c004 250003164/250003740, ConnLayer c004
250003924, then 81 reply enabling grp_start), and its cmd82
was not dispatched by 290M (old restore log: zero cur24
resolve after 250003924; task24 snapshot words
[d80abeac,d80ac3e0,d8cf4efc,1802fa,0] = semaphore-blocked
state 02fa vs most tasks 04xx signal-wait). Not a CM_UI c012
waiter, not lc_transition pending, not cmd82 gate byte
[d80b52a0] (CM_UI/CM_FILE cmd82 dispatched after it), not
ISI/D2M (sent=5/5 m2d=16 throughout), no watchdog/assert/
hw_reset in run. It was slow, not stuck: **task24 unblocked
312503295 lc_cmd82 CM_RB_WAE1, c012 RbWae1Server 312503821 +
NW_ORB_Broker_OOC 312504356, 83 sendobj1e/index2 312505586,
grp_send group24 cmd84 312506857** (lc_cmd84 versit
312521039, APPL_PROT_HI 312524012, CM_UI 312531766, FILE
330876748; RB_WAE1 cmd84 dispatch not in GW lc tail — task24
last GW activity 312505586, snapshot state again 1802fa).
Why task24 blocked 250.004M-312.503M (~62.5M insns) is not
yet traced (semaphore/signal wait inside/after cmd80 creation;
next trace target if timing matters).

### Group25 + BootApp + FB UI
grp_create25 MTC_DEFAULT 312513788, cmd80 send 312514426,
grp_wait(1) 312520021; lc_cmd80 CM_UI (148 objs) 314275105,
CM_OBEX 331738101, CM_JAVA 332244331; grp_start25 332267147,
cmd82 send 332267388, grp_wait2 332272334. lc_cmd82 CM_UI
332273340 (BootApp obj0xd4 c012 336713276 self d80dea0c
desc f0f8cd08; last CM_UI c012 imps_contactsApplication
359960156) -> 83 index0 359961115; CM_OBEX lc_cmd82
342542395 -> 83 index1 357899375; CM_JAVA lc_cmd82
357977955 -> 83 index2 357979366. **grp_send group25 cmd84
359962382** (lc_cmd84 OBEX 361488413, JAVA 362756607;
CM_UI cmd84 dispatch queued behind task23 work). Group
heads at stop: group23/24/25 inst second word=1 (complete),
entry states 05...; mtcctrl desired/current NORMAL 1/1.
No msgid 6501 resolve in GW window (BootApp c012 only, no
65/01 yet). Activity continues to 394M (PanelApp c009
dispatches cur23 to 393802471, MTCCTRL timer sig 394063628).
**FB non-black, real UI text**: fb_writes=1348364
fb_nonff=7120, fb_final ff=2324 00=223557 other=4519,
unique top (0,223557)(255,2324)(153,1592)(187,1592)
(1,445)(29,445)(99,445). Dump copied to
reports/rm561-fb/rm561_grp24_fb.{bin,ppm} +
rm561_grp24_fb_240x320.png (240x320 RGB888 is correct
geometry; 320x240 is garbled): black screen, highlighted
date field `01082010`, time `0900` below — date/time-set UI
(RTC unset), not home screen. Do not claim home-screen UI/APK.

### New stop: INTR4 394.3M
[394300967] INTR 4 pc=0xffb6a002 lr=0xf04ed1f7 sp=d8ced220
cpsr=4000013f, stop=intr4 (500M target not reached; no
watchdog hw_reset/assert before it). Wild PC in task23
context after PanelApp c009 activity; cause untraced.
Task snapshot: task23 [d80abeac,d80ac4bc,d8ce141c,21702ab,0],
task24 [d80abeac,d80ac3e0,d8cf4ec4,1802fa,0], task52 idle
[0,ffffffff,d8d09d84,340432,0] (group sequencer done).
GW task_last: 23=394057829, 52=394065050, 53=394085004,
24=312505586. Next: trace INTR4 lr f04ed1f7 / wild-PC source
(sig_recv return path?) past 390M; date/time UI input/keypad
path; replace labelled models (RES_RESTORE snapshot, PA_CRYPT
handle/gate/zero key, SIM res48 inputs, SEC_DATA_OK,
PROF_FIX, SEC21_KBD_IDLE, GRP14 LCD depth) with real models;
65/01 sender after BootApp.

### Honest percent
**90 modelled / 82 unmodelled** (raise justified: group24
cmd84 + group25 create/start/cmd84 complete, BootApp c012,
FB date/time UI drawn — all under the labelled-model stack
above incl RES_RESTORE_ID1 snapshot restore, so modelled
only; unmodelled baseline unchanged). Capped: INTR4 crash
394.3M, no 65/01, no home screen, no keypad/input proof,
no APK, speed unmeasured.

## 2026-12-20 — Menu id1 distinguished: HLE xlate bug (64K large page), guest buffer intact; proper decode now DEFAULT, MenuServer completes naturally without RES_RESTORE (percent stays 85 modelled / 82 unmodelled)

### Probe (combined env, no XLATE_FIX, no RES_RESTORE_ID1, 255M)
Combined env (coordinator section) + MENU_TRACE/MENU_FROM=214M
RES_TRACE/RES_FROM=200M NOR_WATCH=1, probe hooks in
/tmp/menu_probe.py only (wb f0304c76 entry, guest wrapper
f0304972 args, PA write-watch 19e00000-19e0ffff since 200M,
free f06887f4 d9d0-page args), /tmp/rm561_menu_probe_255.log,
exit0, stop=intr4 250257816 pc=f0694284 (exact reproduce),
fb_final 230400 B all 0x00 black.
- Guest wb entry 249992555: entry d805b428 proper-read
  `b8dcd0d9 fa00 4400 0100 0000 ff000000 00080800 fe010502`
  = src d9d0dcb8, type0xfa id1, size0x808.
- Guest prog wrapper f0304972 249994766: dest c1de3f6c
  src d9d0dcb8 len0x808 lr f0305581. L1[d9d]=18008c31
  (coarse), L2 table 18008c00 entries[0..15] all 19e0055d
  replicated = **64K large page, type1**. Proper PA =
  (19e0055d&~0xffff)|(dcb8) = **19e0dcb8**, bytes
  nz1669/2056 first32 53000100540c01d8... (identical to
  last valid 217M fill snapshot). Old harness decode
  (e&~0xfff)|(va&0xfff) = PA 19e00cb8, nz15/2056, first32
  zero — exactly NORPROG_HLE data at 249994774 and the
  later copy49de nz15. uc.mem_read(src VA) =
  UC_ERR_READ_UNMAPPED, confirming mem_read is PA and
  manual translation must be exact.
- PA write-watch since 200M: correct buffer
  19e0dcb8..19e0e4c0 written by build/copy pcs
  (f04f1f28/30, f019cb48 kind2 fill 217736805-217802625),
  **last write 217818495 (f04f1f4c); zero writes
  217.82M-249.99M** — not zeroed/reused before eviction.
  Old buffer range 19e00cb8..19e014c0: **zero writes in
  whole watch** (wrong page entirely). Free f06887f4 of
  d9d0dcb8 only 217756567/217779948 lr f068ff45
  (descriptor-cache release, before final fill writes;
  registry entry retained), none after. Conclusion:
  guest buffer was valid; **HLE read_va/xlate copied the
  wrong page**. RES_RESTORE_ID1 was masking a harness
  bug, not guest data loss. Earlier rd()/xlate caveat is
  explained: every d9 heap VA in a 64K large page read
  the wrong 4K slice (nz varied by slice).

### Fix + test (combined env + XLATE_FIX=1, NO RES_RESTORE, 290M)
Proper ARM926 decode (supersection; coarse/fine large
64K type1; coarse small 4K type2/3; fine small 4K type2,
tiny 1K type3) in boot.py xlate_va + idle_trace.py xlate,
read_va/rd chunking made tiny-page safe (0x400).
/tmp/rm561_xlate_fix_290.log exit0:
NORPROG_HLE 249994774 dest c1de3f6c src d9d0dcb8
src_pa=19e0dcb8 data_nonzero=1669/2056
data=53000100540c01d8...; copy49de 250255274
src_nonzero=1669/2056 same first32; MENU ffc0 walk
250257792 base d9d0f6ec id0x53 type1 -> 0xaf/0xb8 type4
(valid traversal, no type5/79-of-79); **zero INTR,
zero hw_reset, zero Assertion, zero RES_RESTORE**;
stop=insn_limit 289999997 pc=f04e8f46 (identical end
state to RES_RESTORE probe), sent=5/5 m2d=16,
fb_writes=1194764 fb_nonff=2802 transient, fb_final
230400 B all 0x00 black. MenuServer c012 completes
naturally. BUT group24 grp_send still only cmd82
250007905, no group24 cmd84, no group25, no
BootApp/65/01, no UI/APK claim — same next waiter as
restore probe, now reached without snapshot restore.

### Default change (proven general fix, noted per task)
Proper decode is architecturally correct and dynamically
proven above, so env gate removed: boot.py xlate_va and
idle_trace.py xlate now always decode properly;
XLATE_FIX env is a no-op (tested code path identical,
no re-run needed for gate removal). py_compile clean.
Remaining old-decode local copies in boot.py
(asic/erase/snap/final xlate helpers) untouched —
same bug class, fix when next touched; they do not
affect NORPROG/read_va. Percent stays **85 modelled /
82 unmodelled**: harness bug closed and MenuServer
INTR4 gone naturally, but group24 still incomplete
(no cmd84/group25), FB black, labelled models remain.
Next: group24 cmd84 waiter past 290M (now without
RES_RESTORE); retire RES_RESTORE_ID1/MENU_FIX probes.

## 2026-12-20 — Combined xlate-default (NO RES_RESTORE) 500M: group24 cmd84/group25/BootApp/FB date-time UI reproduce naturally; INTR4 = IRQ-frame return slot overwritten by scheduler re-entry (percent 90 modelled / 82 unmodelled)

### Run
Combined env (coordinator SIMSON+PA_CRYPT section: unified +
PROF_TRACE/PROF_FIX I2C_PEND GRP14_FIX_LCDREC2 RST9_TRACE/REACT_DA
SIM_INJECT 48/18@146.6M SEC21_TRACE/SEC21_KBD_IDLE
RST12_TRACE/RST12_SEC_DATA_OK MTCCTRL_TRACE SUA21_TRACE SEC08_TRACE
INJECT2 48/19 buf4=0x40@178M GRP24_TRACE PA_CRYPT_FIX
GRP24_FROM=214M) + RES_TRACE=1 RES_FROM=200M
GRP24_WAIT_TRACE=1 GRP24_WAIT_FROM=214M INTR4_TRACE=1
INTR4_FROM=390M, lean PRINT/HIST/MMIO_FROM=999999999,
**no RES_RESTORE_ID1** (xlate large-page decode default),
500M target, /tmp/rm561_xlate_grp24wait_intr4_500.log, exit0,
stop=intr4 approx=394300967 pc=ffb6a002 lr=f04ed1f7
sp=d8ced220 (identical to RES_RESTORE run), sent=5/5 m2d=16,
zero RES_RESTORE lines, zero hw_reset/assert before INTR4.
New env-gated INTR4_TRACE in idle_trace.py (defaults unchanged,
py_compile clean): semwait f04ecbd4 entry/pop f04ecc42/f04ecc88,
sched_pop f04ed382, sched_blx f04ed36c, sig_recv/disp_local/
timer_sig/c009 resolve ring after INTR4_FROM, task23-stack
write-watch VA d8ced1c0-d8ced280 (PA 18ded1c0 via xlate, armed
390377321), wild-PC dump ffb00000-ffc0ffff.

### Natural reproduction (exact counts vs RES_RESTORE run)
Menu id1 copy49de 250255274 src c1de3f6c len0x808
src_nonzero=1669/2056 first 53000100540c01d8; MenuServer c012
250125876; grp_start24 250007684, cmd82 send 250007905,
CM_UI lc_cmd82 250124679; CM_RB_WAE1 lc_cmd82 312503295
(task24 slow ~62.5M as before), **grp_send group24 cmd84
312506857**; grp_create25 312513788, cmd80 312514426,
grp_start25 332267147, cmd82 332267388, CM_UI lc_cmd82
332273340, **BootApp c012 336713276** self d80dea0c,
CM_OBEX lc_cmd82 342542395, CM_JAVA 357977955,
**grp_send group25 cmd84 359962382**. Group23/24/25 inst
second word=1, mtcctrl NORMAL 1/1, no 6501 resolve.
FB: fb_writes=1348364 fb_nonff=7120, fb_final ff=2324
00=223557 other=4519 — bin md5 e3fb5f996129bab91ee9ddf4e666a148,
identical to RES_RESTORE dump. Copied to
reports/rm561-fb/rm561_xlate_grp24_fb.{bin,ppm} +
rm561_xlate_grp24_fb_240x320.png: black screen, highlighted
`01082010`, `0900` below — date/time-set UI, not home screen.
RES_RESTORE_ID1 model retired; remaining labelled models:
PA_CRYPT handle/gate/zero key, SIM res48 inputs, SEC_DATA_OK,
PROF_FIX, SEC21_KBD_IDLE, GRP14 LCD depth.

### INTR4 wild-PC source: IRQ return frame overwritten, not PanelApp
Last PanelApp c009 393815721 (x145, msg e22) is ~270k before
the fault and unrelated. Static: lr f04ed1f7 = return from
bl f04ecbd4 at f04ed1f2 in scheduler f04ed04e; f04ecbd4 =
semaphore/ready-list insert (r0=list d80abeac, r1=task entry
0x14/entry, +0xc prio +0xd state +0xe id; push {r1-r7,lr},
normal pop f04ecc88). That pop was CLEAN: semwait_entry
394058511 cur42 r1=d80ac214 (task23) sp=d8ced240, then timer
IRQ inject 394058534 from pc=f04ecc86 (one insn before pop,
cpsr 4000013f I-bit clear; prior inject 394058015 from
f04ecc8a). IRQ context frame saved on task23 stack:
[d8ced200]=4000013f SPSR, [d8ced21c]=f04ecc8a return pc+4
(writes pc=f0da025c/f0da026c 394063021, ARM context save).
Other tasks ran (42/52/43/53; MTCCTRL timer sig 394063628),
semwait resumed and popped cleanly 394085472 sp=d8ced220
saved_pc=f04ed1f7, scheduler sched_pop f04ed382 394085583
saved_pc=f0da0289 (IRQ-return trampoline). But scheduler
re-entry on the same stack had already overwritten the IRQ
frame: f0da0354 push {r4-r11,lr} at sp=d8ced240 (394085574,
cur42, lr=f04ed0fd via scheduler blx f04e1724 at f04ed0f8)
wrote [d8ced21c]=ffb01000 (saved r4, INTC ack VA) over the
return slot f04ecc8a, [d8ced220]=d80ac214 etc. Trampoline
f0da0288 (thumb) -> bx pc ARM f0da02a4: sp=r0 frame,
ldm sp!,{r0}->SPSR, ldm sp,{r0-r3,ip,lr}^ (wild regs match:
r0=d80abeac r1=0 r2=0 r3=0x17 ip=d80abeac lr=f04ed1f7),
mov sp,lr (=d8ced220), ldr lr,[sp,-4]=ffb01000,
subs pc,lr,#4 -> pc=ffb00ffc (first wild fetch 394085642
cur42), then zero/NOP march through ffbxxxxx MMIO VA to
ffb6a002 prefetch abort INTR4 394300967. So: return-address
corruption by frame overlap after IRQ interrupted the
scheduler/semwait critical section and the scheduler
re-entered on the same stack above the IRQ frame — not a
PanelApp c009 fault, not app stack corruption. Prime suspect
is harness timer-IRQ injection: boot.py injects on I-bit
clear at block boundary regardless of INTC mask/pending
state (ack ffb01000 / pending ffc00008 unmodelled as mask),
so IRQ can land inside scheduler critical sections real HW
would mask. Next: trace/model INTC mask registers, or
labelled probe deferring timer IRQ while pc in
f04ecbd4-f04ecc8a / scheduler f04ed04e-f04ed382; then
date/time UI input/keypad path, 65/01 sender after BootApp.

### Honest percent
**90 modelled / 82 unmodelled** (group24 cmd84 + group25
complete + BootApp c012 + FB date/time UI now reproduced
without RES_RESTORE — xlate model retired — but PA_CRYPT/SIM
res48/other labelled models remain, so modelled only;
unmodelled baseline unchanged). Capped: INTR4 crash
394.3M, no 65/01, no home screen, no keypad/input proof,
no APK, speed unmeasured.

## 2026-12-20 — INTC global mask modelled (env INTC_MASK): boot runs past 394.3M to 500M insn_limit, no INTR4, 65/01 BOOTSTARTUP seen (percent 91 modelled / 82 unmodelled)

### INTC semantics (static + trace)
INTC VA ffc00000 PA 0x40000000 per-IRQ bank (+8 pending num
read dispatcher f02a95ac, +0xc write-irq strobe f02a9636,
+0x10 write-irq strobe f02a9648, +0x20 select / +0x24 state
2=IRQ irqreg f02a95c6, +0x2c state read f02a965a; FIQ bank
ffc00040 state 6 f03d3536), VA ffc00080 PA 0x40000080 global
control (init f03d21d0: [ffc00000+4]=1, [+0x1c]=0, [+0x10]=-1,
[ffc00080+4]=5). Global mask is one bit with three strobes:
+8 write1 = MASK (f02a95be/f02a95f6, via critical-enter
f02d5a52 and scheduler-entry f02d5a62), +0xc write1 = UNMASK
(f02a95b6 via critical-exit f02d5a5a), +0x10 write0 = UNMASK
(f02a95fe via scheduler-exit f02d5afe and IRQ trampoline
f0da02c0/f0da0304). Mask state is readable at +0x10
(VA ffc00090): IRQ entry f0da01a0 reads it and returns
immediately if nonzero; entry then masks via +8 (f0da01fc),
dispatcher acks str irq,[ffb01000] + strb 3,[ffb00800]
(PA 0x20101000/0x20100800, trace-port writes share ffb01000).
+0x14/+0x18 write1 bracket irqreg config; +0x1c write0 once.
Trace-only combined env + INTC_TRACE=1, 100M,
/tmp/rm561_intc_trace_100.log exit0 insn_limit: mask_w=36623
(critical f02a95c2 x31619 + scheduler f02a95fa x4944 + irqreg
x10 + IRQ-entry x50), unmask +0xc x31629, +0x10=0 x4981;
harness injected while masked 33x (first I2C IRQ123
12173329 pc f04f03bc, mask 100 insns earlier) — direct proof
the old inject-on-I-bit-clear violated guest masking.
Per-IRQ strobes also frequent (+0xc irq44 x68 / +0x10 irq44
x53 in 100M; 500M: +0xc x1789 irq44 x1546, +0x10 x1311
irq44 x1075) — not modelled yet, global mask covers the
scheduler critical section.

### Model (boot.py, env-gated, defaults unchanged)
INTC_MASK=1: track mask bit from the three strobes, sync
PA 0x40000090 memory so guest state read is truthful, pend
timer IRQ (keep deadline, deliver on unmask) and I2C IRQ123
while masked; I-bit behaviour otherwise unchanged (no
TIMER_PENDING change). INTC_TRACE=1: aggregate R/W
PA 0x40000000-0xff + ack addrs, inject-while-masked audit,
end summary. py_compile clean. 100M model check
(/tmp/rm561_intc_mask_100.log): mask_w=36623 unmask_w=36610,
inject_masked 33->0, i2c_defer_blocks=11, tmr_defer=0,
fb_writes identical 119564, insn_limit. Architecturally
proven general fix like xlate decode; kept env-gated for
coordinator to promote into combined env / default.

### 500M verification
Combined env + INTC_MASK=1 INTC_TRACE=1
GRP24_WAIT_TRACE=1 GRP24_WAIT_FROM=214000000
INTR4_TRACE=1 INTR4_FROM=390000000, 500M target,
/tmp/rm561_intc_mask_500.log exit0:
**stop=insn_limit approx=499999994 pc=f0a9d880, zero INTR,
zero hw_reset, zero assert** (baseline INTR4 394300967 gone),
sent=5/5 m2d=16. INTC: mask_w=403612 unmask_w=403124,
tmr_defer=41 deadlines (841 blocks, max late 1236 insns),
i2c_defer_blocks=108, inject_masked=0. Trajectory preserved
(~600 insns earlier): grp24 cmd84 312506254, grp25 cmd84
359961701, BootApp c012 336712609, PanelApp c009 x200 to
440288198. **65/01 seen: BOOTSTARTUP c003 438691153,
msgid 0x6501 resolve 438704064 cur23, BootApp c013
448741174**; lc_cmd84 last 448323593, activity (disp_local/
sig_recv/isi) to ~499.99M, task23 last 499991736 — no new
blocker by 500M, still running at limit. FB unchanged:
fb_writes=1348364 fb_nonff=7120, fb_final ff=2324 00=223557
other=4519, bin md5 e3fb5f996129bab91ee9ddf4e666a148
identical to xlate run — date/time-set UI 01082010/0900,
not home screen (dump /tmp/rm561_grp24_fb.{bin,ppm} same
bytes, not re-copied).

### Honest percent
**91 modelled / 82 unmodelled** (+1: INTR4 crash closed by
real INTC mask semantics, boot alive at 500M, 65/01
BOOTSTARTUP + BootApp c013 reached; still modelled because
PA_CRYPT/SIM res48/SEC_DATA_OK/PROF_FIX/SEC21_KBD_IDLE/
GRP14 LCD labelled models remain and INTC_MASK is env-gated
not yet in combined env). Capped: FB still date/time UI, no
home screen, no keypad/input proof, no APK, speed
unmeasured. Next: promote INTC_MASK into combined env (or
default), date/time keypad path, per-IRQ +0xc/+0x10 strobe
model if a later fault needs it, longer run past 500M.
