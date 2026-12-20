# Thumb → AArch64 dynarec (JIT) for the c3emu fork

Own implementation, GPL-3.0-or-later, written for this fork
(`crates/c3emu/src/cpu/jit.rs`, ~1200 lines). No Unicorn/QEMU code.
Shipped in NokiaX2 v1.2 (versionCode 12).

## Why

The interpreter runs the 208 MHz BCM21351 guest below real speed on the
phone; saturated Java games (Bounce Tales timer 0:03→0:08 in 22 s wall)
run in slow motion. A dynarec translating hot Thumb blocks to native
AArch64 is the only route to full speed.

## Design

- **Hot blocks only**: a Thumb block compiles after 32 executions
  (cap 16384 live compilations; arena reset drops them). Everything
  else — ARM blocks, hooked/HLE blocks, unsupported ops, TLB miss,
  MMIO — falls back to the interpreter with identical semantics.
- **Register allocation**: guest r0–r7 in host w20–w27, NZCV shadow in
  w14 bits 31..28, x16 = guest regs, x28 = TLB fast array, w17 = TLB
  tag base, x19 = context. Generated code makes no calls.
- **Flags**: A64 adds/subs/adcs/sbcs NZCV semantics match ARM; logical
  and shift ops merge C/V explicitly where ARM preserves them.
- **Memory**: inline TLB fast-path tag/offset check (TlbFast is
  `#[repr(C)]` for fixed offsets). Miss exits resume to the interpreter
  at that instruction, preserving MMIO/fault/hook/SMC semantics.
  Stores fast-path only when the write tag is set (excludes code pages).
  Push/pop/ldm/stm update SP/base last, so a mid-sequence miss redoes
  the instruction idempotently.
- **Self-loops**: a conditional/unconditional branch back to the block
  start loops inside generated code, bounded by the caller's
  instruction budget (exact-mode slice limit), accumulator tracks
  retired guest instructions.
- **Supported**: shift-imm, add/sub reg/imm, mov/cmp/add/sub imm8,
  full ALU reg incl. shift-by-register (ARMv5 amount rules), hi-reg
  add/cmp/mov incl. pc, BX/BLX reg, BL/BLX pair, push/pop incl. lr/pc,
  ldr pc-relative, ld/st reg/imm/sp, add pc/sp, add/sub sp,
  ldmia/stmia, bcond, b. Unsupported: swi/bkpt/undef, ARM blocks.
- **Exit packing**: u64 = next_pc | n<<32, bit 63 resume,
  bit 62 set-mode, bit 61 thumb value (BX/BLX/pop-pc mode switches).

## Executable memory on Android

Stock Android `untrusted_app` allows JIT execmem (AOSP sepolicy
`allow appdomain self:process execmem`). Primary path:
`memfd_create` (MFD_CLOEXEC|MFD_EXEC, retry without MFD_EXEC) with dual
MAP_SHARED mappings — RW alias for emission, RX alias for execution,
true W^X, no mprotect flips. The fd is closed right after mmap
(mappings keep the file alive) so thousands of blocks cannot exhaust
the fd table. Fallback: anonymous RW → mprotect RX. Final fallback:
interpreter. A probe block is compiled and executed before first use;
any failure disables the JIT cleanly. Icache flush follows CTR_EL0
IDC/DIC and line sizes (dc cvau / dsb ish / ic ivau / dsb ish / isb).
`C3EMU_JIT=0` disables; `C3EMU_JIT_MEMFD=0` forces the anon path
(qemu-user TCG cache is incoherent across aliases).

## Verification

- Encodings verified against NDK clang/llvm-objdump.
- Differential tests under qemu-aarch64 (interpreter vs JIT, regs +
  flags + icount + memory identical): bench loop, sum/adc, byte copy,
  ALU shifts/logical/mul, ldm/stm, BL+push/pop, shift-by-register
  (amounts wrapping past 255), hi-reg/SP.
- Bench loop under qemu: interpreter ~15 MIPS, JIT ~180–230 MIPS
  (11–19x; qemu TCG ratio, not phone MIPS).
- Firmware boot (RM-709 08.75, scripted centre-key, exact mode):
  - First 200M insns: 84.1% of instructions executed in JIT code.
  - Full 2B insns to home screen: 47.1% in JIT code (ARM-mode share
    grows later), 28388 compilations, framebuffer byte-identical to
    the x86 interpreter and to the no-JIT aarch64 run.
- Bugs found by differential/boot testing and fixed: return-value
  packing, CPSR mask movk hw, TlbFast repr(C), push-lr scratch
  clobber (mem_access uses w9/w10/x11/w12), BL suffix skipping,
  mode bits leaking into instruction count, memfd fd exhaustion.

## v1.3 (Aleph: v1.2 still very slow, other games stuck)

- **Block chaining**: static exits branch through a patchable slot
  straight into the successor block body; guest r0-r7, flags,
  insn accumulator and remaining budget stay in host registers
  across blocks (prologue/epilogue only at dispatcher entry/exit).
  Each body first checks a baked "world" counter (bumped on TLB
  flush / SMC / hook change) and the remaining budget; stale or
  budget-starved chains exit cleanly to the dispatcher.
  Cross-mode exits (BLX) still go through the dispatcher.
  `C3EMU_JIT_CHAIN=0` disables patching (diagnostic).
- **ARM blocks compile too** (`cpu/jit_arm.rs`, same chaining ABI):
  all DP ops incl. barrel shifter + conditional execution, MUL/MLA,
  LDR/STR/halfword, LDM/STM, B/BL/BX/BLX. Rejected to interpreter:
  coprocessor/SWI/MSR/CLZ/DSP/SWP, long multiply, LDRD/STRD,
  pc-as-destination-with-S, LDM base-in-list, user-mode LDM/STM.
- **Hot threshold 32 -> 4** and one **32 MB code arena** (bump
  allocated, memfd dual-alias W^X primary, anonymous fallback)
  instead of a 4 KB mmap pair per block.
- **Visible JIT status**: header green PASS gains
  `JIT ON <pct>% · <n> blk ·M` (memfd) / `·A` (anonymous) /
  `JIT OFF`, polled ~1.5 s, so a phone screenshot proves whether
  JIT is really enabled on the Samsung and which arena path won.
- **Stuck-games bug fixed**: Thumb `ldmia` with the base register
  in the list loaded the base first; a TLB miss part-way then
  resumed in the interpreter, which redoes the whole instruction
  from regs[rb] -- by then holding a loaded value, not the base.
  That corrupted registers and stuck games (found by bisecting a
  firmware-boot divergence at icount 1,645,890: JIT regs zeroed,
  data abort at 3,252,764). Base register now loads last, so a
  miss always resumes with the original base intact.

## Honest limits

- Full speed is **not** claimed until Aleph's phone test: install
  v1.3 over v1.2, POWER, screenshot the header JIT status, Bounce
  Tales timer vs the old 0:03->0:08-in-22 s video, Fast mode on,
  and retry the other games that stuck.
