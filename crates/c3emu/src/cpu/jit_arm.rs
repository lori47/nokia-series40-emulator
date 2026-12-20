//! ARM-mode (32-bit) -> AArch64 dynarec emitter, companion to `jit.rs`
//! (Thumb). Self-contained: encoding helpers are duplicated from `jit.rs`
//! on purpose so this file can be integrated without touching it.
//!
//! ## Chaining ABI (v2, shared with the Thumb side)
//!
//! Register state inside generated code (identical to `jit.rs`):
//!   w20-w27  guest r0-r7        w14  guest NZCV shadow (bits 31..28)
//!   x16      &guest regs[0]     w17  TLB tag base
//!   x28      TLB fast array     x19  JitCtx*
//!   w13      retired-insn accumulator (across chained blocks)
//!   w15      remaining insn budget (across chained blocks)
//!   w8-w12   scratch (no calls are made)
//!
//! Entry A (offset 0, called from Rust with x0 = JitCtx*): prologue saves
//! callee-saved x19-x28, loads the state above (w13 = 0, w15 = budget),
//! then falls into the body.
//!
//! Body entry B (`body_off` words): assumes the register state above, so a
//! predecessor block can branch straight here (chaining). First it checks
//! world validity: `*ctx.world_ptr` must equal the 64-bit immediate at
//! `world_imm_off` (emitted as the placeholder `0xFFFF_FFFF_FFFF_FFFF`;
//! the integrator patches in the real world value and refreshes it when
//! the world changes). Mismatch exits STALE. Then `w15 >= block_len` is
//! checked (guaranteed on Rust entry, not on chained entry); too small
//! exits with next_pc = va, n = w13.
//!
//! JitCtx layout (integrator must extend `jit::JitCtx` with `world_ptr`):
//!   regs* +0, cpsr* +8, tlbf* +16, tag_base u32 +24, budget u32 +28,
//!   scratch u32 +32, pad +36, world_ptr u64* +40.
//! `scratch` is used as a spill slot inside ldr/str/ldm/stm (base/start
//! address); `pad` is untouched.
//!
//! Return value packs `x0 = next_pc | (n << 32)` where `n` low bits are
//! guest insns retired (including chained predecessors, via w13) and:
//!   bit 31 of the high word (x0 bit 63) RESUME: interpreter must execute
//!     at next_pc; that instruction has not run (TLB miss / MMIO).
//!   bit 30 SET_THUMB, bit 29 THUMB_VAL: set Thumb mode on exit.
//!   bit 28 STALE: world changed; nothing in this block ran (n = w13).
//!
//! Static exits (B/BL/fallthrough to a known ARM target) emit inline:
//! `w13 += n; w15 -= n; b <rust-exit trampoline>`. The branch word is a
//! patch slot (recorded in `patches`): the integrator may overwrite it
//! with a branch to the successor block's body (same arena, B range) to
//! chain. Only ARM targets get patch slots; Thumb targets (BLX imm)
//! always go through the Rust exit with SET_THUMB|THUMB_VAL. A
//! conditional B mid-block is a side exit the same way (taken = static
//! exit with n = idx+1, fallthrough continues in-block); a conditional
//! terminal instruction (B/BL/BX/BLX/ldr-pc/ldm-pc/DP-pc) falls through
//! to the fallthrough static exit when its condition fails.
//!
//! Dynamic exits (BX/BLX reg, ldr pc, ldm pc, DP writing pc): pc value in
//! w9, `w13 += n; w15 -= n`, w0 = w9 (bit 0 as-is; integrator masks),
//! w1 = w13 | SET_THUMB | (pc bit0 << 29) for the interworking forms;
//! DP-to-pc does not interwork (interpreter `w()`), so it masks bit 1..0
//! itself and sets no mode bits.
//!
//! Memory ops inline the interpreter's TLB fast path exactly like
//! `jit.rs::mem_access` (tlbf entry 16 B: rtag +0, wtag +4, host +8;
//! index = (va >> 12) & 0xFFF; tag = (va >> 12) | w17; page offset must
//! be < 4096 - size; stores check wtag only). A miss exits RESUME at
//! that instruction. Writeback/base updates happen LAST, after the
//! access, so a resume re-executes the instruction idempotently; for
//! ldm/stm every address is derived from the start address saved in
//! ctx.scratch, never from a register the instruction itself writes
//! (ldm with the base in the load list is rejected for this reason).
//!
//! ## Supported subset (anything else rejects the whole block)
//! - Data processing imm / reg-imm-shift / reg-reg-shift: AND EOR SUB
//!   RSB ADD ADC SBC RSC TST TEQ CMP CMN ORR MOV BIC MVN, barrel shifter
//!   LSL/LSR/ASR/ROR/RRX, S-bit flag semantics incl. shifter carry
//!   (matching `arm.rs::data_proc`/`shift_imm`/`shift_reg`). pc operand
//!   reads pc+8 (pc+12 for reg-shifted rn/rm, as in the interpreter).
//!   rd = 15 with S = 0 is a dynamic exit; rd = 15 with S = 1 (SPSR
//!   restore) is rejected. rs = 15 rejected.
//! - MUL/MLA (incl. S: NZ set, CV preserved). rd = 15 rejected.
//! - LDR/STR/LDRB/STRB imm12 or shifted-reg offset, pre/post index,
//!   up/down, writeback (base last; load with rd == rn + writeback
//!   rejected; rn = 15 literal loads ok, writeback to pc rejected;
//!   rd = 15 load = dynamic interworking exit, rd = 15 store stores
//!   pc+8). LDRT/STRT (post-index with W) rejected.
//! - LDRH/STRH/LDRSB/LDRSH imm8 or reg offset, same addressing rules
//!   (rd = 15 rejected). LDRD/STRD rejected.
//! - LDM/STM IA/IB/DA/DB, writeback, any register list incl. pc
//!   (ldm pc = dynamic interworking exit; stm pc stores pc+8).
//!   S bit (^), empty list, rn = 15, and ldm with rn in the list are
//!   rejected.
//! - B/BL (conditional or not; BL sets lr = pc+4 only when taken),
//!   BX/BLX/BXJ register, BLX immediate (Thumb target, Rust exit).
//! - Conditional execution on everything above: cond != AL emits
//!   `msr nzcv, x14; b.!cond skip` around the instruction body. w14 is
//!   the flag source of truth; host NZCV is reloaded before every
//!   condition check and before ADC/SBC/RSC.
//! Rejected: coprocessor (incl. PLD), SWI, BKPT, MRS/MSR, CLZ, DSP ops
//! (QADD/SMLA/...), SWP, long multiplies, undefined encodings, cond=15
//! other than BLX imm.

const WZR: u32 = 31;
fn gr(r: u32) -> u32 {
    20 + r // guest r0-r7 -> w20-w27
}

// ----- A64 emitter (duplicated from jit.rs) ----------------------------------

struct Emit {
    code: Vec<u32>,
    /// (position, label, kind) kind: 0 = b, 1..=16 = b.cond(cond+1)
    fixups: Vec<(usize, usize, u32)>,
    labels: Vec<Option<usize>>,
}

impl Emit {
    fn new() -> Self {
        Emit { code: Vec::with_capacity(256), fixups: Vec::new(), labels: Vec::new() }
    }
    fn label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }
    fn place(&mut self, l: usize) {
        self.labels[l] = Some(self.code.len());
    }
    fn w(&mut self, insn: u32) {
        self.code.push(insn);
    }
    fn b(&mut self, l: usize) {
        self.fixups.push((self.code.len(), l, 0));
        self.w(0x1400_0000);
    }
    fn bcond(&mut self, cond: u32, l: usize) {
        self.fixups.push((self.code.len(), l, cond + 1));
        self.w(0x5400_0000 | cond);
    }
    fn finish(mut self) -> Vec<u32> {
        for (pos, l, kind) in self.fixups {
            let target = self.labels[l].expect("unplaced label") as i64;
            let off = target - pos as i64;
            self.code[pos] = if kind == 0 {
                0x1400_0000 | (off as u32 & 0x03FF_FFFF)
            } else {
                0x5400_0000 | (((off as u32) & 0x7_FFFF) << 5) | (kind - 1)
            };
        }
        self.code
    }
}

// Encoding helpers (same as jit.rs; extras verified against clang).
fn add_imm(rd: u32, rn: u32, imm: u32) -> u32 { 0x1100_0000 | (imm << 10) | (rn << 5) | rd }
fn sub_imm(rd: u32, rn: u32, imm: u32) -> u32 { 0x5100_0000 | (imm << 10) | (rn << 5) | rd }
fn subs_imm(rd: u32, rn: u32, imm: u32) -> u32 { 0x7100_0000 | (imm << 10) | (rn << 5) | rd }
fn add_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x0B00_0000 | (rm << 16) | (rn << 5) | rd }
fn sub_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x4B00_0000 | (rm << 16) | (rn << 5) | rd }
fn adds_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x2B00_0000 | (rm << 16) | (rn << 5) | rd }
fn subs_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x6B00_0000 | (rm << 16) | (rn << 5) | rd }
fn adcs(rd: u32, rn: u32, rm: u32) -> u32 { 0x3A00_0000 | (rm << 16) | (rn << 5) | rd }
fn sbcs(rd: u32, rn: u32, rm: u32) -> u32 { 0x7A00_0000 | (rm << 16) | (rn << 5) | rd }
fn and_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x0A00_0000 | (rm << 16) | (rn << 5) | rd }
fn ands_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x6A00_0000 | (rm << 16) | (rn << 5) | rd }
fn orr_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x2A00_0000 | (rm << 16) | (rn << 5) | rd }
fn eor_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x4A00_0000 | (rm << 16) | (rn << 5) | rd }
fn bic_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x0A20_0000 | (rm << 16) | (rn << 5) | rd }
fn orn_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x2A20_0000 | (rm << 16) | (rn << 5) | rd }
fn mov_reg(rd: u32, rm: u32) -> u32 { orr_reg(rd, WZR, rm) }
fn mul(rd: u32, rn: u32, rm: u32) -> u32 { 0x1B00_7C00 | (rm << 16) | (rn << 5) | rd }
fn madd(rd: u32, rn: u32, rm: u32, ra: u32) -> u32 {
    0x1B00_0000 | (rm << 16) | (ra << 10) | (rn << 5) | rd
}
fn movz(rd: u32, imm16: u32, hw: u32) -> u32 { 0x5280_0000 | (hw << 21) | (imm16 << 5) | rd }
fn movk(rd: u32, imm16: u32, hw: u32) -> u32 { 0x7280_0000 | (hw << 21) | (imm16 << 5) | rd }
fn movz64(rd: u32, imm16: u32, hw: u32) -> u32 { 0xD280_0000 | (hw << 21) | (imm16 << 5) | rd }
fn movk64(rd: u32, imm16: u32, hw: u32) -> u32 { 0xF280_0000 | (hw << 21) | (imm16 << 5) | rd }
fn ldr_w(rd: u32, rn: u32, off: u32) -> u32 { 0xB940_0000 | ((off / 4) << 10) | (rn << 5) | rd }
fn str_w(rs: u32, rn: u32, off: u32) -> u32 { 0xB900_0000 | ((off / 4) << 10) | (rn << 5) | rs }
fn ldr_x(rd: u32, rn: u32, off: u32) -> u32 { 0xF940_0000 | ((off / 8) << 10) | (rn << 5) | rd }
fn ubfm(rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    0x5300_0000 | (immr << 16) | (imms << 10) | (rn << 5) | rd
}
fn sbfm(rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    0x1300_0000 | (immr << 16) | (imms << 10) | (rn << 5) | rd
}
fn lsl_imm(rd: u32, rn: u32, s: u32) -> u32 { ubfm(rd, rn, (32 - s) & 31, 31 - s) }
fn lsr_imm(rd: u32, rn: u32, s: u32) -> u32 { ubfm(rd, rn, s, 31) }
fn asr_imm(rd: u32, rn: u32, s: u32) -> u32 { sbfm(rd, rn, s, 31) }
fn ubfx(rd: u32, rn: u32, lsb: u32, width: u32) -> u32 { ubfm(rd, rn, lsb, lsb + width - 1) }
fn ror_imm(rd: u32, rn: u32, s: u32) -> u32 {
    // extr rd, rn, rn, #s
    0x1380_0000 | (rn << 16) | (s << 10) | (rn << 5) | rd
}
fn cmp_reg(rn: u32, rm: u32) -> u32 { subs_reg(WZR, rn, rm) }
fn cmp_imm(rn: u32, imm: u32) -> u32 { subs_imm(WZR, rn, imm) }
fn shiftv(ty: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    // lslv/lsrv/asrv/rorv (ty 0..3)
    0x1AC0_2000 | (ty << 10) | (rm << 16) | (rn << 5) | rd
}
const MRS_NZCV_W14: u32 = 0xD53B_420E;
const MSR_NZCV_X14: u32 = 0xD51B_420E;
const RET: u32 = 0xD65F_03C0;

impl Emit {
    fn mov32(&mut self, rd: u32, v: u32) {
        self.w(movz(rd, v & 0xFFFF, 0));
        if v >> 16 != 0 {
            self.w(movk(rd, v >> 16, 1));
        }
    }
    /// w14 = host NZCV (after adds/subs/adcs/sbcs).
    fn flags_from_host(&mut self) {
        self.w(MRS_NZCV_W14);
    }
    /// Set N,Z from rd, C from w12 (already at bit 29), preserve V.
    /// Scratch w8/w10; rd must not be w8/w10/w12.
    fn set_nzc_w12(&mut self, rd: u32) {
        self.w(ands_reg(WZR, rd, rd));
        self.w(0xD53B_4208); // mrs x8, nzcv
        self.w(movz(10, 0xC000, 1));
        self.w(and_reg(8, 8, 10));
        self.w(orr_reg(8, 8, 12));
        self.w(movz(10, 0x1000, 1)); // V bit
        self.w(and_reg(14, 14, 10));
        self.w(orr_reg(14, 14, 8));
    }
    /// Set N,Z from rd, preserve C,V. Scratch w8/w10.
    fn set_nz(&mut self, rd: u32) {
        self.w(ands_reg(WZR, rd, rd));
        self.w(0xD53B_4208); // mrs x8, nzcv
        self.w(movz(10, 0xC000, 1));
        self.w(and_reg(8, 8, 10));
        self.w(movz(10, 0x3000, 1)); // C,V bits
        self.w(and_reg(14, 14, 10));
        self.w(orr_reg(14, 14, 8));
    }
    /// w12 = old C at bit 29 (shifter carry = flag C).
    fn carry_from_shadow(&mut self) {
        self.w(movz(12, 0x2000, 1));
        self.w(and_reg(12, 14, 12));
    }
}

// ----- validation ------------------------------------------------------------

/// Why an ARM block cannot compile (first unsupported op), for stats:
/// 0 coprocessor/swi/bkpt/misc (mrs/msr/clz/dsp/swap/undef/cond=15),
/// 1 long multiply / ldrd/strd, 2 pc used where unsupported (DP S-bit
/// rd=15, mul/halfword rd=15, rs=15, writeback to pc),
/// 3 ldm/stm unsupported (S bit, empty list, rn=15, ldm base in list),
/// 4 addressing unsupported (ldrt/strt, load rd==rn with writeback),
/// 5 other (empty / over-long block). None = supported.
/// Mirrors `emit_arm` exactly (same validator).
pub(super) fn reject_reason_arm(ops: &[u32]) -> Option<usize> {
    if ops.is_empty() || ops.len() > 64 {
        return Some(5);
    }
    ops.iter().find_map(|&i| validate(i))
}

fn validate(i: u32) -> Option<usize> {
    let cond = i >> 28;
    if cond == 0xF {
        // BLX immediate only; PLD and the rest are rejected.
        return if (i >> 25) & 7 == 5 { None } else { Some(0) };
    }
    let rn = (i >> 16) & 0xF;
    let rd = (i >> 12) & 0xF;
    match (i >> 25) & 7 {
        0 => {
            if i & 0x90 == 0x90 {
                let sh = (i >> 5) & 3;
                if sh == 0 {
                    if i & 0x0F00_0000 == 0x0100_0000 {
                        Some(0) // SWP/SWPB
                    } else if i & (1 << 23) != 0 {
                        Some(1) // UMULL/UMLAL/SMULL/SMLAL
                    } else if rn == 15 {
                        Some(2) // MUL/MLA rd (bits 19..16) = pc
                    } else {
                        None
                    }
                } else {
                    // halfword / signed / doubleword transfer
                    let l = i & (1 << 20) != 0;
                    if !l && sh != 1 {
                        return Some(1); // LDRD / STRD
                    }
                    let wb = i & (1 << 24) == 0 || i & (1 << 21) != 0;
                    if rd == 15 || (rn == 15 && wb) {
                        Some(2)
                    } else if l && wb && rd == rn {
                        Some(4)
                    } else {
                        None
                    }
                }
            } else if i & 0x0190_0000 == 0x0100_0000 {
                // misc: BX / BXJ / BLX register only
                match i & 0x0FFF_FFF0 {
                    0x012F_FF10 | 0x012F_FF20 | 0x012F_FF30 => None,
                    _ => Some(0),
                }
            } else {
                validate_dp(i)
            }
        }
        1 => {
            if i & 0x0190_0000 == 0x0100_0000 {
                Some(0) // MSR imm / undef
            } else {
                validate_dp(i)
            }
        }
        2 | 3 => {
            if (i >> 25) & 7 == 3 && i & 0x10 != 0 {
                return Some(0); // undef
            }
            let p = i & (1 << 24) != 0;
            let wb_bit = i & (1 << 21) != 0;
            let l = i & (1 << 20) != 0;
            if !p && wb_bit {
                return Some(4); // LDRT/STRT user-mode transfer
            }
            let wb = !p || wb_bit;
            if rn == 15 && wb {
                Some(2)
            } else if l && wb && rd == rn {
                Some(4)
            } else {
                None
            }
        }
        4 => {
            let list = i & 0xFFFF;
            let l = i & (1 << 20) != 0;
            if i & (1 << 22) != 0 || list == 0 || rn == 15 || (l && list & (1 << rn) != 0) {
                Some(3)
            } else {
                None
            }
        }
        5 => None, // B / BL
        _ => Some(0), // coprocessor / SWI
    }
}

fn validate_dp(i: u32) -> Option<usize> {
    let op = (i >> 21) & 0xF;
    let s = i & (1 << 20) != 0;
    let rd = (i >> 12) & 0xF;
    let writes = !matches!(op, 0x8..=0xB); // TST/TEQ/CMP/CMN write nothing
    if writes && rd == 15 && s {
        return Some(2); // movs pc,... = SPSR restore
    }
    if (i >> 25) & 7 == 0 && i & 0x10 != 0 && (i >> 8) & 0xF == 15 {
        return Some(2); // register shift amount from pc (interp reads stale regs[15])
    }
    None
}

// ----- block compiler --------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum MemKind {
    Ldr,
    Str,
    Ldrb,
    Strb,
    Ldrh,
    Strh,
    Ldrsb,
    Ldrsh,
}

impl MemKind {
    fn size(self) -> u32 {
        match self {
            MemKind::Ldr | MemKind::Str => 4,
            MemKind::Ldrh | MemKind::Strh | MemKind::Ldrsh => 2,
            _ => 1,
        }
    }
    fn is_store(self) -> bool {
        matches!(self, MemKind::Str | MemKind::Strb | MemKind::Strh)
    }
    fn insn(self, reg: u32) -> u32 {
        // ldr/str [x9] with reg as rt
        let base = match self {
            MemKind::Ldr => 0xB940_0000,
            MemKind::Str => 0xB900_0000,
            MemKind::Ldrb => 0x3940_0000,
            MemKind::Strb => 0x3900_0000,
            MemKind::Ldrh => 0x7940_0000,
            MemKind::Strh => 0x7900_0000,
            MemKind::Ldrsb => 0x39C0_0000,
            MemKind::Ldrsh => 0x79C0_0000,
        };
        base | (9 << 5) | reg
    }
}

enum Tramp {
    Stale,
    Budget,
    Resume(usize),              // insn idx
    Static(u32, Option<bool>),  // target, mode to set on Rust exit
}

struct Compiler {
    e: Emit,
    va: u32,
    len: usize,
    tramps: Vec<(usize, Tramp)>, // (label, kind)
    resume_labels: Vec<Option<usize>>,
    patches: Vec<(u32, usize, bool)>,
    epilogue: usize,
}

impl Compiler {
    fn tramp(&mut self, t: Tramp) -> usize {
        let label = self.e.label();
        self.tramps.push((label, t));
        label
    }

    /// Static exit to a known target: account n insns in w13/w15, then a
    /// patchable branch to the Rust-exit trampoline. ARM targets are
    /// recorded as patch slots (integrator may chain); Thumb targets
    /// (mode = Some(true)) are not.
    fn static_exit(&mut self, target: u32, n: u32, mode: Option<bool>) {
        self.e.w(add_imm(13, 13, n));
        self.e.w(sub_imm(15, 15, n));
        let label = self.tramp(Tramp::Static(target, mode));
        if mode != Some(true) {
            self.patches.push((target, self.e.code.len(), false));
        }
        self.e.b(label);
    }

    /// Dynamic exit: target pc in w9 (bit 0 as-is). `interwork` sets
    /// SET_THUMB/THUMB_VAL from pc bit 0 (BX/ldr-pc/ldm-pc); DP-to-pc
    /// passes false (caller already masked the target).
    fn dynamic_exit(&mut self, n: u32, interwork: bool) {
        let e = &mut self.e;
        e.w(add_imm(13, 13, n));
        e.w(sub_imm(15, 15, n));
        e.w(mov_reg(0, 9));
        e.w(mov_reg(1, 13));
        if interwork {
            e.w(ubfx(10, 9, 0, 1));
            e.w(lsl_imm(10, 10, 29)); // THUMB_VAL
            e.w(orr_reg(1, 1, 10));
            e.w(movz(10, 0x4000, 1)); // SET_THUMB
            e.w(orr_reg(1, 1, 10));
        }
        e.b(self.epilogue);
    }

    /// w9 = guest virtual address. TLB fast-path check + access;
    /// miss branches to the resume trampoline for instruction `idx`.
    /// Clobbers w9/w10/w11/w12 (x9/x10/x11). `reg` must not be those.
    fn mem_access(&mut self, idx: usize, kind: MemKind, reg: u32) {
        let miss = match self.resume_labels[idx] {
            Some(l) => l,
            None => {
                let l = self.tramp(Tramp::Resume(idx));
                self.resume_labels[idx] = Some(l);
                l
            }
        };
        let e = &mut self.e;
        e.w(ubfx(10, 9, 12, 12)); // index
        e.w(0x8B00_0000 | (10 << 16) | (4 << 10) | (28 << 5) | 10); // add x10,x28,x10,lsl#4
        e.w(ldr_w(11, 10, if kind.is_store() { 4 } else { 0 })); // wtag/rtag
        e.w(lsr_imm(12, 9, 12));
        e.w(orr_reg(12, 12, 17)); // tag
        e.w(cmp_reg(11, 12));
        e.bcond(1, miss); // b.ne
        e.w(0x1200_0000 | (11 << 10) | (9 << 5) | 11); // and w11,w9,#0xfff
        e.w(cmp_imm(11, 4096 - kind.size()));
        e.bcond(8, miss); // b.hi
        e.w(ldr_x(10, 10, 8)); // host page
        e.w(0x8B00_0000 | (11 << 16) | (10 << 5) | 9); // add x9,x10,x11
        e.w(kind.insn(reg));
    }

    /// dst = guest reg r; r = 15 reads `pc_val` (pc+8 or pc+12).
    fn load_guest(&mut self, dst: u32, r: u32, pc_val: u32) {
        match r {
            0..=7 => self.e.w(mov_reg(dst, gr(r))),
            15 => self.e.mov32(dst, pc_val),
            _ => self.e.w(ldr_w(dst, 16, 4 * r)),
        }
    }

    /// guest reg r (never 15) = src.
    fn store_guest(&mut self, src: u32, r: u32) {
        if r < 8 {
            if src != gr(r) {
                self.e.w(mov_reg(gr(r), src));
            }
        } else {
            self.e.w(str_w(src, 16, 4 * r));
        }
    }

    /// Wrap an instruction body in its condition check. Returns the skip
    /// label to place after the body, or None for AL.
    fn cond_begin(&mut self, cond: u32) -> Option<usize> {
        if cond == 0xE {
            return None;
        }
        let skip = self.e.label();
        self.e.w(MSR_NZCV_X14);
        self.e.bcond(cond ^ 1, skip);
        Some(skip)
    }
    fn cond_end(&mut self, skip: Option<usize>) {
        if let Some(l) = skip {
            self.e.place(l);
        }
    }

    fn insn(&mut self, idx: usize, i: u32) {
        let pc = self.va.wrapping_add(4 * idx as u32);
        let cond = i >> 28;
        if cond == 0xF {
            // BLX immediate (only cond=15 form that validates)
            let off = (((i << 8) as i32) >> 6) as u32 | ((i >> 23) & 2);
            let target = pc.wrapping_add(8).wrapping_add(off);
            self.e.mov32(10, pc.wrapping_add(4)); // lr
            self.e.w(str_w(10, 16, 56));
            self.static_exit(target, idx as u32 + 1, Some(true));
            return;
        }
        let skip = self.cond_begin(cond);
        match (i >> 25) & 7 {
            0 if i & 0x90 == 0x90 => {
                if (i >> 5) & 3 == 0 {
                    self.mul(idx, i, pc);
                } else {
                    self.halfword(idx, i, pc);
                }
            }
            0 if i & 0x0190_0000 == 0x0100_0000 => {
                // BX / BXJ / BLX register
                if i & 0x0FFF_FFF0 == 0x012F_FF30 {
                    self.e.mov32(10, pc.wrapping_add(4)); // lr
                    self.e.w(str_w(10, 16, 56));
                }
                self.load_guest(9, i & 0xF, pc.wrapping_add(8));
                self.dynamic_exit(idx as u32 + 1, true);
            }
            0 | 1 => self.data_proc(idx, i, pc),
            2 | 3 => self.ldr_str(idx, i, pc),
            4 => self.ldm_stm(idx, i, pc),
            _ => {
                // B / BL
                let off = (((i << 8) as i32) >> 6) as u32;
                let target = pc.wrapping_add(8).wrapping_add(off);
                if i & (1 << 24) != 0 {
                    self.e.mov32(10, pc.wrapping_add(4)); // lr
                    self.e.w(str_w(10, 16, 56));
                }
                self.static_exit(target, idx as u32 + 1, None);
            }
        }
        self.cond_end(skip);
    }

    /// Operand 2 into w10, shifter carry into w12 (bit 29).
    /// Clobbers w8/w10/w11/w12; w9 (rn value) is preserved.
    fn operand2(&mut self, i: u32, pc: u32) {
        let e = &mut self.e;
        if (i >> 25) & 7 == 1 {
            // rotated imm8
            let rot = ((i >> 8) & 0xF) * 2;
            let v = (i & 0xFF).rotate_right(rot);
            e.mov32(10, v);
            if rot == 0 {
                e.carry_from_shadow();
            } else if v >> 31 != 0 {
                e.w(movz(12, 0x2000, 1));
            } else {
                e.w(mov_reg(12, WZR));
            }
            return;
        }
        let rm = i & 0xF;
        let ty = (i >> 5) & 3;
        if i & 0x10 == 0 {
            // shift by immediate; rm pc reads pc+8
            self.load_guest(10, rm, pc.wrapping_add(8));
            let amt = (i >> 7) & 31;
            let e = &mut self.e;
            match (ty, amt) {
                (0, 0) => e.carry_from_shadow(),
                (0, _) => {
                    e.w(ubfx(12, 10, 32 - amt, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(lsl_imm(10, 10, amt));
                }
                (1, 0) => {
                    e.w(ubfx(12, 10, 31, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(mov_reg(10, WZR));
                }
                (1, _) => {
                    e.w(ubfx(12, 10, amt - 1, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(lsr_imm(10, 10, amt));
                }
                (2, 0) => {
                    e.w(ubfx(12, 10, 31, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(asr_imm(10, 10, 31));
                }
                (2, _) => {
                    e.w(ubfx(12, 10, amt - 1, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(asr_imm(10, 10, amt));
                }
                (_, 0) => {
                    // RRX: carry out = bit 0, carry in -> bit 31
                    e.w(ubfx(12, 10, 0, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(ubfx(8, 14, 29, 1));
                    e.w(lsl_imm(8, 8, 31));
                    e.w(lsr_imm(10, 10, 1));
                    e.w(orr_reg(10, 10, 8));
                }
                _ => {
                    e.w(ubfx(12, 10, amt - 1, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(ror_imm(10, 10, amt));
                }
            }
        } else {
            // shift by register; rm pc reads pc+12, amount = rs & 0xFF.
            // w10 = value, w11 = amount, w8 scratch, w12 = carry<<29.
            self.load_guest(10, rm, pc.wrapping_add(12));
            self.load_guest(11, (i >> 8) & 0xF, pc.wrapping_add(12));
            let e = &mut self.e;
            e.w(ubfx(11, 11, 0, 8));
            let done = e.label();
            let amt0 = e.label();
            e.w(cmp_imm(11, 0));
            e.bcond(0, amt0); // b.eq: value unchanged, carry = old C
            match ty {
                0 | 1 => {
                    let edge = e.label();
                    let zero = e.label();
                    e.w(cmp_imm(11, 32));
                    e.bcond(8, zero); // b.hi: amt>32 -> 0, C=0
                    e.bcond(0, edge); // b.eq: amt=32
                    if ty == 0 {
                        e.w(movz(8, 32, 0));
                        e.w(sub_reg(8, 8, 11));
                    } else {
                        e.w(sub_imm(8, 11, 1));
                    }
                    e.w(shiftv(1, 12, 10, 8)); // lsrv w12,w10,w8
                    e.w(ubfx(12, 12, 0, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(shiftv(ty, 10, 10, 11));
                    e.b(done);
                    e.place(edge);
                    e.w(ubfx(12, 10, if ty == 0 { 0 } else { 31 }, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(mov_reg(10, WZR));
                    e.b(done);
                    e.place(zero);
                    e.w(mov_reg(12, WZR));
                    e.w(mov_reg(10, WZR));
                    e.b(done);
                }
                2 => {
                    let big = e.label();
                    e.w(cmp_imm(11, 32));
                    e.bcond(2, big); // b.hs: amt>=32 sign fill, C=sign
                    e.w(sub_imm(8, 11, 1));
                    e.w(shiftv(1, 12, 10, 8));
                    e.w(ubfx(12, 12, 0, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(shiftv(2, 10, 10, 11));
                    e.b(done);
                    e.place(big);
                    e.w(ubfx(12, 10, 31, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(asr_imm(10, 10, 31));
                    e.b(done);
                }
                _ => {
                    let r0 = e.label();
                    e.w(ubfx(8, 11, 0, 5)); // r = amt & 31
                    e.w(cmp_imm(8, 0));
                    e.bcond(0, r0);
                    e.w(sub_imm(12, 8, 1));
                    e.w(shiftv(1, 12, 10, 12));
                    e.w(ubfx(12, 12, 0, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.w(shiftv(3, 10, 10, 8));
                    e.b(done);
                    e.place(r0);
                    e.w(ubfx(12, 10, 31, 1));
                    e.w(lsl_imm(12, 12, 29));
                    e.b(done);
                }
            }
            e.place(amt0);
            e.carry_from_shadow();
            e.place(done);
        }
    }

    fn data_proc(&mut self, idx: usize, i: u32, pc: u32) {
        let op = (i >> 21) & 0xF;
        let s = i & (1 << 20) != 0;
        let rn = (i >> 16) & 0xF;
        let rd = (i >> 12) & 0xF;
        let writes = !matches!(op, 0x8..=0xB);
        // rn pc reads pc+12 with a register shift, else pc+8 (arm.rs).
        let reg_shift = (i >> 25) & 7 == 0 && i & 0x10 != 0;
        self.load_guest(9, rn, pc.wrapping_add(if reg_shift { 12 } else { 8 }));
        self.operand2(i, pc);
        // Result register: guest reg directly when low, else w11.
        let dst = if writes && rd < 8 { gr(rd) } else { 11 };
        let e = &mut self.e;
        match op {
            0x0 | 0x8 => e.w(and_reg(dst, 9, 10)),       // AND / TST
            0x1 | 0x9 => e.w(eor_reg(dst, 9, 10)),       // EOR / TEQ
            0xC => e.w(orr_reg(dst, 9, 10)),             // ORR
            0xD => e.w(mov_reg(dst, 10)),                // MOV
            0xE => e.w(bic_reg(dst, 9, 10)),             // BIC
            0xF => e.w(orn_reg(dst, WZR, 10)),           // MVN
            0x2 | 0xA => {
                // SUB / CMP
                e.w(if s { subs_reg(dst, 9, 10) } else { sub_reg(dst, 9, 10) });
            }
            0x3 => e.w(if s { subs_reg(dst, 10, 9) } else { sub_reg(dst, 10, 9) }), // RSB
            0x4 | 0xB => {
                // ADD / CMN
                e.w(if s { adds_reg(dst, 9, 10) } else { add_reg(dst, 9, 10) });
            }
            0x5 => {
                e.w(MSR_NZCV_X14); // ADC (carry in = old C, not shifter carry)
                e.w(adcs(dst, 9, 10));
            }
            0x6 => {
                e.w(MSR_NZCV_X14); // SBC
                e.w(sbcs(dst, 9, 10));
            }
            _ => {
                e.w(MSR_NZCV_X14); // RSC
                e.w(sbcs(dst, 10, 9));
            }
        }
        if s {
            if matches!(op, 0x0 | 0x1 | 0x8 | 0x9 | 0xC | 0xD | 0xE | 0xF) {
                e.set_nzc_w12(dst); // logical: NZ from result, C = shifter carry
            } else {
                e.flags_from_host(); // arithmetic: NZCV from A64
            }
        }
        if !writes {
            return;
        }
        if rd == 15 {
            // DP to pc, S=0 (S=1 rejected): no interworking, mask low bits.
            self.e.w(mov_reg(9, dst));
            self.e.w(movz(10, 3, 0));
            self.e.w(bic_reg(9, 9, 10));
            self.dynamic_exit(idx as u32 + 1, false);
        } else if dst == 11 {
            self.store_guest(11, rd);
        }
    }

    fn mul(&mut self, _idx: usize, i: u32, pc: u32) {
        let rd = (i >> 16) & 0xF;
        let rn = (i >> 12) & 0xF; // accumulate
        let rs = (i >> 8) & 0xF;
        let rm = i & 0xF;
        let s = i & (1 << 20) != 0;
        self.load_guest(9, rm, pc.wrapping_add(8));
        self.load_guest(10, rs, pc.wrapping_add(8));
        let dst = if rd < 8 { gr(rd) } else { 11 };
        if i & (1 << 21) != 0 {
            self.load_guest(8, rn, pc.wrapping_add(8));
            self.e.w(madd(dst, 9, 10, 8)); // MLA
        } else {
            self.e.w(mul(dst, 9, 10));
        }
        if s {
            self.e.set_nz(dst); // NZ set, CV preserved (arm.rs set_nz)
        }
        if dst == 11 {
            self.store_guest(11, rd);
        }
    }

    /// Shared ldr/str + halfword tail. On entry: w9 = base value,
    /// w10 = offset magnitude. Computes moved/addr, saves moved to
    /// ctx.scratch when writeback, accesses, writes base back LAST.
    fn ldst_tail(&mut self, idx: usize, i: u32, pc: u32, kind: MemKind) {
        let p = i & (1 << 24) != 0;
        let u = i & (1 << 23) != 0;
        let wb = !p || i & (1 << 21) != 0;
        let rn = (i >> 16) & 0xF;
        let rd = (i >> 12) & 0xF;
        // w11 = moved = base +/- offset
        self.e.w(if u { add_reg(11, 9, 10) } else { sub_reg(11, 9, 10) });
        if wb {
            self.e.w(str_w(11, 19, 32)); // ctx.scratch = moved
        }
        if p {
            self.e.w(mov_reg(9, 11)); // addr = moved; post-index addr = base (w9)
        }
        if kind.is_store() {
            // value captured before writeback (rd == rn stores original)
            self.load_guest(8, rd, pc.wrapping_add(8));
            self.mem_access(idx, kind, 8);
        } else {
            self.mem_access(idx, kind, 8); // load into w8
        }
        if wb {
            self.e.w(ldr_w(11, 19, 32));
            self.store_guest(11, rn); // base updated last: resume redoes
        }
        if !kind.is_store() {
            if rd == 15 {
                self.e.w(mov_reg(9, 8));
                self.dynamic_exit(idx as u32 + 1, true);
            } else {
                self.store_guest(8, rd);
            }
        }
    }

    fn ldr_str(&mut self, idx: usize, i: u32, pc: u32) {
        let byte = i & (1 << 22) != 0;
        let l = i & (1 << 20) != 0;
        let kind = match (l, byte) {
            (true, false) => MemKind::Ldr,
            (true, true) => MemKind::Ldrb,
            (false, false) => MemKind::Str,
            (false, true) => MemKind::Strb,
        };
        self.load_guest(9, (i >> 16) & 0xF, pc.wrapping_add(8));
        if (i >> 25) & 7 == 2 {
            self.e.mov32(10, i & 0xFFF);
        } else {
            // shifted register offset (immediate shift, carry discarded)
            self.load_guest(10, i & 0xF, pc.wrapping_add(8));
            let ty = (i >> 5) & 3;
            let amt = (i >> 7) & 31;
            let e = &mut self.e;
            match (ty, amt) {
                (0, 0) => {}
                (0, _) => e.w(lsl_imm(10, 10, amt)),
                (1, 0) => e.w(mov_reg(10, WZR)),
                (1, _) => e.w(lsr_imm(10, 10, amt)),
                (2, 0) => e.w(asr_imm(10, 10, 31)),
                (2, _) => e.w(asr_imm(10, 10, amt)),
                (_, 0) => {
                    // RRX offset uses flag C
                    e.w(ubfx(8, 14, 29, 1));
                    e.w(lsl_imm(8, 8, 31));
                    e.w(lsr_imm(10, 10, 1));
                    e.w(orr_reg(10, 10, 8));
                }
                _ => e.w(ror_imm(10, 10, amt)),
            }
        }
        self.ldst_tail(idx, i, pc, kind);
    }

    fn halfword(&mut self, idx: usize, i: u32, pc: u32) {
        let l = i & (1 << 20) != 0;
        let sh = (i >> 5) & 3;
        let kind = match (l, sh) {
            (true, 1) => MemKind::Ldrh,
            (true, 2) => MemKind::Ldrsb,
            (true, _) => MemKind::Ldrsh,
            _ => MemKind::Strh,
        };
        self.load_guest(9, (i >> 16) & 0xF, pc.wrapping_add(8));
        if i & (1 << 22) != 0 {
            self.e.mov32(10, ((i >> 4) & 0xF0) | (i & 0xF)); // imm8
        } else {
            self.load_guest(10, i & 0xF, pc.wrapping_add(8));
        }
        self.ldst_tail(idx, i, pc, kind);
    }

    fn ldm_stm(&mut self, idx: usize, i: u32, pc: u32) {
        let p = i & (1 << 24) != 0;
        let u = i & (1 << 23) != 0;
        let wb = i & (1 << 21) != 0;
        let l = i & (1 << 20) != 0;
        let rn = (i >> 16) & 0xF;
        let list = i & 0xFFFF;
        let n = list.count_ones();
        // start address -> ctx.scratch; new_base is start + const (below),
        // so no second spill slot is needed and addresses never depend on
        // a register this instruction writes.
        self.load_guest(9, rn, pc.wrapping_add(8));
        let (start_delta, wb_delta): (i32, i32) = match (p, u) {
            (false, true) => (0, 4 * n as i32),              // IA
            (true, true) => (4, 4 * (n as i32 - 1)),         // IB
            (false, false) => (-4 * n as i32 + 4, -4),       // DA
            (true, false) => (-4 * n as i32, 0),             // DB
        };
        if start_delta > 0 {
            self.e.w(add_imm(9, 9, start_delta as u32));
        } else if start_delta < 0 {
            self.e.w(sub_imm(9, 9, (-start_delta) as u32));
        }
        self.e.w(str_w(9, 19, 32)); // ctx.scratch = start
        let mut off = 0u32;
        for r in 0..16u32 {
            if list & (1 << r) == 0 {
                continue;
            }
            self.e.w(ldr_w(9, 19, 32));
            if off > 0 {
                self.e.w(add_imm(9, 9, off));
            }
            if l {
                if r < 8 {
                    self.mem_access(idx, MemKind::Ldr, gr(r));
                } else {
                    // high regs and pc stage through w8 (pc stays there
                    // until the dynamic exit; it is the last list entry)
                    self.mem_access(idx, MemKind::Ldr, 8);
                    if r != 15 {
                        self.store_guest(8, r);
                    }
                }
            } else if r < 8 {
                self.mem_access(idx, MemKind::Str, gr(r));
            } else {
                self.load_guest(8, r, pc.wrapping_add(8)); // pc stores pc+8
                self.mem_access(idx, MemKind::Str, 8);
            }
            off += 4;
        }
        if wb {
            // ldm with rn in list is rejected, so writeback never fights
            // a loaded value; stm stored the original base already.
            self.e.w(ldr_w(9, 19, 32));
            if wb_delta > 0 {
                self.e.w(add_imm(9, 9, wb_delta as u32));
            } else if wb_delta < 0 {
                self.e.w(sub_imm(9, 9, (-wb_delta) as u32));
            }
            self.store_guest(9, rn); // base updated last: resume redoes
        }
        if l && list & 0x8000 != 0 {
            self.e.w(mov_reg(9, 8)); // loaded pc
            self.dynamic_exit(idx as u32 + 1, true);
        }
    }
}

/// Emitted ARM block. `words[body_off..]` is the chained entry;
/// `words[world_imm_off..world_imm_off + 4]` is the movz/movk64 world
/// placeholder to patch; `patches` are (target_va, word offset,
/// target_thumb) static-exit branch slots the integrator may overwrite
/// with a branch to a successor body (target_thumb is always false:
/// Thumb targets are never recorded).
pub(super) struct ArmEmit {
    pub words: Vec<u32>,
    pub body_off: usize,
    pub world_imm_off: usize,
    pub patches: Vec<(u32, usize, bool)>,
}

/// Emit A64 code for an ARM block at `va` (raw instruction words).
/// None when any instruction is unsupported. Pure: testable on any host.
pub(super) fn emit_arm(va: u32, ops: &[u32]) -> Option<ArmEmit> {
    if reject_reason_arm(ops).is_some() {
        return None;
    }
    let mut c = Compiler {
        e: Emit::new(),
        va,
        len: ops.len(),
        tramps: Vec::new(),
        resume_labels: vec![None; ops.len()],
        patches: Vec::new(),
        epilogue: 0,
    };
    c.epilogue = c.e.label();
    let e = &mut c.e;
    // Entry A prologue: save callee-saved, load guest state.
    e.w(0xA9BB_53F3); // stp x19,x20,[sp,#-80]!
    e.w(0xA901_5BF5); // stp x21,x22,[sp,#16]
    e.w(0xA902_63F7); // stp x23,x24,[sp,#32]
    e.w(0xA903_6BF9); // stp x25,x26,[sp,#48]
    e.w(0xA904_73FB); // stp x27,x28,[sp,#64]
    e.w(0xAA00_03F3); // mov x19, x0 (ctx)
    e.w(ldr_x(16, 19, 0)); // regs
    e.w(ldr_x(28, 19, 16)); // tlbf
    e.w(ldr_w(17, 19, 24)); // tag base
    e.w(0x2940_5614); // ldp w20,w21,[x16]
    e.w(0x2941_5E16); // ldp w22,w23,[x16,#8]
    e.w(0x2942_6618); // ldp w24,w25,[x16,#16]
    e.w(0x2943_6E1A); // ldp w26,w27,[x16,#24]
    e.w(ldr_x(9, 19, 8)); // cpsr ptr
    e.w(ldr_w(14, 9, 0));
    e.w(movz(9, 0xF000, 1));
    e.w(and_reg(14, 14, 9)); // NZCV shadow
    e.w(mov_reg(13, WZR)); // insn accumulator
    e.w(ldr_w(15, 19, 28)); // budget
    // Body entry B.
    let body_off = c.e.code.len();
    let stale = c.tramp(Tramp::Stale);
    let budget = c.tramp(Tramp::Budget);
    let e = &mut c.e;
    e.w(ldr_x(9, 19, 40)); // world_ptr
    e.w(ldr_x(10, 9, 0)); // *world_ptr
    let world_imm_off = e.code.len();
    e.w(movz64(11, 0xFFFF, 0)); // placeholder 0xFFFF_FFFF_FFFF_FFFF,
    e.w(movk64(11, 0xFFFF, 1)); // patched by the integrator
    e.w(movk64(11, 0xFFFF, 2));
    e.w(movk64(11, 0xFFFF, 3));
    e.w(0xEB00_0000 | (11 << 16) | (10 << 5) | WZR); // cmp x10, x11
    e.bcond(1, stale); // b.ne
    e.w(cmp_imm(15, c.len as u32));
    e.bcond(3, budget); // b.lo: budget < block_len
    for (idx, &i) in ops.iter().enumerate() {
        c.insn(idx, i);
    }
    // Fallthrough static exit (unreachable after an unconditional
    // terminal instruction; reachable when a conditional terminal
    // instruction's condition fails).
    c.static_exit(va.wrapping_add(4 * c.len as u32), c.len as u32, None);
    // Exit trampolines.
    let tramps = std::mem::take(&mut c.tramps);
    for (label, kind) in &tramps {
        c.e.place(*label);
        match *kind {
            Tramp::Stale => {
                c.e.mov32(0, va);
                c.e.w(movz(9, 0x1000, 1)); // STALE bit 28
                c.e.w(orr_reg(1, 13, 9));
            }
            Tramp::Budget => {
                c.e.mov32(0, va);
                c.e.w(mov_reg(1, 13));
            }
            Tramp::Resume(idx) => {
                c.e.mov32(0, va.wrapping_add(4 * idx as u32));
                if idx == 0 {
                    c.e.w(mov_reg(1, 13));
                } else {
                    c.e.w(add_imm(1, 13, idx as u32));
                }
                c.e.w(movz(9, 0x8000, 1)); // RESUME bit 31
                c.e.w(orr_reg(1, 1, 9));
            }
            Tramp::Static(target, mode) => {
                c.e.mov32(0, target);
                c.e.w(mov_reg(1, 13)); // w13 already includes this block
                if let Some(thumb) = mode {
                    c.e.w(movz(9, 0x4000, 1)); // SET_THUMB
                    c.e.w(orr_reg(1, 1, 9));
                    if thumb {
                        c.e.w(movz(9, 0x2000, 1)); // THUMB_VAL
                        c.e.w(orr_reg(1, 1, 9));
                    }
                }
            }
        }
        c.e.b(c.epilogue);
    }
    // Shared epilogue: spill guest regs + flags, restore, pack, ret.
    c.e.place(c.epilogue);
    let e = &mut c.e;
    e.w(0x2900_5614); // stp w20,w21,[x16]
    e.w(0x2901_5E16); // stp w22,w23,[x16,#8]
    e.w(0x2902_6618); // stp w24,w25,[x16,#16]
    e.w(0x2903_6E1A); // stp w26,w27,[x16,#24]
    e.w(ldr_x(9, 19, 8)); // cpsr ptr
    e.w(ldr_w(10, 9, 0));
    e.w(movz(11, 0x0FFF, 1));
    e.w(movk(11, 0xFFFF, 0));
    e.w(and_reg(10, 10, 11));
    e.w(orr_reg(10, 10, 14));
    e.w(str_w(10, 9, 0));
    e.w(0xA941_5BF5); // ldp x21,x22,[sp,#16]
    e.w(0xA942_63F7); // ldp x23,x24,[sp,#32]
    e.w(0xA943_6BF9); // ldp x25,x26,[sp,#48]
    e.w(0xA944_73FB); // ldp x27,x28,[sp,#64]
    e.w(0xA8C5_53F3); // ldp x19,x20,[sp],#80
    e.w(0xAA01_8000); // orr x0, x0, x1, lsl #32 (pack next_pc | n<<32)
    e.w(RET);
    Some(ArmEmit { words: c.e.finish(), body_off, world_imm_off, patches: c.patches })
}

#[cfg(test)]
mod tests {
    use super::*;

    // ARM encodings verified with clang --target=armv7 (llvm-objdump).
    const ADD_R0_1: u32 = 0xE280_0001; // add r0, r0, #1
    const SUBS_R0_1: u32 = 0xE250_0001; // subs r0, r0, #1
    const B_SELF: u32 = 0xEAFF_FFFE; // b . (target = pc)
    const SWI: u32 = 0xEF00_0000;

    #[test]
    fn emit_supported_and_rejected() {
        let em = emit_arm(0x1000, &[ADD_R0_1, SUBS_R0_1]).expect("supported");
        assert!(em.body_off > 0 && em.world_imm_off > em.body_off);
        // world placeholder is 4 movz/movk64 of 0xFFFF
        assert_eq!(em.words[em.world_imm_off], movz64(11, 0xFFFF, 0));
        assert_eq!(em.words[em.world_imm_off + 3], movk64(11, 0xFFFF, 3));
        // fallthrough patch slot -> va + 8, ARM target
        assert_eq!(em.patches.len(), 1);
        assert_eq!(em.patches[0].0, 0x1008);
        assert!(!em.patches[0].2);
        // branch target patch slot
        let em = emit_arm(0x1000, &[ADD_R0_1, B_SELF]).expect("supported");
        assert!(em.patches.iter().any(|&(t, _, th)| t == 0x1004 && !th));
        // rejected categories
        assert_eq!(reject_reason_arm(&[SWI]), Some(0));
        assert_eq!(reject_reason_arm(&[0xE10F_0000]), Some(0)); // mrs r0, cpsr
        assert_eq!(reject_reason_arm(&[0xE16F_0F11]), Some(0)); // clz r0, r1
        assert_eq!(reject_reason_arm(&[0xE101_2093]), Some(0)); // swp r2, r3, [r1]
        assert_eq!(reject_reason_arm(&[0xE083_2190]), Some(1)); // umull r2,r3,r0,r1
        assert_eq!(reject_reason_arm(&[0xE1C1_20D0]), Some(1)); // ldrd r2, [r1]
        assert_eq!(reject_reason_arm(&[0xE1B0_F00E]), Some(2)); // movs pc, lr
        assert_eq!(reject_reason_arm(&[0xE8BD_0004]), None); // ldmia sp!, {r2}
        assert_eq!(reject_reason_arm(&[0xE8B1_0002]), Some(3)); // ldmia r1!, {r1}
        assert_eq!(reject_reason_arm(&[0xE8B1_8000]), None); // ldmia r1!, {pc}
        assert_eq!(reject_reason_arm(&[0xE4B1_2004]), Some(4)); // ldrt r2, [r1], #4
        assert_eq!(reject_reason_arm(&[]), Some(5));
        assert!(emit_arm(0x1000, &[SWI]).is_none());
        // supported spot checks (clang encodings)
        for op in [
            0xE1A0_4185, // mov r4, r5, lsl #3
            0xE1B0_4065, // movs r4, r5, rrx
            0xE0A6_6007, // adc r6, r6, r7
            0xE028_8190, // mla r8, r0, r1, r8
            0xE791_2100, // ldr r2, [r1, r0, lsl #2]
            0xE1D1_20B2, // ldrh r2, [r1, #2]
            0xE1D1_20D1, // ldrsb r2, [r1, #1]
            0xE92D_0003, // stmdb sp!, {r0, r1}
            0xE8BD_800F, // ldmia sp!, {r0-r3, pc}
            0xE12F_FF1E, // bx lr
            0xE12F_FF33, // blx r3
            0xE1A0_F00E, // mov pc, lr
            0xE591_F000, // ldr pc, [r1]
            0xE1B0_0211, // movs r0, r1, lsl r2
            0x03A0_3007, // moveq r3, #7
            0xFA00_0000, // blx imm (cond=15)
        ] {
            assert_eq!(reject_reason_arm(&[op]), None, "{op:#010x}");
            assert!(emit_arm(0x1000, &[op]).is_some(), "{op:#010x}");
        }
    }

    #[test]
    fn encodings_match_clang() {
        assert_eq!(ror_imm(10, 10, 7), 0x138A_1D4A);
        assert_eq!(movz64(11, 0xFFFF, 0), 0xD29F_FFEB);
        assert_eq!(movk64(11, 0xFFFF, 1), 0xF2BF_FFEB);
        assert_eq!(movk64(11, 0x1234, 2), 0xF2C2_468B);
        assert_eq!(movk64(11, 0xABCD, 3), 0xF2F5_79AB);
        assert_eq!(0xEB00_0000 | (11 << 16) | (10 << 5) | WZR, 0xEB0B_015F); // cmp x10,x11
        assert_eq!(ldr_x(9, 19, 40), 0xF940_1669);
        assert_eq!(ldr_x(10, 9, 0), 0xF940_012A);
        assert_eq!(add_imm(13, 13, 64), 0x1101_01AD);
        assert_eq!(sub_imm(15, 15, 64), 0x5101_01EF);
        assert_eq!(orn_reg(11, WZR, 10), 0x2A2A_03EB); // mvn w11, w10
        assert_eq!(sub_reg(11, 9, 10), 0x4B0A_012B);
        assert_eq!(madd(8, 9, 10, 8), 0x1B0A_2128);
    }
}

/// Standalone aarch64 harness: calls emitted code directly with a fake
/// JitCtx (local repr(C) layout), one mapped TLB page, hand-computed
/// expectations. No Cpu integration needed.
#[cfg(all(test, target_arch = "aarch64"))]
mod a64_tests {
    use super::*;

    #[repr(C)]
    struct TlbFast {
        rtag: u32,
        wtag: u32,
        host: *mut u8,
    }
    #[repr(C)]
    struct Ctx {
        regs: *mut u32,
        cpsr: *mut u32,
        tlbf: *const TlbFast,
        tag_base: u32,
        budget: u32,
        scratch: u32,
        pad: u32,
        world_ptr: *const u64,
    }

    unsafe extern "C" {
        fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
        fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut u8, len: usize) -> i32;
    }

    const WORLD: u64 = 0x1122_3344_5566_7788;
    const DATA: u32 = 0x1008_0000; // mapped data page va

    struct Exec {
        ptr: *mut u8,
        len: usize,
    }
    impl Exec {
        fn new(words: &[u32]) -> Exec {
            let len = (words.len() * 4).next_multiple_of(4096);
            unsafe {
                let p = mmap(std::ptr::null_mut(), len, 3, 0x22, -1, 0); // RW, PRIVATE|ANON
                assert!(p as isize != -1);
                std::ptr::copy_nonoverlapping(words.as_ptr() as *const u8, p, words.len() * 4);
                // dc cvau / ic ivau via asm, then RX
                let ctr: u64;
                std::arch::asm!("mrs {}, ctr_el0", out(reg) ctr);
                let dline = 4usize << ((ctr >> 16) & 0xF);
                let iline = 4usize << (ctr & 0xF);
                if ctr & (1 << 28) == 0 {
                    let mut a = p as usize & !(dline - 1);
                    while a < p as usize + len {
                        std::arch::asm!("dc cvau, {}", in(reg) a);
                        a += dline;
                    }
                }
                std::arch::asm!("dsb ish");
                if ctr & (1 << 29) == 0 {
                    let mut a = p as usize & !(iline - 1);
                    while a < p as usize + len {
                        std::arch::asm!("ic ivau, {}", in(reg) a);
                        a += iline;
                    }
                }
                std::arch::asm!("dsb ish", "isb");
                assert_eq!(mprotect(p, len, 5), 0); // RX
                std::arch::asm!("isb");
                Exec { ptr: p, len }
            }
        }
        unsafe fn call(&self, off_words: usize, ctx: *const Ctx) -> u64 {
            let f: unsafe extern "C" fn(*const Ctx) -> u64 =
                std::mem::transmute(self.ptr.add(off_words * 4));
            f(ctx)
        }
    }
    impl Drop for Exec {
        fn drop(&mut self) {
            unsafe { munmap(self.ptr, self.len) };
        }
    }

    struct Harness {
        regs: [u32; 16],
        cpsr: u32,
        tlbf: Vec<TlbFast>,
        page: Box<[u8; 4096]>,
        world: u64,
    }
    impl Harness {
        fn new() -> Harness {
            let mut h = Harness {
                regs: [0; 16],
                cpsr: 0x10,
                tlbf: (0..4096)
                    .map(|_| TlbFast { rtag: u32::MAX, wtag: u32::MAX, host: std::ptr::null_mut() })
                    .collect(),
                page: Box::new([0; 4096]),
                world: WORLD,
            };
            let idx = ((DATA >> 12) & 0xFFF) as usize;
            h.tlbf[idx] = TlbFast {
                rtag: DATA >> 12,
                wtag: DATA >> 12,
                host: h.page.as_mut_ptr(),
            };
            h
        }
        fn put(&mut self, off: usize, v: u32) {
            self.page[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        fn get(&self, off: usize) -> u32 {
            u32::from_le_bytes(self.page[off..off + 4].try_into().unwrap())
        }
        /// Emit, patch world imm, run from entry A. Returns packed x0.
        fn run(&mut self, va: u32, ops: &[u32], budget: u32) -> u64 {
            let mut em = emit_arm(va, ops).expect("supported");
            patch_world(&mut em.words, em.world_imm_off, WORLD);
            let ex = Exec::new(&em.words);
            let ctx = Ctx {
                regs: self.regs.as_mut_ptr(),
                cpsr: &mut self.cpsr,
                tlbf: self.tlbf.as_ptr(),
                tag_base: 0,
                budget,
                scratch: 0,
                pad: 0,
                world_ptr: &self.world,
            };
            unsafe { ex.call(0, &ctx) }
        }
    }

    fn patch_world(words: &mut [u32], off: usize, world: u64) {
        words[off] = movz64(11, (world & 0xFFFF) as u32, 0);
        words[off + 1] = movk64(11, ((world >> 16) & 0xFFFF) as u32, 1);
        words[off + 2] = movk64(11, ((world >> 32) & 0xFFFF) as u32, 2);
        words[off + 3] = movk64(11, ((world >> 48) & 0xFFFF) as u32, 3);
    }

    fn pc(r: u64) -> u32 { r as u32 }
    fn n(r: u64) -> u32 { ((r >> 32) & 0x0FFF_FFFF) as u32 }
    fn hi(r: u64) -> u32 { (r >> 32) as u32 }

    #[test]
    fn dp_and_flags() {
        let mut h = Harness::new();
        h.regs[0] = 41;
        // add r0,r0,#1 ; subs r0,r0,#42 ; moveq r3,#7 ; movne r3,#9
        let r = h.run(0x1000, &[0xE280_0001, 0xE250_002A, 0x03A0_3007, 0x13A0_3009], 100);
        assert_eq!(pc(r), 0x1010);
        assert_eq!(n(r), 4);
        assert_eq!(h.regs[0], 0);
        assert_eq!(h.regs[3], 7);
        assert_eq!(h.cpsr & 0xF000_0000, 0x6000_0000); // Z=1,C=1
        assert_eq!(h.cpsr & 0xFF, 0x10); // low bits preserved

        // movs r4, r5, lsr #32 with r5 sign set: r4=0, C=1, Z=1, V preserved
        let mut h = Harness::new();
        h.regs[5] = 0x8000_0001;
        h.cpsr = 0x1000_0010; // V=1
        let r = h.run(0x1000, &[0xE1B0_4025], 100);
        assert_eq!(n(r), 1);
        assert_eq!(h.regs[4], 0);
        assert_eq!(h.cpsr & 0xF000_0000, 0x7000_0000); // Z,C,V

        // RRX through carry: cpsr C=1, r5=3 -> r4=0x8000_0001, C=1
        let mut h = Harness::new();
        h.regs[5] = 3;
        h.cpsr = 0x2000_0010;
        h.run(0x1000, &[0xE1B0_4065], 100);
        assert_eq!(h.regs[4], 0x8000_0001);
        assert_eq!(h.cpsr & 0xF000_0000, 0xA000_0000); // N,C

        // ADC/SBC carry chain: adds r0,r0,#1 (0xFFFFFFFF+1 -> C=1);
        // adc r1,r1,#0 ; sbc r2,r2,#0 (C still 1 -> r2 unchanged)
        let mut h = Harness::new();
        h.regs[0] = 0xFFFF_FFFF;
        h.regs[1] = 5;
        h.regs[2] = 9;
        h.run(0x1000, &[0xE290_0001, 0xE2A1_1000, 0xE2C2_2000], 100);
        assert_eq!(h.regs[0], 0);
        assert_eq!(h.regs[1], 6);
        assert_eq!(h.regs[2], 9);

        // register shifts: movs r0,r1,lsl r2 with amt 32 -> 0, C=bit0;
        // amt 33 -> 0, C=0; asr amt 40 -> sign fill
        let mut h = Harness::new();
        h.regs[1] = 1;
        h.regs[2] = 32;
        h.run(0x1000, &[0xE1B0_0211], 100);
        assert_eq!(h.regs[0], 0);
        assert_eq!(h.cpsr & 0x2000_0000, 0x2000_0000);
        let mut h = Harness::new();
        h.regs[1] = 1;
        h.regs[2] = 33;
        h.run(0x1000, &[0xE1B0_0211], 100);
        assert_eq!(h.regs[0], 0);
        assert_eq!(h.cpsr & 0x2000_0000, 0);
        let mut h = Harness::new();
        h.regs[1] = 0x8000_0000;
        h.regs[2] = 40;
        h.run(0x1000, &[0xE1B0_0251], 100); // movs r0, r1, asr r2
        assert_eq!(h.regs[0], 0xFFFF_FFFF);
        assert_eq!(h.cpsr & 0xF000_0000, 0xA000_0000); // N,C

        // pc operand: add r0, pc, #8 at va 0x1000 -> 0x1010
        let mut h = Harness::new();
        h.run(0x1000, &[0xE28F_0008], 100);
        assert_eq!(h.regs[0], 0x1010);

        // mul/mla/muls
        let mut h = Harness::new();
        h.regs[0] = 6;
        h.regs[1] = 7;
        h.regs[8] = 100;
        h.run(0x1000, &[0xE028_8190], 100); // mla r8, r0, r1, r8
        assert_eq!(h.regs[8], 142);
        let mut h = Harness::new();
        h.regs[0] = 0;
        h.regs[1] = 7;
        h.cpsr = 0x3000_0010;
        h.run(0x1000, &[0xE018_0190], 100); // muls r8, r0, r1 -> 0, Z=1, CV kept
        assert_eq!(h.regs[8], 0);
        assert_eq!(h.cpsr & 0xF000_0000, 0x7000_0000);
    }

    #[test]
    fn memory_ops() {
        let mut h = Harness::new();
        h.put(0, 0xDEAD_BEEF);
        h.put(8, 111);
        h.regs[1] = DATA;
        // ldr r2,[r1] ; str r2,[r1,#4] ; ldrb r3,[r1,#1] ; ldr r4,[r1,#8]!
        let r = h.run(0x1000, &[0xE591_2000, 0xE581_2004, 0xE5D1_3001, 0xE5B1_4008], 100);
        assert_eq!(n(r), 4);
        assert_eq!(h.regs[2], 0xDEAD_BEEF);
        assert_eq!(h.get(4), 0xDEAD_BEEF);
        assert_eq!(h.regs[3], 0xBE);
        assert_eq!(h.regs[4], 111);
        assert_eq!(h.regs[1], DATA + 8); // writeback

        // post-index + halfword/signed
        let mut h = Harness::new();
        h.put(0, 0x80FF_7F01);
        h.regs[1] = DATA;
        // ldrh r2,[r1,#2]=0x80FF ; ldrsb r3,[r1,#3]=0xFFFFFF80 ;
        // ldrsh r4,[r1,#0]=0x7F01 ; strh r2,[r1,#6] ; ldr r5,[r1],#4
        let r = h.run(
            0x1000,
            &[0xE1D1_20B2, 0xE1D1_30D3, 0xE1D1_40F0, 0xE1C1_20B6, 0xE491_5004],
            100,
        );
        assert_eq!(n(r), 5);
        assert_eq!(h.regs[2], 0x80FF);
        assert_eq!(h.regs[3], 0xFFFF_FF80);
        assert_eq!(h.regs[4], 0x7F01);
        assert_eq!(h.get(4) & 0xFFFF_0000, 0x80FF_0000);
        assert_eq!(h.regs[5], 0x80FF_7F01);
        assert_eq!(h.regs[1], DATA + 4);

        // TLB miss -> RESUME at that insn, base writeback NOT done
        let mut h = Harness::new();
        h.regs[1] = 0x2000_0000; // unmapped
        h.regs[0] = 1;
        let r = h.run(0x1000, &[0xE280_0001, 0xE5B1_2008], 100); // add; ldr r2,[r1,#8]!
        assert_eq!(pc(r), 0x1004);
        assert_eq!(hi(r) & (1 << 31), 1 << 31); // RESUME
        assert_eq!(n(r), 1);
        assert_eq!(h.regs[0], 2);
        assert_eq!(h.regs[1], 0x2000_0000);
    }

    #[test]
    fn ldm_stm_and_exits() {
        // stmdb sp!,{r0,r1} ; ldmia sp!,{r2,r3}
        let mut h = Harness::new();
        h.regs[0] = 11;
        h.regs[1] = 22;
        h.regs[13] = DATA + 64;
        let r = h.run(0x1000, &[0xE92D_0003, 0xE8BD_000C], 100);
        assert_eq!(n(r), 2);
        assert_eq!(h.regs[2], 11);
        assert_eq!(h.regs[3], 22);
        assert_eq!(h.regs[13], DATA + 64);

        // ldmia sp!,{r0-r3,pc} -> dynamic exit, thumb from pc bit0
        let mut h = Harness::new();
        h.put(0, 1);
        h.put(4, 2);
        h.put(8, 3);
        h.put(12, 4);
        h.put(16, 0x2001);
        h.regs[13] = DATA;
        let r = h.run(0x1000, &[0xE8BD_800F], 100);
        assert_eq!(pc(r), 0x2001);
        assert_eq!(n(r), 1);
        assert_eq!(hi(r) >> 29 & 3, 3); // SET_THUMB | THUMB_VAL
        assert_eq!(h.regs[13], DATA + 20);
        assert_eq!(h.regs[3], 4);

        // bx lr (thumb target), bl sets lr, conditional branch side exit
        let mut h = Harness::new();
        h.regs[14] = 0x3001;
        let r = h.run(0x1000, &[0xE12F_FF1E], 100);
        assert_eq!(pc(r), 0x3001);
        assert_eq!(hi(r) >> 29 & 3, 3);

        let mut h = Harness::new();
        // bl to 0x100C (pc+8+4) : eb000001 ; add r0,r0,#1 (unreached)
        let r = h.run(0x1000, &[0xEB00_0001, 0xE280_0001], 100);
        assert_eq!(pc(r), 0x100C);
        assert_eq!(n(r), 1);
        assert_eq!(h.regs[14], 0x1004);
        assert_eq!(h.regs[0], 0);

        // cmp r0,#0 ; beq +8 ; add r0,r0,#1  -- taken and not taken
        let ops = [0xE350_0000, 0x0A00_0001, 0xE280_0001];
        let mut h = Harness::new();
        h.regs[0] = 0;
        let r = h.run(0x1000, &ops, 100);
        assert_eq!(pc(r), 0x1010);
        assert_eq!(n(r), 2);
        let mut h = Harness::new();
        h.regs[0] = 5;
        let r = h.run(0x1000, &ops, 100);
        assert_eq!(pc(r), 0x100C);
        assert_eq!(n(r), 3);
        assert_eq!(h.regs[0], 6);

        // conditional terminal fallthrough: cmp r0,#0 ; bxeq lr
        let ops = [0xE350_0000, 0x012F_FF1E];
        let mut h = Harness::new();
        h.regs[0] = 1;
        h.regs[14] = 0x3000;
        let r = h.run(0x1000, &ops, 100);
        assert_eq!(pc(r), 0x1008);
        assert_eq!(n(r), 2);
        let mut h = Harness::new();
        h.regs[0] = 0;
        h.regs[14] = 0x3000;
        let r = h.run(0x1000, &ops, 100);
        assert_eq!(pc(r), 0x3000);
        assert_eq!(hi(r) >> 29 & 3, 2); // SET_THUMB, ARM val

        // mov pc, lr: no mode bits, masked
        let mut h = Harness::new();
        h.regs[14] = 0x3002;
        let r = h.run(0x1000, &[0xE1A0_F00E], 100);
        assert_eq!(pc(r), 0x3000);
        assert_eq!(hi(r) >> 29 & 3, 0);

        // BLX imm to Thumb: fa000000 at 0x1000 -> target 0x1008, lr 0x1004
        let mut h = Harness::new();
        let r = h.run(0x1000, &[0xFA00_0000], 100);
        assert_eq!(pc(r), 0x1008);
        assert_eq!(hi(r) >> 29 & 3, 3);
        assert_eq!(h.regs[14], 0x1004);
    }

    #[test]
    fn stale_budget_and_chaining() {
        // stale world: nothing runs, STALE bit, n=0
        let mut h = Harness::new();
        h.world = WORLD ^ 1;
        h.regs[0] = 41;
        let r = h.run(0x1000, &[0xE280_0001], 100);
        assert_eq!(pc(r), 0x1000);
        assert_eq!(hi(r), 1 << 28);
        assert_eq!(h.regs[0], 41);

        // budget < block_len: exit at va, n=0
        let mut h = Harness::new();
        let r = h.run(0x1000, &[0xE280_0001, 0xE280_0001], 1);
        assert_eq!(pc(r), 0x1000);
        assert_eq!(hi(r), 0);
        assert_eq!(h.regs[0], 0);

        // chaining: block1 fallthrough patch -> block2 body.
        // block1: add r0,r0,#1 (x2) ; block2: add r0,r0,#10 ; bx lr
        let mut em1 = emit_arm(0x1000, &[0xE280_0001, 0xE280_0001]).unwrap();
        let mut em2 = emit_arm(0x1008, &[0xE280_000A, 0xE12F_FF1E]).unwrap();
        patch_world(&mut em1.words, em1.world_imm_off, WORLD);
        patch_world(&mut em2.words, em2.world_imm_off, WORLD);
        let (tgt, patch_off, thumb) = em1.patches[0];
        assert_eq!((tgt, thumb), (0x1008, false));
        let body2 = em1.words.len() + em2.body_off;
        let off = body2 as i64 - patch_off as i64;
        em1.words[patch_off] = 0x1400_0000 | (off as u32 & 0x03FF_FFFF);
        let mut words = em1.words.clone();
        words.extend_from_slice(&em2.words);
        let ex = Exec::new(&words);
        let mut h = Harness::new();
        h.regs[14] = 0x3000;
        let ctx = Ctx {
            regs: h.regs.as_mut_ptr(),
            cpsr: &mut h.cpsr,
            tlbf: h.tlbf.as_ptr(),
            tag_base: 0,
            budget: 3, // block1 (2) fits, block2 (2) does not: budget exit at 0x1008, n=2
            scratch: 0,
            pad: 0,
            world_ptr: &h.world,
        };
        let r = unsafe { ex.call(0, &ctx) };
        assert_eq!(pc(r), 0x1008);
        assert_eq!(n(r), 2);
        assert_eq!(h.regs[0], 2);
        // full budget: both blocks run, exit via bx lr with n=4
        let ctx = Ctx { budget: 100, ..ctx };
        let r = unsafe { ex.call(0, &ctx) };
        assert_eq!(pc(r), 0x3000);
        assert_eq!(n(r), 4);
        assert_eq!(h.regs[0], 14);
    }
}
