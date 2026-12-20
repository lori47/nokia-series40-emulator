//! Own ARMv5 Thumb -> AArch64 dynarec (GPL-3.0-or-later, written for this
//! fork; no Unicorn/QEMU code). Hot Thumb blocks are compiled to native
//! ARM64; anything unsupported, any TLB miss / MMIO access, and every
//! non-aarch64 host fall back to the interpreter, so semantics are the
//! interpreter's wherever the JIT is unsure.
//!
//! Register allocation in generated code (no calls are made, so caller-saved
//! host registers are free scratch):
//!   w20-w27  guest r0-r7        w14  guest NZCV shadow (bits 31..28)
//!   x16      &guest regs[0]     w17  TLB tag base
//!   x28      TLB fast array     x19  JitCtx*
//!   w13/w15  loop insn accumulator / iterations left (loop blocks only)
//!   w9-w12   scratch
//! A64 adds/subs/adcs/sbcs set NZCV with exactly ARM semantics, and b.cond
//! condition codes 0..13 match ARM's, which is what makes this small.
//! Logical/shift Thumb ops preserve C and/or V where ARM does; those merge
//! the shadow explicitly.
//!
//! Memory ops inline the interpreter's TLB fast path (tag check against
//! `tlbf`); a miss exits to the interpreter at that instruction (resume),
//! so MMIO, faults, hooks and SMC all keep interpreter semantics. Stores
//! only take the fast path when the TLB write tag is set, which already
//! excludes code pages.
//!
//! A block whose conditional branch targets its own start loops inside the
//! generated code (bounded by the caller's instruction budget), which is
//! where games spend their time.
//!
//! Executable memory: memfd_create dual MAP_SHARED mappings (RW alias to
//! emit, RX alias to execute; the ART approach, permitted for app domains
//! on Android), falling back to anonymous RW -> mprotect RX, then to no
//! JIT at all. Probed by executing a trivial block before first use.

use super::TlbFast;

/// Context handed to generated code. Layout is part of the ABI with the
/// emitted code; do not reorder.
#[repr(C)]
pub(super) struct JitCtx {
    pub regs: *mut u32,       // 0:  guest r0..r14
    pub cpsr: *mut u32,       // 8
    pub tlbf: *const TlbFast, // 16
    pub tag_base: u32,        // 24
    pub budget: u32,          // 28: max guest insns this call may retire
    pub scratch: u32,         // 32
    pub _pad: u32,            // 36
    pub world_ptr: *const u64, // 40: Cpu::world (chain validity)
}

/// Return value of generated code: low 32 bits = next guest pc, high 32 =
/// guest instructions retired, with bit 63 set when the exit is a resume
/// (interpreter must execute from next pc; the instruction there has not
/// run yet).
pub(super) const RESUME: u64 = 1 << 63;
/// Exit also sets Thumb mode from bit 61 (BX/BLX/pop-pc/BLX-suffix).
pub(super) const SET_THUMB: u64 = 1 << 62;
pub(super) const THUMB_VAL: u64 = 1 << 61;
/// Exit because the block's baked world != Cpu::world (stale chain slot
/// or mapping changed): caller refreshes/re-dispatches at next pc.
pub(super) const STALE: u64 = 1 << 60;

const WZR: u32 = 31;
fn gr(r: u32) -> u32 {
    20 + r // guest r0-r7 -> w20-w27
}

// ----- A64 emitter -----------------------------------------------------------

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

// Encoding helpers (verified against clang/llvm-objdump; see tests).
fn add_imm(rd: u32, rn: u32, imm: u32) -> u32 { 0x1100_0000 | (imm << 10) | (rn << 5) | rd }
fn sub_imm(rd: u32, rn: u32, imm: u32) -> u32 { 0x5100_0000 | (imm << 10) | (rn << 5) | rd }
fn adds_imm(rd: u32, rn: u32, imm: u32) -> u32 { 0x3100_0000 | (imm << 10) | (rn << 5) | rd }
fn subs_imm(rd: u32, rn: u32, imm: u32) -> u32 { 0x7100_0000 | (imm << 10) | (rn << 5) | rd }
fn add_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x0B00_0000 | (rm << 16) | (rn << 5) | rd }
fn adds_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x2B00_0000 | (rm << 16) | (rn << 5) | rd }
fn subs_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x6B00_0000 | (rm << 16) | (rn << 5) | rd }
fn adcs(rd: u32, rn: u32, rm: u32) -> u32 { 0x3A00_0000 | (rm << 16) | (rn << 5) | rd }
fn sbcs(rd: u32, rn: u32, rm: u32) -> u32 { 0x7A00_0000 | (rm << 16) | (rn << 5) | rd }
fn and_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x0A00_0000 | (rm << 16) | (rn << 5) | rd }
fn ands_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x6A00_0000 | (rm << 16) | (rn << 5) | rd }
fn orr_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x2A00_0000 | (rm << 16) | (rn << 5) | rd }
fn eor_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x4A00_0000 | (rm << 16) | (rn << 5) | rd }
fn bic_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x0A20_0000 | (rm << 16) | (rn << 5) | rd }
fn bics_reg(rd: u32, rn: u32, rm: u32) -> u32 { 0x6A20_0000 | (rm << 16) | (rn << 5) | rd }
fn mov_reg(rd: u32, rm: u32) -> u32 { orr_reg(rd, WZR, rm) }
fn mul(rd: u32, rn: u32, rm: u32) -> u32 { 0x1B00_7C00 | (rm << 16) | (rn << 5) | rd }
fn movz(rd: u32, imm16: u32, hw: u32) -> u32 { 0x5280_0000 | (hw << 21) | (imm16 << 5) | rd }
fn movk(rd: u32, imm16: u32, hw: u32) -> u32 { 0x7280_0000 | (hw << 21) | (imm16 << 5) | rd }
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
fn cmp_reg(rn: u32, rm: u32) -> u32 { subs_reg(WZR, rn, rm) }
fn shiftv(ty: u32, rd: u32, rn: u32, rm: u32) -> u32 {
    // lslv/lsrv/asrv/rorv (ty 0..3), clang-verified
    0x1AC0_2000 | (ty << 10) | (rm << 16) | (rn << 5) | rd
}
fn cmp_imm(rn: u32, imm: u32) -> u32 { subs_imm(WZR, rn, imm) }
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
    /// Host NZCV holds new N,Z; merge shadow C,V into w14.
    fn merge_nz_preserve_cv(&mut self) {
        self.w(0xD53B_420C); // mrs x12, nzcv
        self.w(movz(11, 0xC000, 1));
        self.w(and_reg(12, 12, 11));
        self.w(movz(11, 0x3000, 1));
        self.w(and_reg(14, 14, 11));
        self.w(orr_reg(14, 14, 12));
    }
    /// Set N,Z from rd, C from w12 bit 0 (already shifted to bit 29),
    /// preserve V. w11/w10 scratch.
    fn set_nzc_w12(&mut self, rd: u32) {
        self.w(ands_reg(WZR, rd, rd));
        self.w(0xD53B_420B); // mrs x11, nzcv
        self.w(movz(10, 0xC000, 1));
        self.w(and_reg(11, 11, 10));
        self.w(orr_reg(11, 11, 12));
        self.w(movz(10, 0x1000, 1)); // V bit
        self.w(and_reg(14, 14, 10));
        self.w(orr_reg(14, 14, 11));
    }
    /// Set N,Z from rd, preserve C,V.
    fn set_nz(&mut self, rd: u32) {
        self.w(ands_reg(WZR, rd, rd));
        self.merge_nz_preserve_cv();
    }
}

// ----- block compiler --------------------------------------------------------

/// A static exit trampoline. delta = guest insns executed in this
/// block up to the exit; the trampoline adds delta to the accumulator
/// w13, subtracts it from the remaining budget w15, then either
/// branches (patchable slot) straight into the successor block's body
/// (block chaining: guest regs/flags stay in host regs) or returns to
/// the dispatcher with next_pc / w13.
struct Exit {
    label: usize,
    next_pc: u32,
    delta: u32,
    resume: bool,
    /// Some(thumb): caller sets mode on exit (BLX suffix -> ARM).
    mode: Option<bool>,
    /// Patchable branch to a same-mode successor body.
    patch: bool,
    /// Label placed on the patch branch word (for its final offset).
    patch_label: usize,
}

struct Compiler {
    e: Emit,
    va: u32,
    ops: Vec<u16>,
    exits: Vec<Exit>,
    body: usize,
    shared_exit: usize,
}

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

impl Compiler {
    /// Static exit to `next_pc` after `delta` insns in this block.
    /// Same-mode exits get a patchable chaining branch.
    fn exit(&mut self, next_pc: u32, delta: u32) -> usize {
        self.exit_mode(next_pc, delta, false, None, true)
    }
    fn exit_mode(&mut self, next_pc: u32, delta: u32, resume: bool, mode: Option<bool>, patch: bool) -> usize {
        let label = self.e.label();
        let patch_label = self.e.label();
        self.exits.push(Exit { label, next_pc, delta, resume, mode, patch, patch_label });
        label
    }
    /// Dynamic exit: next pc in w9, mode from w9 bit 0 (BX/pop-pc).
    /// delta includes this instruction.
    fn exit_dynamic(&mut self, idx: usize) {
        let delta = idx as u32 + 1;
        let e = &mut self.e;
        e.w(add_imm(13, 13, delta));
        e.w(sub_imm(15, 15, delta));
        e.w(mov_reg(0, 9));
        e.w(mov_reg(1, 13));
        e.w(ubfx(10, 9, 0, 1));
        e.w(lsl_imm(10, 10, 29));
        e.w(orr_reg(1, 1, 10));
        e.w(movz(10, 0x4000, 1)); // SET_THUMB bit (w1 bit 30)
        e.w(orr_reg(1, 1, 10));
        e.b(self.shared_exit);
    }
    /// Exit to pc in w9 with mode unchanged (add/mov pc).
    fn exit_pc_reg(&mut self, idx: usize) {
        let delta = idx as u32 + 1;
        let e = &mut self.e;
        e.w(add_imm(13, 13, delta));
        e.w(sub_imm(15, 15, delta));
        e.w(mov_reg(0, 9));
        e.w(mov_reg(1, 13));
        e.b(self.shared_exit);
    }

    /// w9 = guest virtual address. Emit TLB fast-path check + access;
    /// miss branches to a resume exit at instruction `idx`.
    fn mem_access(&mut self, idx: usize, kind: MemKind, reg: u32) {
        let miss = self.exit_mode(self.va + 2 * idx as u32, idx as u32, true, None, false);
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

    fn load_guest(&mut self, scratch: u32, r: u32) {
        if r < 8 {
            self.e.w(mov_reg(scratch, gr(r)));
        } else {
            self.e.w(ldr_w(scratch, 16, 4 * r));
        }
    }

    /// Compile one Thumb instruction. False = unsupported (whole block
    /// falls back to the interpreter).
    fn insn(&mut self, idx: usize, i: u32) -> bool {
        let pc = self.va + 2 * idx as u32;
        let e = &mut self.e;
        match i >> 11 {
            // shift by immediate (lsl/lsr/asr)
            0x00..=0x02 => {
                let (rd, rs, amt, ty) = (gr(i & 7), gr((i >> 3) & 7), (i >> 6) & 31, i >> 11);
                if ty == 0 && amt == 0 {
                    e.w(mov_reg(rd, rs));
                    e.set_nz(rd);
                    return true;
                }
                // extract carry bit into w12 first (rd may == rs)
                let cbit = match ty {
                    0 => 32 - amt,
                    _ if amt == 0 => 31,
                    _ => amt - 1,
                };
                e.w(ubfx(12, rs, cbit, 1));
                e.w(lsl_imm(12, 12, 29));
                match (ty, amt) {
                    (0, _) => e.w(lsl_imm(rd, rs, amt)),
                    (1, 0) => e.w(mov_reg(rd, WZR)),
                    (1, _) => e.w(lsr_imm(rd, rs, amt)),
                    (2, 0) => e.w(asr_imm(rd, rs, 31)),
                    _ => e.w(asr_imm(rd, rs, amt)),
                }
                e.w(ands_reg(WZR, rd, rd));
                e.w(0xD53B_420B); // mrs x11, nzcv
                e.w(movz(10, 0xC000, 1));
                e.w(and_reg(11, 11, 10));
                e.w(orr_reg(11, 11, 12)); // + C
                e.w(movz(10, 0x1000, 1));
                e.w(and_reg(14, 14, 10)); // keep V
                e.w(orr_reg(14, 14, 11));
                true
            }
            // add/sub register or imm3
            0x03 => {
                let (rd, rn) = (gr(i & 7), gr((i >> 3) & 7));
                if i & (1 << 10) != 0 {
                    let imm = (i >> 6) & 7;
                    e.w(if i & (1 << 9) != 0 { subs_imm(rd, rn, imm) } else { adds_imm(rd, rn, imm) });
                } else {
                    let rm = gr((i >> 6) & 7);
                    e.w(if i & (1 << 9) != 0 { subs_reg(rd, rn, rm) } else { adds_reg(rd, rn, rm) });
                }
                e.flags_from_host();
                true
            }
            0x04 => {
                // mov imm8
                let rd = gr((i >> 8) & 7);
                e.w(movz(rd, i & 0xFF, 0));
                e.set_nz(rd);
                true
            }
            0x05 => {
                e.w(subs_imm(WZR, gr((i >> 8) & 7), i & 0xFF));
                e.flags_from_host();
                true
            }
            0x06 => {
                let rd = gr((i >> 8) & 7);
                e.w(adds_imm(rd, rd, i & 0xFF));
                e.flags_from_host();
                true
            }
            0x07 => {
                let rd = gr((i >> 8) & 7);
                e.w(subs_imm(rd, rd, i & 0xFF));
                e.flags_from_host();
                true
            }
            0x08 if i & 0x0400 == 0 => {
                // ALU register ops
                let (rd, rs) = (gr(i & 7), gr((i >> 3) & 7));
                match (i >> 6) & 0xF {
                    0x0 => { e.w(ands_reg(rd, rd, rs)); e.merge_nz_preserve_cv(); }
                    0x1 => { e.w(eor_reg(rd, rd, rs)); e.set_nz(rd); }
                    0x2..=0x4 | 0x7 => {
                        // shift by register: amt = rs & 0xFF, ARMv5 rules
                        let ty = match (i >> 6) & 0xF { 2 => 0, 3 => 1, 4 => 2, _ => 3 };
                        e.w(ubfx(10, rs, 0, 8)); // amt
                        e.w(mov_reg(9, rd)); // value (rd may == rs)
                        let done = e.label();
                        let amt0 = e.label();
                        e.w(cmp_imm(10, 0));
                        e.bcond(0, amt0); // b.eq
                        match ty {
                            0 | 1 => {
                                let edge = e.label();
                                let zero = e.label();
                                e.w(cmp_imm(10, 32));
                                e.bcond(8, zero); // b.hi: amt>32 -> 0, C=0
                                e.bcond(0, edge); // b.eq: amt=32
                                // 1..=31: carry bit, then shift
                                if ty == 0 {
                                    e.w(movz(11, 32, 0));
                                    e.w(subs_reg(11, 11, 10));
                                } else {
                                    e.w(sub_imm(11, 10, 1));
                                }
                                e.w(shiftv(1, 12, 9, 11)); // lsrv w12,w9,w11
                                e.w(ubfx(12, 12, 0, 1));
                                e.w(lsl_imm(12, 12, 29));
                                e.w(shiftv(ty, rd, 9, 10));
                                e.b(done);
                                e.place(edge);
                                e.w(ubfx(12, 9, if ty == 0 { 0 } else { 31 }, 1));
                                e.w(lsl_imm(12, 12, 29));
                                e.w(mov_reg(rd, WZR));
                                e.b(done);
                                e.place(zero);
                                e.w(mov_reg(12, WZR));
                                e.w(mov_reg(rd, WZR));
                                e.b(done);
                            }
                            2 => {
                                let big = e.label();
                                e.w(cmp_imm(10, 32));
                                e.bcond(2, big); // b.hs: amt>=32 sign fill
                                e.w(sub_imm(11, 10, 1));
                                e.w(shiftv(1, 12, 9, 11));
                                e.w(ubfx(12, 12, 0, 1));
                                e.w(lsl_imm(12, 12, 29));
                                e.w(shiftv(2, rd, 9, 10));
                                e.b(done);
                                e.place(big);
                                e.w(ubfx(12, 9, 31, 1));
                                e.w(lsl_imm(12, 12, 29));
                                e.w(asr_imm(rd, 9, 31));
                                e.b(done);
                            }
                            _ => {
                                let r0 = e.label();
                                e.w(ubfx(11, 10, 0, 5)); // r = amt & 31
                                e.w(cmp_imm(11, 0));
                                e.bcond(0, r0);
                                e.w(sub_imm(12, 11, 1));
                                e.w(shiftv(1, 12, 9, 12));
                                e.w(ubfx(12, 12, 0, 1));
                                e.w(lsl_imm(12, 12, 29));
                                e.w(shiftv(3, rd, 9, 11));
                                e.b(done);
                                e.place(r0);
                                e.w(ubfx(12, 9, 31, 1));
                                e.w(lsl_imm(12, 12, 29));
                                e.w(mov_reg(rd, 9));
                                e.b(done);
                            }
                        }
                        e.place(amt0);
                        e.w(mov_reg(rd, 9));
                        e.set_nz(rd); // C,V preserved
                        let end = e.label();
                        e.b(end);
                        e.place(done);
                        e.set_nzc_w12(rd);
                        e.place(end);
                    }
                    0x5 => { e.w(MSR_NZCV_X14); e.w(adcs(rd, rd, rs)); e.flags_from_host(); }
                    0x6 => { e.w(MSR_NZCV_X14); e.w(sbcs(rd, rd, rs)); e.flags_from_host(); }
                    0x8 => { e.w(ands_reg(WZR, rd, rs)); e.merge_nz_preserve_cv(); }
                    0x9 => { e.w(subs_reg(rd, WZR, rs)); e.flags_from_host(); }
                    0xA => { e.w(subs_reg(WZR, rd, rs)); e.flags_from_host(); }
                    0xB => { e.w(adds_reg(WZR, rd, rs)); e.flags_from_host(); }
                    0xC => { e.w(orr_reg(rd, rd, rs)); e.set_nz(rd); }
                    0xD => { e.w(mul(rd, rd, rs)); e.set_nz(rd); }
                    0xE => { e.w(bics_reg(rd, rd, rs)); e.merge_nz_preserve_cv(); }
                    _ => { e.w(0x2A20_0000 | (rs << 16) | (WZR << 5) | rd); e.set_nz(rd); } // mvn
                }
                true
            }
            0x08 => {
                // high-register add/cmp/mov (no pc, no bx)
                let rd = (i & 7) | ((i >> 4) & 8);
                let rm = (i >> 3) & 0xF;
                if (i >> 8) & 3 == 3 {
                    // BX / BLX register
                    if rm == 15 {
                        self.e.mov32(9, pc + 4);
                    } else {
                        self.load_guest(9, rm);
                    }
                    if i & 0x80 != 0 {
                        self.e.mov32(10, pc + 3); // lr = return | 1
                        self.e.w(str_w(10, 16, 56));
                    }
                    self.exit_dynamic(idx);
                    return true;
                }
                if rd == 15 {
                    self.e.mov32(9, pc + 4);
                } else {
                    self.load_guest(9, rd);
                }
                if rm == 15 {
                    self.e.mov32(10, pc + 4);
                } else {
                    self.load_guest(10, rm);
                }
                match (i >> 8) & 3 {
                    0 => {
                        self.e.w(add_reg(9, 9, 10));
                        if rd == 15 {
                            // add pc: jump, mode unchanged (interpreter w())
                            self.e.w(0x1200_0000 | (30 << 10) | (9 << 5) | 9); // and w9,w9,#~1 via bic below
                            self.e.code.pop();
                            self.e.w(movz(10, 1, 0));
                            self.e.w(bic_reg(9, 9, 10));
                            self.exit_pc_reg(idx);
                        } else if rd < 8 { self.e.w(mov_reg(gr(rd), 9)); } else { self.e.w(str_w(9, 16, 4 * rd)); }
                    }
                    1 => {
                        self.e.w(subs_reg(WZR, 9, 10));
                        self.e.flags_from_host();
                    }
                    _ => {
                        if rd == 15 {
                            self.e.w(mov_reg(9, 10));
                            self.e.w(movz(10, 1, 0));
                            self.e.w(bic_reg(9, 9, 10));
                            self.exit_pc_reg(idx);
                        } else if rd < 8 { self.e.w(mov_reg(gr(rd), 10)); } else { self.e.w(str_w(10, 16, 4 * rd)); }
                    }
                }
                true
            }
            0x09 => {
                // ldr pc-relative
                let addr = (pc.wrapping_add(4) & !3).wrapping_add((i & 0xFF) << 2);
                self.e.mov32(9, addr);
                self.mem_access(idx, MemKind::Ldr, gr((i >> 8) & 7));
                true
            }
            0x0A | 0x0B => {
                let kind = match (i >> 9) & 7 {
                    0 => MemKind::Str,
                    1 => MemKind::Strh,
                    2 => MemKind::Strb,
                    3 => MemKind::Ldrsb,
                    4 => MemKind::Ldr,
                    5 => MemKind::Ldrh,
                    6 => MemKind::Ldrb,
                    _ => MemKind::Ldrsh,
                };
                self.e.w(add_reg(9, gr((i >> 3) & 7), gr((i >> 6) & 7)));
                self.mem_access(idx, kind, gr(i & 7));
                true
            }
            0x0C..=0x11 => {
                let (kind, scale) = match i >> 11 {
                    0x0C => (MemKind::Str, 2),
                    0x0D => (MemKind::Ldr, 2),
                    0x0E => (MemKind::Strb, 0),
                    0x0F => (MemKind::Ldrb, 0),
                    0x10 => (MemKind::Strh, 1),
                    _ => (MemKind::Ldrh, 1),
                };
                self.e.w(add_imm(9, gr((i >> 3) & 7), ((i >> 6) & 31) << scale));
                self.mem_access(idx, kind, gr(i & 7));
                true
            }
            0x12 | 0x13 => {
                let kind = if i >> 11 == 0x12 { MemKind::Str } else { MemKind::Ldr };
                self.e.w(ldr_w(9, 16, 52)); // sp
                self.e.w(add_imm(9, 9, (i & 0xFF) << 2));
                self.mem_access(idx, kind, gr((i >> 8) & 7));
                true
            }
            0x14 | 0x15 => {
                // add rd, pc/sp, #imm8*4 (no flags)
                let rd = gr((i >> 8) & 7);
                if i & (1 << 11) != 0 {
                    self.e.w(ldr_w(9, 16, 52));
                    self.e.w(add_imm(rd, 9, (i & 0xFF) << 2));
                } else {
                    let v = (pc.wrapping_add(4) & !3).wrapping_add((i & 0xFF) << 2);
                    self.e.mov32(rd, v);
                }
                true
            }
            0x16 | 0x17 => {
                match (i >> 8) & 0xF {
                    4 | 5 => {
                        // push {r0-r7[, lr]}: sp updated last, miss redoes
                        let list = i & 0xFF;
                        let lr = i & 0x100 != 0;
                        let n = list.count_ones() + lr as u32;
                        if n == 0 { return false; }
                        self.e.w(ldr_w(9, 16, 52));
                        self.e.w(sub_imm(9, 9, 4 * n));
                        self.e.w(str_w(9, 19, 32)); // ctx.scratch = start
                        let mut off = 0;
                        for r in 0..8 {
                            if list & (1 << r) != 0 {
                                self.e.w(ldr_w(9, 19, 32));
                                if off > 0 { self.e.w(add_imm(9, 9, off)); }
                                self.mem_access(idx, MemKind::Str, gr(r));
                                off += 4;
                            }
                        }
                        if lr {
                            self.e.w(ldr_w(9, 19, 32));
                            if off > 0 { self.e.w(add_imm(9, 9, off)); }
                            // w8: mem_access clobbers w9/w10/x11/w12
                            self.e.w(ldr_w(8, 16, 56));
                            self.mem_access(idx, MemKind::Str, 8);
                        }
                        self.e.w(ldr_w(9, 19, 32));
                        self.e.w(str_w(9, 16, 52));
                        return true;
                    }
                    0xC | 0xD => {
                        // pop {r0-r7[, pc]}: sp updated last, miss redoes
                        let list = i & 0xFF;
                        let has_pc = i & 0x100 != 0;
                        let n = list.count_ones() + has_pc as u32;
                        if n == 0 { return false; }
                        self.e.w(ldr_w(9, 16, 52));
                        self.e.w(str_w(9, 19, 32));
                        let mut off = 0;
                        for r in 0..8 {
                            if list & (1 << r) != 0 {
                                self.e.w(ldr_w(9, 19, 32));
                                if off > 0 { self.e.w(add_imm(9, 9, off)); }
                                self.mem_access(idx, MemKind::Ldr, gr(r));
                                off += 4;
                            }
                        }
                        if has_pc {
                            self.e.w(ldr_w(9, 19, 32));
                            if off > 0 { self.e.w(add_imm(9, 9, off)); }
                            // load pc into w10 via mem_access dest scratch:
                            // address is in w9, dest w10 is free.
                            self.mem_access(idx, MemKind::Ldr, 10);
                            self.e.w(ldr_w(9, 19, 32));
                            self.e.w(add_imm(9, 9, 4 * n));
                            self.e.w(str_w(9, 16, 52));
                            self.e.w(mov_reg(9, 10));
                            self.exit_dynamic(idx);
                        } else {
                            self.e.w(ldr_w(9, 19, 32));
                            self.e.w(add_imm(9, 9, 4 * n));
                            self.e.w(str_w(9, 16, 52));
                        }
                        return true;
                    }
                    0 => {}
                    _ => return false,
                }
                // add/sub sp, #imm7*4
                let off = (i & 0x7F) << 2;
                self.e.w(ldr_w(9, 16, 52));
                self.e.w(if i & 0x80 != 0 { sub_imm(9, 9, off) } else { add_imm(9, 9, off) });
                self.e.w(str_w(9, 16, 52));
                true
            }
            0x18 | 0x19 => {
                // stmia/ldmia low regs, writeback (loaded base wins)
                let rb = (i >> 8) & 7;
                let list = i & 0xFF;
                if list == 0 {
                    return false;
                }
                let store = i >> 11 == 0x18;
                self.e.w(str_w(gr(rb), 19, 32)); // ctx.scratch = base
                // Load the base register last when it is in the list: a
                // TLB miss part-way resumes in the interpreter, which
                // redoes the whole ldmia from regs[rb] -- that must
                // still hold the original base, not a loaded value.
                let mut order: Vec<(u32, u32)> = Vec::new();
                let mut off = 0;
                for r in 0..8 {
                    if list & (1 << r) != 0 {
                        order.push((r, off));
                        off += 4;
                    }
                }
                if !store {
                    order.sort_by_key(|&(r, _)| r == rb);
                }
                for (r, off) in order {
                    self.e.w(ldr_w(9, 19, 32));
                    if off > 0 {
                        self.e.w(add_imm(9, 9, off));
                    }
                    self.mem_access(idx, if store { MemKind::Str } else { MemKind::Ldr }, gr(r));
                }
                if store || list & (1 << rb) == 0 {
                    self.e.w(ldr_w(9, 19, 32));
                    self.e.w(add_imm(gr(rb), 9, off));
                }
                true
            }
            0x1A | 0x1B => {
                // conditional branch: taken = static exit (chainable),
                // fallthrough continues in this block
                let cond = (i >> 8) & 0xF;
                if cond >= 14 {
                    return false;
                }
                let off = ((i & 0xFF) as i8 as i32 as u32) << 1;
                let target = pc.wrapping_add(4).wrapping_add(off);
                self.e.w(MSR_NZCV_X14);
                let taken = self.exit(target, idx as u32 + 1);
                self.e.bcond(cond, taken);
                true
            }
            0x1C => {
                let off = ((((i & 0x7FF) << 21) as i32) >> 20) as u32;
                let target = pc.wrapping_add(4).wrapping_add(off);
                let l = self.exit(target, idx as u32 + 1);
                self.e.b(l);
                true
            }
            0x1E => {
                // BL/BLX prefix: pair with the suffix in the next slot.
                let Some(&suf) = self.ops.get(idx + 1) else { return false };
                let suf = suf as u32;
                let hi = ((((i & 0x7FF) << 21) as i32) >> 9) as u32;
                let base = pc.wrapping_add(4).wrapping_add(hi);
                match suf >> 11 {
                    0x1F => {
                        // BL
                        let target = base.wrapping_add((suf & 0x7FF) << 1);
                        self.e.mov32(10, pc + 5); // lr = return | 1
                        self.e.w(str_w(10, 16, 56));
                        let l = self.exit(target, idx as u32 + 2);
                        self.e.b(l);
                        true
                    }
                    0x1D if suf & 1 == 0 => {
                        // BLX: target aligned, switch to ARM (no chain:
                        // cross-mode exits go through the dispatcher)
                        let target = base.wrapping_add((suf & 0x7FF) << 1) & !3;
                        self.e.mov32(10, pc + 5);
                        self.e.w(str_w(10, 16, 56));
                        let l = self.exit_mode(target, idx as u32 + 2, false, Some(false), false);
                        self.e.b(l);
                        true
                    }
                    _ => false,
                }
            }
            _ => false, // swi/bkpt/bl-suffix alone: interpreter
        }
    }
}

/// Why a Thumb block cannot compile (first unsupported op), for stats:
/// 0 push/pop, 1 bl/bx, 2 shift-by-register, 3 hireg-pc, 4 swi/undef/bkpt,
/// 5 other. None = supported. Mirrors Compiler::insn.
pub(super) fn reject_reason(ops: &[u16]) -> Option<usize> {
    let mut it = ops.iter();
    while let Some(&raw) = it.next() {
        let i = raw as u32;
        if i >> 11 == 0x1E {
            // BL/BLX prefix: supported only with its suffix in-block
            match it.next() {
                Some(&suf) if matches!(suf >> 11, 0x1D | 0x1F) => continue,
                _ => return Some(1),
            }
        }
        let r = match i >> 11 {
            0x16 | 0x17 if !matches!((i >> 8) & 0xF, 0 | 4 | 5 | 0xC | 0xD) => Some(4),
            0x1A | 0x1B if (i >> 8) & 0xF >= 14 => Some(4),
            0x1D | 0x1F => Some(1), // bl/blx suffix without prefix in block
            _ => None,
        };
        if r.is_some() {
            return r;
        }
        if i >> 11 == 0x1C {
            break;
        }
    }
    None
}

/// Emitted block: words plus chaining metadata. body_off / patch
/// offsets are in words from the block start.
pub(super) struct Emitted {
    pub words: Vec<u32>,
    pub body_off: usize,
    pub world_imm_off: usize,
    /// (target va, patch word offset, target is Thumb)
    pub patches: Vec<(u32, usize, bool)>,
}

/// Emit A64 code for a Thumb block at `va` (raw halfwords). None when
/// any instruction is unsupported. Pure: testable on any host.
///
/// v1.3 chaining ABI: entry (offset 0) is the Rust-called prologue;
/// body_off is the chained entry (guest r0-r7 in w20-w27, w14 flags,
/// w13 insn accumulator, w15 remaining budget, x19 ctx, x16 regs,
/// x28 tlbf, w17 tag base). Body first checks the baked world against
/// *ctx.world_ptr (stale chain slots / remapping exit STALE) and that
/// the remaining budget covers this block (else budget exit at va).
/// Static exits update w13/w15 then branch through a patchable slot
/// into the successor body, or return to the dispatcher.
pub(super) fn emit_thumb(va: u32, ops: &[u16]) -> Option<Emitted> {
    if ops.is_empty() || ops.len() > 64 {
        return None;
    }
    let mut c = Compiler {
        e: Emit::new(),
        va,
        ops: ops.to_vec(),
        exits: Vec::new(),
        body: 0,
        shared_exit: 0,
    };
    c.body = c.e.label();
    c.shared_exit = c.e.label();
    let stale = c.e.label();
    let budget_exit = c.e.label();
    let e = &mut c.e;
    // prologue: save callee-saved, load guest state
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
    e.w(0x2941_5E16); // ldp w22,w23,[x16,#8]  (imm7=2)
    e.w(0x2942_6618); // ldp w24,w25,[x16,#16]
    e.w(0x2943_6E1A); // ldp w26,w27,[x16,#24]
    e.w(ldr_x(9, 19, 8));
    e.w(ldr_w(14, 9, 0)); // cpsr
    e.w(movz(9, 0xF000, 1));
    e.w(and_reg(14, 14, 9)); // NZCV shadow
    e.w(mov_reg(13, WZR)); // accumulator
    e.w(ldr_w(15, 19, 28)); // budget
    // body entry (chained): world + budget checks
    c.e.place(c.body);
    let body_off = c.e.code.len();
    let e = &mut c.e;
    e.w(ldr_x(9, 19, 40)); // world_ptr
    e.w(ldr_x(10, 9, 0)); // *world_ptr
    let world_imm_off = e.code.len();
    // imm64 placeholder (all ones); patched with the real world at
    // compile time and refreshed by the dispatcher when it changes
    e.w(0xD29F_FFEBu32); // movz x11,#0xffff
    e.w(0xF2BF_FFEBu32); // movk x11,#0xffff,lsl#16
    e.w(0xF2DF_FFEBu32); // movk x11,#0xffff,lsl#32
    e.w(0xF2FF_FFEBu32); // movk x11,#0xffff,lsl#48
    e.w(0xEB0B_015F); // cmp x10,x11
    e.bcond(1, stale); // b.ne
    e.w(cmp_imm(15, ops.len() as u32));
    e.bcond(3, budget_exit); // b.lo: budget < block length
    for (idx, &raw) in ops.iter().enumerate() {
        if !c.insn(idx, raw as u32) {
            return None;
        }
        // unconditional branch / BL pair is the last op by construction
        if matches!(raw >> 11, 0x1C | 0x1E) {
            break;
        }
    }
    // fallthrough exit
    let total = ops.len() as u32;
    let fall = c.exit(va + 2 * total, total);
    c.e.b(fall);
    // stale / budget exits: next pc = va, n = accumulator
    c.e.place(stale);
    c.e.mov32(0, va);
    c.e.w(mov_reg(1, 13));
    c.e.w(movz(9, 0x1000, 1)); // STALE bit (w1 bit 28)
    c.e.w(orr_reg(1, 1, 9));
    c.e.b(c.shared_exit);
    c.e.place(budget_exit);
    c.e.mov32(0, va);
    c.e.w(mov_reg(1, 13));
    c.e.b(c.shared_exit);
    // exit trampolines
    let exits = std::mem::take(&mut c.exits);
    let mut patch_labels: Vec<(u32, usize)> = Vec::new();
    for ex in &exits {
        c.e.place(ex.label);
        if ex.resume {
            // interpreter redoes the instruction at next_pc
            c.e.w(add_imm(1, 13, ex.delta));
            c.e.w(movz(9, 0x8000, 1)); // RESUME bit (w1 bit 31)
            c.e.w(orr_reg(1, 1, 9));
            c.e.mov32(0, ex.next_pc);
            c.e.b(c.shared_exit);
            continue;
        }
        c.e.w(add_imm(13, 13, ex.delta));
        c.e.w(sub_imm(15, 15, ex.delta));
        if ex.patch {
            c.e.place(ex.patch_label);
            patch_labels.push((ex.next_pc, ex.patch_label));
            let rust = c.e.label();
            c.e.b(rust); // patchable: dispatcher rewrites to b successor
            c.e.place(rust);
        }
        c.e.mov32(0, ex.next_pc);
        c.e.w(mov_reg(1, 13));
        if let Some(thumb) = ex.mode {
            c.e.w(movz(9, 0x4000, 1)); // SET_THUMB
            c.e.w(orr_reg(1, 1, 9));
            if thumb {
                c.e.w(movz(9, 0x2000, 1)); // THUMB_VAL
                c.e.w(orr_reg(1, 1, 9));
            }
        }
        c.e.b(c.shared_exit);
    }
    // shared exit: spill guest regs + flags, restore, ret
    c.e.place(c.shared_exit);
    let e = &mut c.e;
    e.w(0x2900_5614); // stp w20,w21,[x16]
    e.w(0x2901_5E16); // stp w22,w23,[x16,#8]
    e.w(0x2902_6618); // stp w24,w25,[x16,#16]
    e.w(0x2903_6E1A); // stp w26,w27,[x16,#24]
    e.w(ldr_x(9, 19, 8)); // cpsr ptr
    e.w(ldr_w(10, 9, 0));
    e.w(movz(11, 0x0FFF, 1));
    e.w(0x7280_0000 | (0xFFFF << 5) | 11); // movk w11,#0xffff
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
    let labels = c.e.labels.clone();
    let words = c.e.finish();
    let patches = patch_labels
        .into_iter()
        .map(|(target, l)| (target, labels[l].expect("patch label placed"), true))
        .collect();
    Some(Emitted { words, body_off, world_imm_off, patches })
}

// ----- executable arena ------------------------------------------------------
//
// All compiled blocks live in one arena (v1.2 used one 4 KB mmap pair
// per block): bump allocation is cheap, and every block is within B
// range (+-128 MB) of every other, which block chaining needs.
// Primary: memfd dual MAP_SHARED mappings (RW emit alias + RX exec
// alias, true W^X). Fallback: anonymous RW, mprotect-flipped to RX
// after writes (patching flips back briefly; only if memfd is denied).

pub(super) struct Code {
    pub va: u32,
    pub thumb: bool,
    entry: usize,
    pub body: usize,
    /// Byte offset of this block in the arena.
    pub arena_off: usize,
    world_imm_off: usize, // words from block start
    pub world: u64,
    /// (target va, patch word offset from block start, target Thumb)
    pub patches: Vec<(u32, usize, bool)>,
}

impl Code {
    pub(super) unsafe fn call(&self, ctx: *const JitCtx) -> u64 {
        let f: unsafe extern "C" fn(*const JitCtx) -> u64 =
            unsafe { std::mem::transmute(self.entry) };
        unsafe { f(ctx) }
    }
}

const ARENA_CAP: usize = 32 << 20;

pub(super) struct Arena {
    rx: *mut u8,
    rw: *mut u8,
    cap: usize,
    used: usize,
    anon: bool,
    fd: i32,
}

impl Drop for Arena {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            libc::munmap(self.rx as *mut _, self.cap);
            if self.rw != self.rx {
                libc::munmap(self.rw as *mut _, self.cap);
            }
            if self.fd >= 0 {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn flush_icache(rw: *const u8, rx: *const u8, len: usize) {
    // dc cvau (RW alias) / dsb ish / ic ivau (RX alias) / dsb ish / isb,
    // line size from CTR_EL0 (DminLine/IminLine), IDC/DIC honoured.
    unsafe {
        let ctr: u64;
        std::arch::asm!("mrs {}, ctr_el0", out(reg) ctr);
        let dline = 4usize << ((ctr >> 16) & 0xF);
        let iline = 4usize << (ctr & 0xF);
        if ctr & (1 << 28) == 0 {
            let mut p = rw as usize & !(dline - 1);
            while p < rw as usize + len {
                std::arch::asm!("dc cvau, {}", in(reg) p);
                p += dline;
            }
        }
        std::arch::asm!("dsb ish");
        if ctr & (1 << 29) == 0 {
            let mut p = rx as usize & !(iline - 1);
            while p < rx as usize + len {
                std::arch::asm!("ic ivau, {}", in(reg) p);
                p += iline;
            }
        }
        std::arch::asm!("dsb ish", "isb");
    }
}

impl Arena {
    /// kind: 1 = memfd dual mapping, 2 = anonymous fallback.
    pub(super) fn new() -> Option<(Arena, u8)> {
        #[cfg(all(unix, target_arch = "aarch64"))]
        unsafe {
            if std::env::var("C3EMU_JIT_MEMFD").map_or(false, |v| v == "0") {
                return Self::new_anon().map(|a| (a, 2));
            }
            let name = b"c3emu-jit\0";
            let fd = libc::syscall(
                libc::SYS_memfd_create,
                name.as_ptr(),
                0x0001 | 0x0010, // MFD_CLOEXEC | MFD_EXEC (retry without)
            ) as i32;
            let fd = if fd < 0 {
                libc::syscall(libc::SYS_memfd_create, name.as_ptr(), 0x0001) as i32
            } else {
                fd
            };
            if fd >= 0 && libc::ftruncate(fd, ARENA_CAP as i64) == 0 {
                let rx = libc::mmap(
                    std::ptr::null_mut(), ARENA_CAP,
                    libc::PROT_READ | libc::PROT_EXEC, libc::MAP_SHARED, fd, 0,
                ) as *mut u8;
                let rw = libc::mmap(
                    std::ptr::null_mut(), ARENA_CAP,
                    libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd, 0,
                ) as *mut u8;
                if rx != libc::MAP_FAILED as *mut u8 && rw != libc::MAP_FAILED as *mut u8 {
                    libc::close(fd); // mappings keep the file alive
                    return Some((Arena { rx, rw, cap: ARENA_CAP, used: 0, anon: false, fd: -1 }, 1));
                }
                if rx != libc::MAP_FAILED as *mut u8 {
                    libc::munmap(rx as *mut _, ARENA_CAP);
                }
                if rw != libc::MAP_FAILED as *mut u8 {
                    libc::munmap(rw as *mut _, ARENA_CAP);
                }
                libc::close(fd);
            } else if fd >= 0 {
                libc::close(fd);
            }
            Self::new_anon().map(|a| (a, 2))
        }
        #[cfg(not(all(unix, target_arch = "aarch64")))]
        {
            None
        }
    }

    #[cfg(all(unix, target_arch = "aarch64"))]
    fn new_anon() -> Option<Arena> {
        unsafe {
            let p = libc::mmap(
                std::ptr::null_mut(), ARENA_CAP,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0,
            ) as *mut u8;
            if p == libc::MAP_FAILED as *mut u8 {
                return None;
            }
            Some(Arena { rx: p, rw: p, cap: ARENA_CAP, used: 0, anon: true, fd: -1 })
        }
    }

    pub(super) fn reset(&mut self) {
        self.used = 0;
    }

    fn make_writable(&mut self) {
        #[cfg(all(unix, target_arch = "aarch64"))]
        if self.anon {
            unsafe {
                libc::mprotect(self.rw as *mut _, self.cap, libc::PROT_READ | libc::PROT_WRITE);
            }
        }
    }
    fn make_executable(&mut self, off: usize, len: usize) {
        #[cfg(all(unix, target_arch = "aarch64"))]
        unsafe {
            flush_icache(self.rw.add(off), self.rx.add(off), len);
            if self.anon {
                libc::mprotect(self.rx as *mut _, self.cap, libc::PROT_READ | libc::PROT_EXEC);
                std::arch::asm!("isb");
            }
        }
        #[cfg(not(all(unix, target_arch = "aarch64")))]
        {
            let _ = (off, len);
        }
    }

    /// Allocate `em` in the arena, baking `world` into its validity
    /// check. None when the arena is full (caller resets + retries).
    pub(super) fn alloc(&mut self, va: u32, thumb: bool, em: Emitted, world: u64) -> Option<Box<Code>> {
        let bytes = em.words.len() * 4;
        let off = self.used.next_multiple_of(16);
        if off + bytes > self.cap {
            return None;
        }
        self.make_writable();
        unsafe {
            std::ptr::copy_nonoverlapping(
                em.words.as_ptr() as *const u8, self.rw.add(off), bytes);
        }
        let code = Box::new(Code {
            va,
            thumb,
            entry: self.rx as usize + off,
            body: self.rx as usize + off + em.body_off * 4,
            arena_off: off,
            world_imm_off: em.world_imm_off,
            world,
            patches: em.patches,
        });
        self.write_world(&code, world);
        self.used = off + bytes;
        self.make_executable(off, bytes);
        Some(code)
    }

    fn write_world(&mut self, code: &Code, world: u64) {
        let base = code.arena_off + code.world_imm_off * 4;
        let enc = [
            0xD280_000Bu32 | (((world & 0xFFFF) as u32) << 5),
            0xF2A0_000Bu32 | ((((world >> 16) & 0xFFFF) as u32) << 5),
            0xF2C0_000Bu32 | ((((world >> 32) & 0xFFFF) as u32) << 5),
            0xF2E0_000Bu32 | ((((world >> 48) & 0xFFFF) as u32) << 5),
        ];
        unsafe {
            std::ptr::copy_nonoverlapping(
                enc.as_ptr() as *const u8, self.rw.add(base), 16);
        }
    }

    /// Refresh a block's baked world (dispatcher, before calling it).
    pub(super) fn refresh_world(&mut self, code: &mut Code, world: u64) {
        if code.world == world {
            return;
        }
        self.make_writable();
        self.write_world(code, world);
        code.world = world;
        let off = code.arena_off + code.world_imm_off * 4;
        self.make_executable(off, 16);
    }

    /// Patch the branch word at arena byte offset `off` to branch to
    /// `target` (a successor body address in this arena).
    pub(super) fn patch_branch(&mut self, off: usize, target: usize) {
        let src = self.rx as usize + off;
        let delta = (target as i64 - src as i64) / 4;
        debug_assert!(delta.abs() < (1 << 25));
        let word = 0x1400_0000u32 | (delta as u32 & 0x03FF_FFFF);
        self.make_writable();
        unsafe {
            (self.rw.add(off) as *mut u32).write_unaligned(word);
        }
        self.make_executable(off, 4);
    }
}

/// ARM-mode emitter (jit_arm.rs): same chaining ABI as emit_thumb.
pub(super) fn emit_arm(va: u32, ops: &[u32]) -> Option<Emitted> {
    super::jit_arm::emit_arm(va, ops).map(|a| Emitted {
        words: a.words,
        body_off: a.body_off,
        world_imm_off: a.world_imm_off,
        patches: a.patches,
    })
}
pub(super) fn reject_reason_arm(ops: &[u32]) -> Option<usize> {
    super::jit_arm::reject_reason_arm(ops)
}

/// Probe executable memory once: 0 = unavailable, 1 = memfd,
/// 2 = anonymous fallback. Compiles and runs a trivial block.
pub(super) fn probe_kind_cached() -> u8 {
    static PROBE: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *PROBE.get_or_init(probe_kind)
}

pub(super) fn probe_kind() -> u8 {
    #[cfg(all(unix, target_arch = "aarch64"))]
    {
        let Some((mut arena, kind)) = Arena::new() else { return 0 };
        let Some(em) = emit_thumb(0x1000, &[0x3001, 0x3001]) else { return 0 };
        let world: u64 = 7;
        let Some(code) = arena.alloc(0x1000, true, em, world) else { return 0 };
        let mut regs = [0u32; 16];
        regs[0] = 40;
        let mut cpsr = 0x10u32;
        let tlbf = vec![super::TLBF_INVALID; 4096];
        let ctx = JitCtx {
            regs: regs.as_mut_ptr(),
            cpsr: &mut cpsr,
            tlbf: tlbf.as_ptr(),
            tag_base: 0,
            budget: 16,
            scratch: 0,
            _pad: 0,
            world_ptr: &world,
        };
        let r = unsafe { code.call(&ctx) };
        if r & 0xFFFF_FFFF == 0x1004 && regs[0] == 42 {
            kind
        } else {
            0
        }
    }
    #[cfg(not(all(unix, target_arch = "aarch64")))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings_match_clang() {
        // Reference words from clang --target=aarch64 (llvm-objdump).
        assert_eq!(adds_imm(20, 20, 1), 0x3100_0694);
        assert_eq!(subs_imm(20, 20, 255), 0x7103_FE94);
        assert_eq!(adds_reg(20, 21, 22), 0x2B16_02B4);
        assert_eq!(adcs(20, 21, 22), 0x3A16_02B4);
        assert_eq!(sbcs(20, 21, 22), 0x7A16_02B4);
        assert_eq!(ands_reg(20, 21, 22), 0x6A16_02B4);
        assert_eq!(eor_reg(20, 21, 22), 0x4A16_02B4);
        assert_eq!(bic_reg(20, 21, 22), 0x0A36_02B4);
        assert_eq!(mul(20, 21, 22), 0x1B16_7EB4);
        assert_eq!(movz(9, 0x1234, 0), 0x5282_4689);
        assert_eq!(movk(9, 0xABCD, 1), 0x72B5_79A9);
        assert_eq!(movz(12, 0xC000, 1), 0x52B8_000C);
        assert_eq!(lsl_imm(20, 21, 3), 0x531D_72B4);
        assert_eq!(lsr_imm(20, 21, 3), 0x5303_7EB4);
        assert_eq!(asr_imm(20, 21, 3), 0x1303_7EB4);
        assert_eq!(ubfx(10, 9, 12, 12), 0x530C_5D2A);
        assert_eq!(ldr_w(9, 16, 52), 0xB940_3609);
        assert_eq!(ldr_w(17, 19, 24), 0xB940_1A71);
        assert_eq!(MemKind::Ldr.insn(20), 0xB940_0134);
        assert_eq!(MemKind::Ldrsb.insn(20), 0x39C0_0134);
        assert_eq!(MemKind::Ldrsh.insn(20), 0x79C0_0134);
        assert_eq!(0x1AC9_0800 | (15 << 5) | 15, 0x1AC9_09EF); // udiv w15,w15,w9
        assert_eq!(0x8B00_0000u32 | (10 << 16) | (4 << 10) | (28 << 5) | 10, 0x8B0A_138Au32); // add x10,x28,x10,lsl#4
    }

    #[test]
    fn emit_bench_loop() {
        // adds r2,#1; ldr r3,[r1]; str r2,[r1,#4]; lsls r4,r2,#2;
        // subs r0,#1; bne loop  (the interpreter bench loop)
        let code = [0x3201, 0x680B, 0x604A, 0x0094, 0x3801, 0xD1F9];
        let em = emit_thumb(0x1000_0000, &code).expect("supported");
        assert!(em.words.len() > 40 && em.words.len() < 200, "{} words", em.words.len());
        // chaining: bne taken + fallthrough are patch slots
        assert_eq!(em.patches.len(), 2);
        assert!(em.patches.iter().any(|&(t, _, th)| t == 0x1000_0000 && th));
        // supported: push {lr}
        assert!(emit_thumb(0x1000, &[0xB500, 0x3001]).is_some());
        // unsupported: bl prefix without a BL/BLX suffix in the same block
        assert!(emit_thumb(0x1000, &[0xF000, 0x3001]).is_none());
        // unsupported: swi
        assert!(emit_thumb(0x1000, &[0xDF00, 0x3001]).is_none());
    }
}

#[cfg(all(test, target_arch = "aarch64"))]
mod a64_tests {
    use super::super::{Cpu, Prot, RegisterARM};

    fn run(code: &[u16], regs: [u32; 8], jit: bool, mem: &[(u32, u32)]) -> (Cpu<'static>, f64) {
        let mut c = Cpu::new();
        c.jit_enabled = jit && super::probe_kind() != 0;
        c.mem_map(0x1000_0000, 0x10_0000, Prot::ALL).unwrap();
        let bytes: Vec<u8> = code.iter().flat_map(|h| h.to_le_bytes()).collect();
        c.mem_write(0x1000_0000, &bytes).unwrap();
        for (a, v) in mem {
            c.mem_write(*a as u64, &v.to_le_bytes()).unwrap();
        }
        for (i, v) in regs.iter().enumerate() {
            c.regs[i] = *v;
        }
        c.regs[13] = 0x100F_0000;
        let until = 0x1000_0000 + 2 * (code.len() as u64 - 1);
        c.insn_limit = 50_000_000; // hang guard
        let t = std::time::Instant::now();
        c.emu_start(0x1000_0001, until, 0, 0).unwrap();
        (c, t.elapsed().as_secs_f64())
    }

    fn check(name: &str, code: &[u16], regs: [u32; 8], mem: &[(u32, u32)]) {
        let (a, _) = run(code, regs, false, mem);
        let (b, _) = run(code, regs, true, mem);
        assert!(b.stat_jit_compiles > 0, "{name}: JIT never compiled");
        assert_eq!(a.regs, b.regs, "{name}: regs");
        assert_eq!(a.cpsr & 0xF000_0000, b.cpsr & 0xF000_0000, "{name}: flags");
        assert_eq!(a.icount, b.icount, "{name}: icount");
        assert_eq!(
            a.mem_read_as_vec(0x1008_0000, 256).unwrap(),
            b.mem_read_as_vec(0x1008_0000, 256).unwrap(),
            "{name}: memory"
        );
        println!("{name}: ok (jit insns {})", b.stat_jit_insns);
    }

    #[test]
    fn differential() {
        // bench loop: adds/ldr/str/lsls/subs/bne
        check("bench", &[0x3201, 0x680B, 0x604A, 0x0094, 0x3801, 0xD1F9, 0xE7FE],
              [5000, 0x1008_0000, 0, 0, 0, 0, 0, 0], &[]);
        // sum loop with cmp/bcond + adc carry chain
        // movs r2,#0; loop: adds r2,r2,r0; adcs r3,r3,r4; subs r0,#1; bne loop; b .
        check("sum-adc", &[0x2200, 0x1802, 0x4153, 0x3801, 0xD1FB, 0xE7FE],
              [3000, 0, 0, 0xFFFF_F000, 7, 0, 0, 0], &[]);
        // byte copy loop: ldrb r2,[r1]; strb r2,[r1,#64]; adds r1,#1; subs r0,#1; bne
        check("copy", &[0x780A, 0x750A, 0x3101, 0x3801, 0xD1FB, 0xE7FE],
              [200, 0x1008_0000, 0, 0, 0, 0, 0, 0],
              &[(0x1008_0000, 0xDEAD_BEEF), (0x1008_0004, 0x1234_5678)]);
        // shifts/logical/mul flags: loop body mixes, exits on cmp
        // lsls r2,r2,#1; eors r2,r3; muls r2,r3; lsrs r4,r2,#3; asrs r5,r2,#5;
        // bics r2,r3; mvns r6,r2; subs r0,#1; bne loop; b .
        check("alu", &[0x0052, 0x405A, 0x435A, 0x00D4, 0x1555, 0x439A, 0x43F6, 0x3801, 0xD1F6, 0xE7FE],
              [2000, 0, 0x1234_5678, 0x9ABC_DEF0, 0, 0, 0, 0], &[]);
        // ldm/stm loop: ldmia r1!,{r2,r3}; stmia r4!,{r2,r3}; subs r0,#1; bne
        check("ldm-stm", &[0xC90C, 0xCC0C, 0x3801, 0xD1FC, 0xE7FE],
              [100, 0x1008_0000, 0, 0, 0x1008_0200, 0, 0, 0],
              &[(0x1008_0000, 111), (0x1008_0004, 222), (0x1008_0008, 333)]);
        // hi-reg + sp ops in loop: add r8,r0; mov r2,r8; str r2,[sp,#4]; ldr r3,[sp,#4]; subs r0,#1; bne
        // BL to subroutine (push lr; adds; pop pc), loop 2000x via caller:
        // va: movs r1,#0 ; bl sub ; subs r0,#1 ; bne va+2 ; b end
        // sub: push {r4,lr}; adds r1,r1,r0; pop {r4,pc}
        // BL offset: sub at va+12, pc+4=va+6, imm = 6/2=3
        check("bl-push-pop", &[
            0x2100,             // movs r1,#0
            0xF000, 0xF803,     // bl +6 -> sub
            0x3801,             // subs r0,#1
            0xD1FB,             // bne -> bl (va+2)
            0xE002,             // b end
            0xB510,             // sub: push {r4,lr}
            0x1849,             // adds r1,r1,r0
            0xBD10,             // pop {r4,pc}
            0x46C0,             // end: mov r8,r8
        ], [2000, 0, 0, 0, 0x1234, 0, 0, 0], &[]);
        // shift-by-register amounts 0,7,14,... (wraps past 255)
        check("shift-reg", &[0x409A, 0x40DA, 0x411A, 0x41DA, 0x3201, 0x3307, 0x3801, 0xD1F7, 0xE7FE],
              [40, 0, 0x89AB_CDEF, 0, 0, 0, 0, 0], &[]);
        check("hireg-sp", &[0x4480, 0x46C2, 0x9101, 0x9901, 0x3801, 0xD1F9, 0xE7FE],
              [500, 0, 0, 0, 0, 0, 0, 0], &[]);
    }


    /// v1.3: suspect ops + mode switches + random-block fuzz. Aleph:
    /// "other games opening but stuck" on v1.2 — hunt JIT semantic
    /// bugs beyond the hand-written cases.
    #[test]
    fn differential_suspects() {
        // ldm/stm with base in list (loaded base wins / original stored)
        check("ldm-base-in-list", &[0xCA3C, 0x3801, 0xD1FD, 0xE7FE],
              [50, 0, 0x1008_0000, 0, 0, 0, 0, 0],
              &[(0x1008_0000, 0x1008_0100), (0x1008_0004, 22), (0x1008_0008, 33), (0x1008_000C, 44),
                (0x1008_0100, 0x1008_0000), (0x1008_0104, 55), (0x1008_0108, 66), (0x1008_010C, 77)]);
        check("stm-base-in-list", &[0xC23C, 0x3801, 0xD1FD, 0xE7FE],
              [50, 0, 0x1008_0000, 0, 0, 0, 0, 0],
              &[(0x1008_0000, 0x1008_0100), (0x1008_0004, 22), (0x1008_0008, 33), (0x1008_000C, 44),
                (0x1008_0100, 0x1008_0000), (0x1008_0104, 55), (0x1008_0108, 66), (0x1008_010C, 77)]);
        // unaligned ldr/str + signed byte/half loads
        // ldr r2,[r1,#1]... via reg offset: movs r3,#1; ldr r2,[r1,r3]; str r2,[r1,#8]
        // ldrsb r4,[r1,r3]; ldrsh r5,[r1,r3]; strh r4,[r1,#12]; subs r0,#1; bne
        check("unaligned-signed", &[0x2301, 0x58CA, 0x608A, 0x56CC, 0x5ECD, 0x830C, 0x3801, 0xD1F7, 0xE7FE],
              [100, 0x1008_0000, 0, 0, 0, 0, 0, 0],
              &[(0x1008_0000, 0x80FF_7F01), (0x1008_0004, 0x1234_5678)]);
        // every conditional branch taken/not-taken in a loop:
        // cmp r2,r3; beq +2; adds r4,#1; bne +2; adds r4,#2; bhs +2; adds r4,#4;
        // blo +2; adds r4,#8; bmi +2; adds r4,#16; bpl +2; adds r4,#32;
        // adds r2,#1; subs r0,#1; bne loop; b .
        check("all-conds", &[
            0x429A, 0xD000, 0x3401, 0xD100, 0x3402, 0xD200, 0x3404,
            0xD300, 0x3408, 0xD400, 0x3410, 0xD500, 0x3420,
            0x3201, 0x3801, 0xD1EF, 0xE7FE],
              [200, 0, 0, 100, 0, 0, 0, 0], &[]);
    }

    #[test]
    fn differential_fuzz() {
        // Random safe Thumb bodies in a counted loop, interp vs JIT.
        let mut seed = 0x1234_5678u32;
        let mut rnd = move || {
            seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; seed
        };
        for case in 0..40 {
            let mut code: Vec<u16> = Vec::new();
            let body_len = 6 + (rnd() % 10) as usize;
            for _ in 0..body_len {
                let r = rnd();
                let rd = (r % 6) as u16; // r0 is the counter: avoid rd=0 writes? keep 2..7
                let rd = rd + 2;
                let rs = ((r >> 4) % 6) as u16 + 2;
                let op = match r % 12 {
                    0 => 0x2000 | (rd << 8) | (r >> 8) as u16 & 0xFF, // movs rd,#imm
                    1 => 0x3000 | (rd << 8) | (r >> 8) as u16 & 0xFF, // adds rd,#imm
                    2 => 0x3800 | (rd << 8) | ((r >> 8) as u16 & 0x3F), // subs rd,#imm
                    3 => 0x1800 | (rs << 6) | (rd << 3) | rd, // adds rd,rd,rs
                    4 => 0x1A00 | (rs << 6) | (rd << 3) | rd, // subs rd,rd,rs
                    5 => 0x4000 | (((r >> 8) % 16) << 6) as u16 | (rs << 3) | rd, // alu rd,rs
                    6 => (((r >> 8) % 3) << 11) as u16 | (((r >> 12) % 32) << 6) as u16 | (rs << 3) | rd, // shift imm
                    7 => 0x6800 | (((r >> 8) % 16) << 6) as u16 | (1 << 3) | rd, // ldr rd,[r1,#imm]
                    8 => 0x6000 | (((r >> 8) % 16) << 6) as u16 | (1 << 3) | rd, // str rd,[r1,#imm]
                    9 => 0x7800 | (((r >> 8) % 32) << 6) as u16 | (1 << 3) | rd, // ldrb
                    10 => 0x7000 | (((r >> 8) % 32) << 6) as u16 | (1 << 3) | rd, // strb
                    _ => 0x4400 | (rs << 3) | rd, // add rd,rs (hi-reg form, low regs)
                };
                code.push(op);
            }
            code.push(0x3801); // subs r0,#1
            let back = (code.len() + 2) as u16; // bne to body start
            code.push(0xD100 | ((-(back as i32)) as u16 & 0xFF));
            code.push(0xE7FE); // b .
            let regs = [300, 0x1008_0000, 0x1111_2222, 0x3333_4444, 5, 6, 7, 8];
            let mem = [(0x1008_0000, 0xDEAD_BEEF), (0x1008_0010, 0x0BAD_F00D),
                       (0x1008_0020, 0x1234_5678), (0x1008_0030, 0x9ABC_DEF0)];
            check(&format!("fuzz{case}"), &code, regs, &mem);
        }
    }


    fn run_arm(code: &[u32], regs: [u32; 8], jit: bool, mem: &[(u32, u32)]) -> Cpu<'static> {
        let mut c = Cpu::new();
        c.jit_enabled = jit && super::probe_kind() != 0;
        c.mem_map(0x1000_0000, 0x10_0000, Prot::ALL).unwrap();
        let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
        c.mem_write(0x1000_0000, &bytes).unwrap();
        for (a, v) in mem {
            c.mem_write(*a as u64, &v.to_le_bytes()).unwrap();
        }
        for (i, v) in regs.iter().enumerate() {
            c.regs[i] = *v;
        }
        c.regs[13] = 0x100F_0000;
        let until = 0x1000_0000 + 4 * (code.len() as u64 - 1);
        c.insn_limit = 2_000_000; // hang guard: icount mismatch then fails the check
        c.emu_start(0x1000_0000, until, 0, 0).unwrap();
        c
    }

    fn check_arm(name: &str, code: &[u32], regs: [u32; 8], mem: &[(u32, u32)]) {
        let a = run_arm(code, regs, false, mem);
        let b = run_arm(code, regs, true, mem);
        assert!(b.stat_jit_compiles > 0, "{name}: ARM JIT never compiled");
        assert_eq!(a.regs, b.regs, "{name}: regs");
        assert_eq!(a.cpsr & 0xF000_0000, b.cpsr & 0xF000_0000, "{name}: flags");
        assert_eq!(a.icount, b.icount, "{name}: icount");
        assert_eq!(
            a.mem_read_as_vec(0x1008_0000, 256).unwrap(),
            b.mem_read_as_vec(0x1008_0000, 256).unwrap(),
            "{name}: memory"
        );
        println!("{name}: ok (jit insns {})", b.stat_jit_insns);
    }

    #[test]
    fn differential_arm() {
        // loop: add r2,r2,r0; ldr r3,[r1]; str r2,[r1,#4]; mov r4,r2,lsl#2;
        // subs r0,r0,#1; bne loop; b .
        check_arm("arm-loop", &[
            0xE082_2000, 0xE591_3000, 0xE581_2004, 0xE1A0_4102,
            0xE250_0001, 0x1AFF_FFF9, 0xEAFF_FFFE],
            [5000, 0x1008_0000, 0, 0, 0, 0, 0, 0], &[]);
        // conditional execution + cmp + mul + ldm/stm:
        // cmp r2,#100; addlt r4,r4,#1; addge r4,r4,#2; mul r5,r2,r3;
        // stmia r1,{r4,r5}; ldmia r1,{r6,r7}; add r2,r2,#1; subs r0,r0,#1; bne; b .
        check_arm("arm-cond-mul-ldm", &[
            0xE352_0064, 0xB284_4001, 0xA284_4002, 0xE005_5392,
            0xE881_0030, 0xE891_00C0, 0xE282_2001, 0xE250_0001,
            0x1AFF_FFF6, 0xEAFF_FFFE],
            [300, 0x1008_0000, 0, 7, 0, 0, 0, 0], &[]);
        // bl/bx lr subroutine in ARM loop:
        // bl sub; subs r0,r0,#1; bne loop; b .; sub: add r2,r2,r0; bx lr
        check_arm("arm-bl-bx", &[
            0xEB00_0002, 0xE250_0001, 0x1AFF_FFFC, 0xEAFF_FFFE,
            0xE082_2000, 0xE12F_FF1E],
            [2000, 0, 0, 0, 0, 0, 0, 0], &[]);
    }

    #[test]
    fn bench_mips() {
        let code = [0x3201, 0x680B, 0x604A, 0x0094, 0x3801, 0xD1F9, 0xE7FE];
        let (a, ta) = run(&code, [2_000_000, 0x1008_0000, 0, 0, 0, 0, 0, 0], false, &[]);
        let (b, tb) = run(&code, [2_000_000, 0x1008_0000, 0, 0, 0, 0, 0, 0], true, &[]);
        println!("interp {:.0} MIPS, jit {:.0} MIPS ({:.2}x), jit insns {}",
                 a.icount as f64 / ta / 1e6, b.icount as f64 / tb / 1e6, ta / tb, b.stat_jit_insns);
        assert_eq!(a.regs, b.regs);
    }
}
