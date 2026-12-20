//! RM-614 SoC core devices the OS scheduler needs: the OS timer, the interrupt
//! controller, IRQ delivery, and WFI (idle) handling.
//!
//! Timer @0x0880_0000 (OS tick source, IRQ line 0):
//!   +0x10  free-running counter (read twice until stable by get_timer @0x80827C10)
//!   +0x0C  compare: the OS writes `now + delta` (0x8069A508) and re-reads it back.
//!          A write arms it; reaching it latches line 0 (edge). A freshly written
//!          compare cannot match for TIMER_SYNC_INSNS: the tick handler acks the INTC
//!          ~38 instructions *after* writing the next compare, and a match landing in
//!          between would be wiped by that ack (the OS would never get another tick).
//!          On hardware the counter ticks far slower than that window (cross-clock-
//!          domain sync), so this only removes an artifact of our coarse clock.
//! INTC @0x0881_0000, three banks (+0x000 lines 0-31, +0x100 32-63, +0x180 64-95):
//!   +0x00  enable mask (1 = enabled; init writes 0, enable = orr @0x8081839A,
//!          disable = bic @0x808183D4)
//!   +0x08  acknowledge, write-1-to-clear (0x80818370)
//!   +0x0C  pending (dispatcher @0x80818620 tests it against its line table)
//! The clock rate is not known; TIMER_INSNS_PER_TICK is a placeholder.

use std::collections::BTreeMap;

use crate::uc::{RegisterARM, RegisterARMCP, Uc};

use crate::layout::*;
use crate::machine::State;

#[derive(Default)]
pub struct SocState {
    /// Raw (unmasked) pending bits per INTC bank.
    pub intc_raw: [u32; 3],
    /// INTC enable masks (bank +0x00), cached from writes.
    pub intc_enable: [u32; 3],
    pub timer_compare: u32,
    pub timer_armed: bool,
    /// icount of the last compare write (for TIMER_SYNC_INSNS).
    pub compare_written_at: u64,
    /// Ticks added by fast-forwarding through WFI.
    pub clock_skip: u64,
    pub irqs_taken: BTreeMap<u32, u64>,
    pub wfi_count: u64,
    /// DSP frame interrupts generated while the MCU was idle.
    pub idle_frames: u64,
    /// Last compare programming: (icount, pc, value, timer now).
    pub last_compare: (u64, u64, u32, u32),
    /// icount of the last timer IRQ delivered.
    pub last_timer_irq: u64,
    /// Real-time pacing (live window): host instant and timer tick at the start. Idle
    /// fast-forward then never runs the phone's clock ahead of the wall clock.
    pub realtime: Option<(crate::clock::Instant, u32)>,
    /// v0.7 fast boot: idle waits fast-forward (no pacing sleeps) until the
    /// first key press after the boot timeouts, or 60 s of wall time. Boot
    /// idles through guest-minutes of SIM/DSP timeouts (measured: guest
    /// tick 3.56M = 696 s at the No-SIM dialog, 6.9 s wall) — sleeping
    /// those off in real time stalls boot for minutes. The guest lead is
    /// taken back out of the RTC when fast boot ends (end_fast_boot), so
    /// the phone clock then runs at wall speed from the correct time.
    pub fast_boot: bool,
    /// Tick at which the per-tick device work last ran (on_block).
    pub last_tick: u32,
    /// Tick of the next TDMA frame interrupt (0 = not started).
    pub next_frame: u32,
    /// TDMA frame interrupts raised.
    pub frames: u64,
    /// Ticks the phone's clock jumped to catch up with the wall clock (pace).
    pub catch_up: u64,
    /// Timer diagnostics (v1.5 MIDlet-stall investigation): how the OS
    /// programs the compare (delta = compare - now at write time,
    /// buckets: past/0, 1, 2-4, 5-16, 17-64, >64 ticks), and how late
    /// the latch is when it fires (overshoot = now - compare). Small
    /// deltas + large overshoot = OS ticks coalescing into one IRQ,
    /// so Thread.sleep / currentTimeMillis run slower than guest time.
    pub compare_writes: u64,
    pub compare_delta_hist: [u64; 6],
    pub timer_latches: u64,
    pub timer_overshoot_sum: u64,
    pub timer_overshoot_max: u64,
    /// pace() catch-up jumps taken, and the largest lag seen (ticks).
    pub pace_jumps: u64,
    pub pace_max_lag_ticks: u64,
}

/// OS timer rate (ticks per second).
pub const TIMER_HZ: u64 = 5120;

/// Real-time pacing (live window, web): the phone's clock is kept on the wall clock.
/// Ahead (the emulator is faster than the 208 MHz part): sleep. Behind (it is slower —
/// e.g. while the OS decodes music it needs the whole CPU): the phone's time jumps
/// forward to the wall clock, as on a phone with a slower CPU. So sound (the DSP plays
/// at the phone's time) and clocks stay real-time and the UI drops frames, instead of
/// everything running in slow motion. Runs that keep up are not affected (they stay
/// deterministic); unpaced runs (headless) are never affected.
/// Start real-time pacing with fast boot (see SocState::fast_boot).
pub fn begin_realtime(s: &mut State) {
    let tick = now(s);
    s.soc.realtime = Some((crate::clock::Instant::now(), tick));
    s.soc.fast_boot = true;
}

/// End fast boot: guest time from here runs at wall speed. The lead the
/// guest built up fast-forwarding boot idle waits is subtracted from the
/// RTC so the phone clock shows host time, not host + boot lead.
pub fn end_fast_boot(s: &mut State) {
    if !s.soc.fast_boot {
        return;
    }
    s.soc.fast_boot = false;
    if let Some((t0, tick0)) = s.soc.realtime {
        let emu_secs = now(s).wrapping_sub(tick0) as u64 / TIMER_HZ;
        let lead = emu_secs.saturating_sub(t0.elapsed().as_secs());
        if lead > 0 {
            crate::rtc::shift_back(s, lead);
        }
        s.soc.realtime = Some((crate::clock::Instant::now(), now(s)));
    }
}

/// A key went down. The first press once boot's idle timeouts have passed
/// (guest time well ahead, or 5 s of wall time) ends fast boot — from
/// then on clock, animations and games run at real speed. An accidental
/// early press during busy boot does not end it (boot would stall).
pub fn note_key(s: &mut State) {
    if !s.soc.fast_boot {
        return;
    }
    if let Some((t0, tick0)) = s.soc.realtime {
        let guest_secs = now(s).wrapping_sub(tick0) as u64 / TIMER_HZ;
        if guest_secs > 30 || t0.elapsed() > std::time::Duration::from_secs(5) {
            end_fast_boot(s);
        }
    }
}

/// `idle` = called from WFI (guest waiting): sleeping off a guest-time
/// lead is correct there and stops the clock racing. Busy code must
/// NOT sleep: v0.9 slept whenever guest time (inflated by catch-up
/// jumps) ran ahead, so a busy game slice (~0.8 ms host) was followed
/// by up to 8 ms of sleep — halving effective MIPS and making games
/// run ~4x slow (Bounce Tales timer 0:03->0:08 in 22 s wall). Busy
/// code is already slower than the 208 MHz part; catch-up jumps alone
/// keep guest time on the wall clock without stealing CPU.
pub fn pace(s: &mut State, idle: bool) {
    let Some((t0, tick0)) = s.soc.realtime else { return };
    if s.soc.fast_boot {
        // No sleeps, no rebasing: the epoch stays at boot so the total
        // guest lead is known for the RTC correction. Safety: if nobody
        // presses a key, stop fast-forwarding after 60 s wall (idle
        // dialog then sleeps in real time instead of racing the clock
        // and burning host CPU).
        if t0.elapsed() > std::time::Duration::from_secs(60) {
            end_fast_boot(s);
        }
        return;
    }
    let emu = std::time::Duration::from_micros(now(s).wrapping_sub(tick0) as u64 * 1_000_000 / TIMER_HZ);
    let wall = t0.elapsed();
    if emu > wall {
        // v0.7: guest time must never run ahead of the wall clock —
        // v0.6 rebased here instead of sleeping, so idle WFI
        // fast-forward made the phone clock/animation race (1 hour
        // in ~6 s idle). Sleep the lead off, capped at 8 ms per call
        // so a queued host key is still picked up promptly; a larger
        // lead shrinks over the next calls (each idle skip adds at
        // most one DSP frame, ~4.7 ms of guest time).
        let ahead = emu - wall;
        if idle && ahead > std::time::Duration::from_millis(1) {
            crate::clock::sleep(ahead.min(std::time::Duration::from_millis(8)));
        }
    } else if wall - emu > std::time::Duration::from_secs(10) {
        // A long host stall (app backgrounded, debugger): don't replay
        // it as a giant guest-time jump — rebase the epoch. v1.8: the
        // threshold was 1 s, which forgave lag every second in a busy
        // game that could not catch up inside the window (guest time
        // permanently slow, epoch rebased under it). Batched jumps
        // (below) now catch up within a slice, so only a real
        // background stall reaches 10 s.
        s.soc.realtime = Some((crate::clock::Instant::now(), now(s)));
    } else {
        // Behind (v0.8): the CPU runs below the 208 MHz guest rate in
        // busy code, so without catch-up guest time crawls (v0.6/v0.7
        // rebased here: clock stayed 09:00 for a whole minute of wall
        // time, music progress stuck at 00:01 — the DSP/audio and RTC
        // all run on guest ticks). Jump the phone clock forward to
        // the wall clock.
        //
        // v1.7 (Aleph v1.6 Bounce Tales: timer 0:03->0:05 in 11.7 s
        // wall, ~6x slow, header JIT ON 99%): the v1.4 cap of 4 ticks
        // per pace() call was itself the throttle. pace() runs once
        // per exact_slice, and a slice executes at most one tick of
        // instructions (40625), so guest time could advance at most
        // 5 ticks (0.98 ms) per slice however far behind it was.
        // Realtime then needs a slice every 0.98 ms of wall time,
        // i.e. >=42 effective MIPS; below that guest time runs at
        // (5 ticks / slice wall time) — at ~7 effective MIPS that is
        // exactly Aleph's 0.17x. JIT % is the share of *instructions*
        // run in JIT code (cumulative), not a speed: the 1% of
        // interpreter/MMIO/exit work can dominate wall time.
        // The cap is gone: jump the full lag. This cannot race the
        // clock (v0.6): the jump is at most the measured lag, so
        // guest time lands on the wall clock, never ahead of it;
        // the ahead/idle sleep path above is unchanged. It cannot
        // coalesce or lose a wakeup (v1.5): the jump still stops at
        // the next wakeup deadline (below), so every armed compare /
        // GP-timer / key deadline is reached and delivered its IRQ
        // before guest time moves past it. Dense wakeups are handled
        // by the smaller paced slice in machine.rs exact_slice, so
        // one wakeup per slice no longer means one wakeup per
        // 40625 instructions. Music: a large jump makes audio::tick
        // consume that much FIFO at once; FIFO_LOW re-arms on level
        // (v0.9) and its 5 ms throttle is in guest ticks, so a jump
        // makes the refill prompt due immediately, not lost.
        //
        // v1.5 (MIDlet splash stall): three changes, measured first.
        // The OS timer is tickless — compare deltas at write time are
        // mostly >64 ticks (desktop boot/menu: hist [0,8,13,225,528,
        // 2085] for [past,1,2-4,5-16,17-64,>64]), so a 4-tick jump
        // does not coalesce periodic ticks. What it could do:
        // 1. Jump *past* an armed compare / GP-timer / key-release
        //    deadline, delivering that wakeup late and compressed
        //    with the next one. Cap the jump at the next wakeup
        //    deadline: guest time may reach a wakeup, never skip it.
        //    If a deadline is already due, jump 0 — the IRQ latches
        //    at the next slice and the handler reprograms first.
        // 2. The old code reset compare_written_at=0 ("sync window
        //    over"), defeating TIMER_SYNC_INSNS: a slice ending in
        //    the ~38-insn window between the tick handler writing
        //    the next compare and acking the INTC, plus a jump
        //    landing on that compare, latched a timer IRQ that the
        //    handler's ack then wiped — no further timer IRQ ever,
        //    so Java Thread.sleep wakeups stop while DSP/key IRQs
        //    keep the canvas flickering (Aleph v1.4 Assassin's Creed:
        //    logo flicker, keys no progress, stuck at splash). The
        //    ack is instruction-based, not time-based, so the sync
        //    window must survive the jump: do not reset it here.
        //    (on_wfi may reset: the CPU cannot WFI inside the
        //    handler's write->ack window.)
        // 3. The 5 ms lag threshold made guest time sawtooth: lag up
        //    to 5 ms, then burst 4-tick jumps. Java frame pacing
        //    (sleep(frame - elapsed)) sees elapsed quantized to
        //    ~5 ms steps. Jump whenever lag >= 2 ticks instead, so
        //    currentTimeMillis tracks the wall clock within ~0.4 ms.
        // v1.8 (Aleph v1.7 Bounce Tales: timer 0:00->0:07 in ~55 s
        // wall, 0.13x, JIT 98-99%, Sound mode): the v1.5/v1.7 rule
        // "never jump past the next wakeup" was itself the throttle
        // once wakeups are dense. In a Java game with audio the next
        // deadline is almost always ~1 ms of guest time away (GP
        // audio-ramp timer, OS tickless compare for Thread.sleep,
        // keypad), so each 8192-insn slice could advance guest time
        // by at most that ~5 ticks however far behind it was: at a
        // slice wall time of ~8 ms (Sound-mode audio + JIT exits)
        // guest/wall = 5 ticks / 41 ticks = 0.12x — Aleph's video.
        // Removing the 4-tick cap in v1.7 changed nothing because
        // the wakeup cap was smaller.
        // Fix: batch the wakeups. Jump the full lag in one pace()
        // call; every deadline crossed (OS compare, GP timer,
        // keypad) expires at the next slice boundary in
        // exact_devices and delivers ONE coalesced IRQ each. The OS
        // timer is tickless: the handler reads `now`, finds every
        // sleeper whose deadline passed, and reprograms the compare
        // relative to now — coalescing is exactly what a real phone
        // with a slower CPU does, and Java Thread.sleep /
        // currentTimeMillis then track the wall clock. The one
        // hazard is the v1.5 sync window: if this slice ended
        // between the tick handler writing the next compare and
        // acking the INTC, jumping onto/past that compare latches
        // an IRQ the pending ack wipes. So while inside the sync
        // window the jump is still capped at the compare; the ack
        // executes within TIMER_SYNC_INSNS, the next slice batches.
        let lag_ticks = (wall - emu).as_micros() as u64 * TIMER_HZ / 1_000_000;
        let jump = catch_up_jump(lag_ticks, pace_jump_cap(s));
        if jump > 0 {
            s.soc.pace_jumps += 1;
            s.soc.pace_max_lag_ticks = s.soc.pace_max_lag_ticks.max(lag_ticks);
            s.soc.clock_skip += jump;
            s.soc.catch_up += jump;
        }
    }
}

/// Catch-up jump for a given lag: the full lag (v1.7 — no per-slice
/// tick cap; v1.8 — wakeups batched, see pace), bounded only by
/// `cap` (the sync-window guard). Lags under 2 ticks are slice
/// granularity, not real lag.
fn catch_up_jump(lag_ticks: u64, cap: u64) -> u64 {
    if lag_ticks < 2 {
        return 0;
    }
    lag_ticks.min(cap)
}

/// v1.8 jump cap: unbounded (batch every crossed wakeup into one
/// coalesced IRQ per device at the next slice) except inside the
/// tick handler's compare-write -> INTC-ack sync window, where the
/// jump must not reach the freshly written compare (v1.5 lost
/// wakeup: the pending ack would wipe the latch).
fn pace_jump_cap(s: &State) -> u64 {
    if s.soc.timer_armed
        && s.icount <= s.soc.compare_written_at + TIMER_SYNC_INSNS + 64
    {
        (s.soc.timer_compare.wrapping_sub(now(s)) as i32).max(0) as u64
    } else {
        u64::MAX
    }
}

/// Ticks until the next guest wakeup deadline pace() must not jump
/// past: the armed OS-timer compare, the GP timer (audio ramp
/// semaphore), or a keypad tap/release. u64::MAX when none is armed;
/// 0 when one is already due.
fn ticks_to_wakeup(s: &State) -> u64 {
    let n = now(s);
    let mut t = u64::MAX;
    if s.soc.timer_armed {
        t = t.min((s.soc.timer_compare.wrapping_sub(n) as i32).max(0) as u64);
    }
    for d in [crate::gptimer::next_deadline(s), crate::keypad::next_deadline(s)].into_iter().flatten() {
        t = t.min((d.wrapping_sub(n) as i32).max(0) as u64);
    }
    t
}

/// (guest seconds, wall seconds, catch-up seconds) since the realtime
/// epoch was last (re)based — for pacing verification reports.
pub fn realtime_report(s: &State) -> Option<(f64, f64, f64)> {
    let (t0, tick0) = s.soc.realtime?;
    Some((
        now(s).wrapping_sub(tick0) as f64 / TIMER_HZ as f64,
        t0.elapsed().as_secs_f64(),
        s.soc.catch_up as f64 / TIMER_HZ as f64,
    ))
}

pub fn now(s: &State) -> u32 {
    (s.icount / TIMER_INSNS_PER_TICK + s.soc.clock_skip) as u32
}

fn enable_mask(s: &State, bank: usize) -> u32 {
    s.soc.intc_enable[bank]
}

/// Bus read: timer counter, INTC pending.
pub fn read(s: &mut State, addr: u64) -> Option<u32> {
    if addr == TIMER_COUNTER {
        sync_clock(s);
        return Some(now(s));
    }
    let bank = INTC_BANKS.iter().position(|&b| addr == b + INTC_PENDING)?;
    update_timer(s);
    Some(raw(s, bank) & enable_mask(s, bank))
}

/// Bus write: timer compare, INTC enable / acknowledge.
pub fn write(s: &mut State, addr: u64, val: u32) {
    if addr == TIMER_COMPARE {
        s.soc.timer_compare = val;
        s.soc.timer_armed = true;
        s.soc.compare_written_at = s.icount;
        s.soc.last_compare = (s.icount, 0, val, now(s));
        s.soc.compare_writes += 1;
        let delta = val.wrapping_sub(now(s)) as i32;
        let bucket = match delta {
            i32::MIN..=0 => 0,
            1 => 1,
            2..=4 => 2,
            5..=16 => 3,
            17..=64 => 4,
            _ => 5,
        };
        s.soc.compare_delta_hist[bucket] += 1;
        return;
    }
    for (bank, &b) in INTC_BANKS.iter().enumerate() {
        if addr == b {
            s.soc.intc_enable[bank] = val;
        } else if addr == b + INTC_ACK {
            s.soc.intc_raw[bank] &= !val;
        }
    }
}

fn update_timer(s: &mut State) {
    let n = now(s);
    if s.soc.timer_armed
        && s.icount >= s.soc.compare_written_at + TIMER_SYNC_INSNS
        && (n.wrapping_sub(s.soc.timer_compare) as i32) >= 0
    {
        s.soc.timer_armed = false;
        s.soc.intc_raw[0] |= 1 << TIMER_IRQ;
        let over = n.wrapping_sub(s.soc.timer_compare) as u64;
        s.soc.timer_latches += 1;
        s.soc.timer_overshoot_sum += over;
        s.soc.timer_overshoot_max = s.soc.timer_overshoot_max.max(over);
    }
}

/// Pending lines of a bank before masking.
fn raw(s: &State, bank: usize) -> u32 {
    let level = if bank == 0 { crate::sim::irq_level(s) | crate::dmac::irq_level(s) } else { 0 };
    s.soc.intc_raw[bank] | level
}

/// Take the IRQ exception if a line is pending+enabled and CPSR.I is clear.
/// `pc` is the next instruction to execute. Returns true if delivered.
fn maybe_take_irq(uc: &mut Uc<'_>, s: &mut State, pc: u64) -> bool {
    let cpsr = uc.reg_read(RegisterARM::CPSR).unwrap_or(0);
    if cpsr & 0x80 != 0 {
        return false;
    }
    let mut line = None;
    for bank in 0..3 {
        let p = raw(s, bank) & enable_mask(s, bank);
        if p != 0 {
            line = Some(32 * bank as u32 + p.trailing_zeros());
            break;
        }
    }
    let Some(line) = line else { return false };
    *s.soc.irqs_taken.entry(line).or_default() += 1;
    if line == TIMER_IRQ {
        s.soc.last_timer_irq = s.icount;
    }
    let mut cp = RegisterARMCP { cp: 15, crn: 1, ..Default::default() };
    let _ = uc.reg_read_arm_coproc(&mut cp);
    let vbase = if cp.val & (1 << 13) != 0 { HIVEC } else { 0 };
    // ARM IRQ entry: mode IRQ, I set, ARM state; LR_irq = next insn + 4; SPSR = CPSR.
    let _ = uc.reg_write(RegisterARM::CPSR, (cpsr & !0x3F) | 0x80 | 0x12);
    let _ = uc.reg_write(RegisterARM::SPSR, cpsr);
    let _ = uc.reg_write(RegisterARM::LR, (pc & !1) + 4);
    let _ = uc.set_pc(vbase + 0x18);
    true
}

/// Per-block step (called from the machine's block hook): advance the timer and take
/// a pending IRQ before the block runs.
/// Real-time mode: icount follows the wall clock (208 M instructions per second).
pub fn sync_clock(s: &mut State) {
    if let Some((t0, base, _)) = s.turbo {
        s.icount = base + (t0.elapsed().as_nanos() as u64 * (TIMER_INSNS_PER_TICK * TIMER_HZ) / 1_000_000_000);
    }
}

/// An interrupt line is pending and enabled at the INTC.
pub fn irq_pending(s: &State) -> bool {
    (0..3).any(|b| raw(s, b) & enable_mask(s, b) != 0)
}

/// Turbo mode: the per-tick device work (on_block without the IRQ part).
pub fn devices(uc: &mut Uc<'_>, s: &mut State) {
    s.soc.last_tick = now(s);
    update_timer(s);
    crate::sim::tick(s);
    crate::keypad::tick(s);
    crate::gptimer::tick(s);
    crate::rtc::tick(s);
    crate::audio::tick(uc, s);
    tdma(s);
    if s.dsp_inject.front().is_some_and(|e| s.icount >= e.0) {
        let (_, e) = s.dsp_inject.pop_front().unwrap();
        s.event(format!("inject DSP status {:04x} {:04x} {:04x} {:04x}", e[0], e[1], e[2], e[3]));
        crate::dsp::push_status(uc, s, e);
    }
}

/// Turbo mode: take a pending IRQ if the CPU accepts it (`pc` = next instruction).
pub fn take_irq(uc: &mut Uc<'_>, s: &mut State, pc: u64) -> bool {
    maybe_take_irq(uc, s, pc)
}

pub fn on_block(uc: &mut Uc<'_>, s: &mut State, addr: u64, thumb: bool) {
    // The devices only change state when the OS-timer tick advances (every 40625
    // instructions) — or right after a compare write, until its sync window ends.
    let t = now(s);
    let in_sync = s.soc.timer_armed && s.icount.wrapping_sub(s.soc.compare_written_at) <= TIMER_SYNC_INSNS + 64;
    if t != s.soc.last_tick || in_sync {
        s.soc.last_tick = t;
        update_timer(s);
        crate::sim::tick(s);
        crate::keypad::tick(s);
        crate::gptimer::tick(s);
        crate::rtc::tick(s);
        crate::audio::tick(uc, s);
        tdma(s);
    }
    if s.dsp_inject.front().is_some_and(|e| s.icount >= e.0) {
        let (_, e) = s.dsp_inject.pop_front().unwrap();
        s.event(format!("inject DSP status {:04x} {:04x} {:04x} {:04x}", e[0], e[1], e[2], e[3]));
        crate::dsp::push_status(uc, s, e);
    }
    if s.soc.intc_raw.iter().any(|&r| r != 0) || raw(s, 0) != 0 {
        // maybe_take_irq reads CPSR (I bit) itself
        maybe_take_irq(uc, s, addr | thumb as u64);
    }
}

/// Called when the CPU halted on WFI. Fast-forwards the clock to the next event:
/// the armed timer compare, or else the DSP's next TDMA frame interrupt (the DSP keeps
/// raising it on hardware even when the MCU sleeps). Always returns true: like the
/// real phone, the idle CPU waits for the next interrupt instead of stopping.
pub fn on_wfi(uc: &mut Uc<'_>, s: &mut State) -> bool {
    if s.turbo.is_some() {
        return wfi_turbo(uc, s);
    }
    s.soc.wfi_count += 1;
    update_timer(s);
    if (0..3).any(|b| raw(s, b) & enable_mask(s, b) != 0) {
        return true; // an enabled interrupt is pending: WFI does not sleep
    }
    // sleep until the next event: timer compare, device deadline or TDMA frame
    let skip = ticks_to_next_event(s);
    if skip > 0 {
        s.soc.clock_skip += skip;
        // Safe here (unlike pace): the CPU cannot WFI inside the tick
        // handler's compare-write -> INTC-ack window, so no ack is
        // outstanding that could wipe the latch this enables.
        s.soc.compare_written_at = 0;
    }
    update_timer(s);
    crate::sim::tick(s);
    crate::keypad::tick(s);
    crate::gptimer::tick(s);
    crate::rtc::tick(s);
    // v1.5: advance audio over the skipped time now, so a FIFO_LOW /
    // DONEPLAY the MCU is idle-waiting on (MMAPI player completion)
    // is already in the status ring when it wakes, not one slice late.
    crate::audio::tick(uc, s);
    if tdma(s) {
        s.soc.idle_frames += 1;
    }
    pace(s, true);
    true
}

/// OS-timer ticks until the next device event (timer compare, device deadlines, the
/// next TDMA frame).
fn ticks_to_next_event(s: &State) -> u64 {
    let n = now(s);
    // Clamp past deadlines to 0 (v1.5): the unclamped wrapping_sub of
    // an already-due compare/deadline read as ~2^32 ticks, so the
    // TDMA cap won and WFI skipped a whole frame past the wakeup.
    let until = |d: u32| (d.wrapping_sub(n) as i32).max(0) as u64;
    let mut t = if s.soc.timer_armed { until(s.soc.timer_compare) } else { u64::MAX };
    for d in [crate::sim::next_deadline(s), crate::keypad::next_deadline(s), crate::gptimer::next_deadline(s)].into_iter().flatten() {
        t = t.min(until(d));
    }
    if s.soc.next_frame != 0 {
        t = t.min((s.soc.next_frame.wrapping_sub(n) as i32).max(0) as u64);
    }
    t.min(DSP_FRAME_TICKS)
}

/// The DSP raises its interrupt every GSM TDMA frame (4.615 ms = DSP_FRAME_TICKS),
/// busy or idle. Returns true when a frame interrupt was raised now.
pub fn tdma(s: &mut State) -> bool {
    let n = now(s);
    if s.soc.next_frame == 0 {
        s.soc.next_frame = n.wrapping_add(DSP_FRAME_TICKS as u32).max(1);
        return false;
    }
    if (n.wrapping_sub(s.soc.next_frame) as i32) < 0 {
        return false;
    }
    s.soc.next_frame = n.wrapping_add(DSP_FRAME_TICKS as u32).max(1);
    s.soc.intc_raw[0] |= 1 << DSP_IRQ;
    s.soc.frames += 1;
    true
}

/// Real-time WFI: really sleep until the next event (the clock is the wall clock).
fn wfi_turbo(uc: &mut Uc<'_>, s: &mut State) -> bool {
    s.soc.wfi_count += 1;
    update_timer(s);
    if (0..3).any(|b| raw(s, b) & enable_mask(s, b) != 0) {
        return true;
    }
    let ticks = ticks_to_next_event(s);
    crate::clock::sleep(std::time::Duration::from_micros(ticks * 1_000_000 / TIMER_HZ));
    sync_clock(s);
    update_timer(s);
    crate::audio::tick(uc, s);
    if tdma(s) {
        s.soc.idle_frames += 1;
    }
    true
}

/// Exact mode: the per-tick device work at the current instruction count (as on_block,
/// without taking the IRQ). Returns the instruction count of the next point where a
/// device can change: the next timer tick, or the end of a fresh compare's sync window.
pub fn exact_devices(uc: &mut Uc<'_>, s: &mut State) -> u64 {
    let t = now(s);
    let sync_end = s.soc.compare_written_at + TIMER_SYNC_INSNS;
    let in_sync = s.soc.timer_armed && s.icount <= sync_end + 64;
    if t != s.soc.last_tick || in_sync {
        s.soc.last_tick = t;
        update_timer(s);
        crate::sim::tick(s);
        crate::keypad::tick(s);
        crate::gptimer::tick(s);
        crate::rtc::tick(s);
        crate::audio::tick(uc, s);
        tdma(s);
    }
    if s.dsp_inject.front().is_some_and(|e| s.icount >= e.0) {
        let (_, e) = s.dsp_inject.pop_front().unwrap();
        s.event(format!("inject DSP status {:04x} {:04x} {:04x} {:04x}", e[0], e[1], e[2], e[3]));
        crate::dsp::push_status(uc, s, e);
    }
    let mut next = (s.icount / TIMER_INSNS_PER_TICK + 1) * TIMER_INSNS_PER_TICK;
    if s.soc.timer_armed && s.icount < sync_end {
        next = next.min(sync_end);
    }
    if let Some(&(at, _)) = s.dsp_inject.front() {
        next = next.min(at.max(s.icount + 1));
    }
    next
}

/// One-line timer/pacing diagnostics for reports (and, if the parent
/// wants it, the Android header): compare-delta histogram, latch
/// overshoot, pace jumps. A MIDlet stall with timer IRQs still
/// latching points at Java/audio; latches frozen while DSP IRQs
/// continue points at a lost timer wakeup.
pub fn diag_line(s: &State) -> String {
    format!("timer cmp {} hist{:?} latch {} over avg{:.2}/max{} pace jumps {} maxlag {}",
            s.soc.compare_writes, s.soc.compare_delta_hist, s.soc.timer_latches,
            s.soc.timer_overshoot_sum as f64 / s.soc.timer_latches.max(1) as f64,
            s.soc.timer_overshoot_max, s.soc.pace_jumps, s.soc.pace_max_lag_ticks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catch_up_jump_caps() {
        assert_eq!(catch_up_jump(0, u64::MAX), 0);
        assert_eq!(catch_up_jump(1, u64::MAX), 0, "slice granularity");
        assert_eq!(catch_up_jump(3, u64::MAX), 3);
        // v1.7: no per-slice tick cap — the full lag is jumped, so a
        // busy game behind by 100 ticks lands on the wall clock in
        // one pace() call instead of crawling at 5 ticks/slice.
        assert_eq!(catch_up_jump(100, u64::MAX), 100, "full lag, uncapped");
        assert_eq!(catch_up_jump(100, 2), 2, "sync-window cap honoured");
        assert_eq!(catch_up_jump(100, 0), 0, "in sync window at compare");
    }

    /// Slice-model simulation of a saturated busy game (Bounce
    /// Tales): each paced slice executes PACED_SLICE_INSNS guest
    /// instructions, wall time advances at the host's effective
    /// MIPS, then pace() jumps catch_up_jump(lag, wakeup distance).
    /// Wakeups rearm `period` ticks after delivery (Java sleep /
    /// OS tickless compare). Returns (guest secs, timer IRQs).
    fn simulate_busy(mips: f64, period: Option<u64>, wall_secs: f64) -> (f64, u64) {
        let slice_insns = crate::machine::PACED_SLICE_INSNS as f64;
        let slice_wall_ticks = slice_insns / (mips * 1e6) * TIMER_HZ as f64;
        let exec_ticks = slice_insns / crate::layout::TIMER_INSNS_PER_TICK as f64;
        let (mut guest, mut wall) = (0f64, 0f64);
        let mut next_wake = period.map(|p| p as f64);
        let mut irqs = 0u64;
        while wall < wall_secs * TIMER_HZ as f64 {
            wall += slice_wall_ticks;
            guest += exec_ticks;
            // v1.8 batched: jump the full lag first, then every
            // wakeup crossed coalesces into one IRQ delivery.
            let lag = wall - guest;
            if lag >= 2.0 {
                guest += catch_up_jump(lag as u64, u64::MAX) as f64;
            }
            if let (Some(p), Some(w)) = (period, next_wake) {
                if guest >= w {
                    irqs += 1;
                    next_wake = Some(guest + p as f64);
                }
            }
        }
        (guest / TIMER_HZ as f64, irqs)
    }

    #[test]
    fn busy_game_guest_time_tracks_wall() {
        // Aleph v1.6: 2 guest seconds in 11.7 s wall at ~7 effective
        // MIPS under the old 4-tick cap. Uncapped, guest time must
        // track wall even at that host speed, for wakeup spacings
        // from a 30 ms Java sleep down to a 5 ms OS deadline; every
        // wakeup still gets its IRQ (count ~= wall / period).
        for period in [None, Some(154), Some(51), Some(26)] {
            let (guest, irqs) = simulate_busy(7.0, period, 11.7);
            assert!(guest > 10.5, "period {period:?}: guest {guest:.2}s / 11.7s wall");
            if let Some(p) = period {
                let want = 11.7 * TIMER_HZ as f64 / p as f64;
                // v1.8 coalescing: crossed wakeups batch into one IRQ
                // per slice, so count < wall/period is expected;
                // guest time tracking (above) is the invariant.
                assert!((irqs as f64) > want * 0.4, "period {p}: {irqs} IRQs, want ~{want:.0}");
            }
        }
        // v1.8 regression (Aleph v1.7: 0.13x): ~1 ms wakeups
        // (5 ticks, GP audio / Java sleep) at a slow 3 MIPS host
        // (Sound-mode slice ~8 ms wall). Wakeup-capped jumps gave
        // guest/wall = 5/41 = 0.12x; batched jumps must track.
        let (guest, _) = simulate_busy(3.0, Some(5), 55.0);
        assert!(guest > 50.0, "1ms wakeups 3 MIPS batched: guest {guest:.2}s / 55s");
        let (guest, _) = simulate_busy(1.0, Some(5), 55.0);
        assert!(guest > 50.0, "1ms wakeups 1 MIPS batched: guest {guest:.2}s / 55s");
    }

    /// State paced 100 ms behind the wall clock, at guest tick 0.
    #[cfg(not(target_arch = "wasm32"))]
    fn lagging_state() -> State {
        let mut s = State::default();
        s.soc.realtime = Some((
            crate::clock::Instant::now() - std::time::Duration::from_millis(100),
            0,
        ));
        s
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn pace_jump_batches_past_armed_compare() {
        // v1.8: outside the sync window the jump batches past the
        // compare (100 ms lag = 512 ticks); the expired compare
        // latches one coalesced IRQ at the next slice.
        let mut s = lagging_state();
        s.icount = 1_000_000;
        s.soc.timer_armed = true;
        s.soc.timer_compare = now(&s) + 2;
        s.soc.compare_written_at = 0; // ack long executed
        pace(&mut s, false);
        assert!(s.soc.clock_skip > 400, "batched jump {}", s.soc.clock_skip);
        update_timer(&mut s);
        assert_ne!(s.soc.intc_raw[0] & (1 << TIMER_IRQ), 0, "coalesced latch");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn pace_jump_keeps_sync_window() {
        // Regression (v1.5): pace must not reset compare_written_at.
        // A slice ending inside the handler's compare-write -> ack
        // window plus a jump onto the compare would latch a timer
        // IRQ that the ack wipes, killing all later wakeups.
        let mut s = lagging_state();
        s.icount = 1_000_000;
        s.soc.timer_armed = true;
        s.soc.timer_compare = now(&s) + 1;
        s.soc.compare_written_at = s.icount - 10; // ack not yet executed
        pace(&mut s, false);
        assert_eq!(s.soc.compare_written_at, s.icount - 10);
        update_timer(&mut s);
        assert_eq!(s.soc.intc_raw[0] & (1 << TIMER_IRQ), 0,
                   "no latch before the ack window has executed");
        s.icount += TIMER_SYNC_INSNS;
        update_timer(&mut s);
        assert_ne!(s.soc.intc_raw[0] & (1 << TIMER_IRQ), 0,
                   "latch once the window has executed");
    }

    #[test]
    fn ticks_to_wakeup_past_deadline_is_zero() {
        let mut s = State::default();
        s.soc.clock_skip = 1000;
        s.soc.timer_armed = true;
        s.soc.timer_compare = 900; // already due
        assert_eq!(ticks_to_wakeup(&s), 0);
        assert_eq!(ticks_to_next_event(&s), 0, "WFI must not skip past it");
        s.soc.timer_compare = 1010;
        assert_eq!(ticks_to_wakeup(&s), 10);
    }
}
