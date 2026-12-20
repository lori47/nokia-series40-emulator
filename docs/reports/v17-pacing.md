# Nokia X2 v1.7 — Bounce Tales ~6x slow + LCD grid (2026-12-17)

Aleph v1.6 Bounce Tales video: game timer 0:03->0:05 in 11.7 s wall
(~0.17x), LCD shader grid still visible, header JIT ON 99%.

## Diagnosis (measured/modelled)
- JIT % = JIT instructions / total instructions, cumulative since
  boot (c3emu-android nativeJitStatus). It is a share, not a speed:
  the 1% interpreter/MMIO/JIT-exit work can dominate wall time.
- Pacing was the throttle. pace() ran once per exact_slice; a slice
  executes at most 1 OS tick of instructions (40625 insns =
  0.195 ms guest) and the v1.4 catch-up jump was capped at 4 ticks,
  so guest time advanced at most 5 ticks (0.98 ms) per slice however
  far behind it was. Realtime needs a slice every 0.98 ms wall,
  i.e. >=42 effective MIPS. Slice model (exec 1 tick + jump
  min(4, lag, wakeup distance)): at 7 effective MIPS guest/wall =
  0.17 — exactly Aleph's 2 s / 11.7 s; at 15 MIPS 0.36, 25 MIPS
  0.60, 35 MIPS 0.84. Desktop (47-87 MIPS interpreter) never hit
  the cap, which is why desktop paced runs showed guest = wall.
- Frame present (Fast 50 ms), Java Thread.sleep hint (native
  take_sleep = 0; pace idle sleeps inside nativeRun's budget) and
  the 12 ms nativeRun budget are not throttles at this scale. Fast
  mode persisted state was unknown from the video, so v1.7 forces
  it once (below).

## Fix
- soc.rs pace(): catch-up jump is the full lag, no per-slice tick
  cap. Still bounded by the next wakeup deadline (armed OS compare /
  GP timer / key release — v1.5 guard), so no wakeup is jumped past,
  coalesced or lost, and compare_written_at is still not reset
  (sync-window/ack race). Jump <= measured lag, so guest time lands
  on the wall clock and can never race ahead of it (v0.6); the
  ahead/idle WFI sleep path is unchanged. >1 s lag still rebases
  (background stall guard). Music: a large jump makes audio::tick
  consume that much FIFO at once; FIFO_LOW re-arms on level (v0.9)
  and its throttle is guest-tick based, so the refill prompt becomes
  due immediately after a jump, not lost.
- machine.rs: paced exact slices capped at 8192 insns (was the
  40625-insn tick boundary). With dense wakeups (audio GP timer
  ~1 ms, OS deadlines ~5 ms) one wakeup per long slice would still
  throttle catch-up even uncapped; short slices deliver wakeup IRQs
  promptly. Unpaced exact runs keep tick-boundary slices/determinism.
- Header: JIT line now appends guest/wall speed ratio (e.g. 1.00x)
  since the pacing epoch, so a screenshot proves pacing, not just
  JIT share.
- Android: one-time v1.7 migration forces Sharp + Fast (fresh keys
  shader_v17/fast_v17, commit() + direct assignment; the v1.6
  shader_v16 apply()-based reset evidently did not take). Both
  toggles work and persist after that first launch.

## Verification
- Unit: 15/15 c3emu tests pass, incl. new
  busy_game_guest_time_tracks_wall slice-model simulation: at
  7 effective MIPS, wakeup periods none/30 ms/10 ms/5 ms all give
  guest >10.5 s per 11.7 s wall with ~wall/period timer IRQs;
  2 ms wakeups at 15 MIPS also track. Existing v1.5 tests
  (pace_jump_stops_at_armed_compare, pace_jump_keeps_sync_window)
  still pass.
- Desktop paced (RM-709 08.75, fresh storage, centre keys):
  pre-fix 30 s run guest 21.98 vs wall 22.00, max lag 2832 ticks
  (553 ms), timer IRQ0 2372; post-fix same script guest 22.00 =
  wall 22.00, max lag 313 ticks (61 ms). 50 s post-fix run to home
  screen (reports/v17-home.png, lit, Unlock): guest 42.00 = wall
  42.00, timer IRQ0 2899 (~69/s), latch overshoot avg/max 0,
  presented_lit = gram_lit = 76341 (v1.6 black-screen fix intact).
- APK: versionCode 17 / 1.7, same signing cert as v1.6
  (SHA-256 8ba2d64c...), installs over v1.6, no firmware bundled
  (dex + arm64 .so + icons + GPL license only).
- Not verified: on Aleph's phone; a real MIDlet under the new
  pacing (desktop has no Bounce Tales navigation script); music
  playback under large catch-up jumps (reasoned + FIFO_LOW logic,
  not measured with a track).

## Honest expectation
Guest time (game timer, currentTimeMillis, Thread.sleep) should now
track the wall clock even if the host is far below 208 MIPS, so the
Bounce Tales timer should advance ~1 s per wall second. Frame rate
is still host-limited: animation may be choppy and fixed-timestep
game physics can still feel slow-motion even with a realtime timer.
That distinction is what the phone test + header ratio will show.
