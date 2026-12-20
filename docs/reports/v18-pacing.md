# Nokia X2 v1.8 — Bounce still 0.13x, wakeup-batched pacing (2026-12-17)

Aleph v1.7 video (66 s): Bounce Tales timer 0:00 at ~10 s wall ->
0:07 at ~65 s (~0.13x), header Sharp + **Sound** (not Fast),
JIT 98-99%. v1.7 removed the 4-tick catch-up cap but guest time
did not move: the smaller cap was the wakeup deadline.

## Root cause (modelled from video + code)
pace() jumped at most to the next wakeup deadline. In a Java game
with audio that deadline is ~1 ms of guest time away almost always
(GP audio-ramp timer 1 ms, OS tickless compare for Thread.sleep,
keypad): ~5 ticks. Each 8192-insn slice could therefore advance
guest time by at most ~5 ticks however far behind it was. At a
Sound-mode slice wall time of ~8 ms (41 ticks) guest/wall =
5/41 = 0.12x — Aleph's 0.13x. The >1 s lag rebase also forgave
lag every second, so guest time could never recover.

## Fix
- soc.rs pace(): batch wakeups. Jump the full lag in one call;
  every crossed deadline (OS compare, GP timer, keypad) expires
  at the next slice in exact_devices and delivers ONE coalesced
  IRQ per device. The OS timer is tickless — the handler reads
  now, wakes every sleeper past deadline, reprograms relative to
  now — so Java Thread.sleep/currentTimeMillis track wall clock,
  as on a real phone with a slower CPU. Guard kept: inside the
  tick handler's compare-write -> INTC-ack sync window
  (TIMER_SYNC_INSNS) the jump is still capped at the compare
  (v1.5 lost-wakeup hazard); next slice batches.
- Lag rebase threshold 1 s -> 10 s (real background stall only).
- Paced slice 8192 -> 32768 insns (batching makes slice length
  irrelevant to guest time; 4x less slice/device overhead).
- Android: Fast forced on every launch (toggle works within the
  session, does not persist). v1.7's one-time migration was
  consumed earlier and Sound persisted into his video. Fast run
  budget 12 -> 24 ms. Header JIT line shortened, ratio first:
  "JIT 99% ·1.00x ·M 1234blk" (was truncated off-screen).

## Verification
- Unit: 15/15 c3emu tests pass, incl. new batched-jump test
  (jump past armed compare outside sync window, coalesced latch),
  sync-window regression unchanged, slice simulation: 1 ms
  wakeups at 3 MIPS and 1 MIPS guest >50 s per 55 s wall
  (wakeup-capped model: 0.12x).
- Desktop paced RM-709 (fresh storage, centre keys at 8/14 s,
  35 s): guest 27.00 s = wall 27.00 s since epoch, catch-up
  17.55 s, timer latches 2043, overshoot avg 0.55 / max 280
  ticks (coalesced), home screen lit (reports/v18-home.png),
  black-screen fix intact.
- APK: versionCode 18 / 1.8, 558,446 bytes, same signing cert as
  v1.7 (SHA-256 8ba2d64c... verified both), installs over v1.7,
  no firmware bundled (dex + arm64 .so + icons + GPL license).
- Not verified: Aleph's phone; Bounce Tales itself (no JAR
  locally). Guest clock should now track wall; if the game timer
  is frame-count based and animation throughput is the limit,
  timer may still lag — header ratio distinguishes: ratio ~1.00x
  + slow timer = frame/JIT throughput next, ratio <<1 = pacing.

## Phone test
Install over v1.7 (do not uninstall) -> header must read Sharp +
Fast -> POWER -> Bounce Tales 22 s: timer should gain ~+22 s,
header ratio near 1.00x. Screenshot header + video.
