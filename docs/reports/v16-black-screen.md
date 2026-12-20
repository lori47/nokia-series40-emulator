# Nokia X2 v1.6 — black screen after home (2026-12-17)

Aleph v1.5 video: boots to home, black at ~15 s, LCD shader grid visible.

## Root cause (measured, desktop paced run, RM-709 08.75)
Guest idle power-save sends display-off (DCS 0x28) + sleep-in (0x10):
panel counters offs=3, sleep_in=3 in an 85 s paced run, last power
command 0x10, display_on=false — while GRAM stayed lit
(gram_lit=76341/76800). v1.4's panel model honored 0x28 by blanking
`presented`, so the host screen went black and stayed black.
Pre-v1.4 the frontend showed GRAM directly, so this never happened.

## Fix
- lcd.rs present(): power-save state tracked for readback/counters,
  never blanks the presented frame (emulator panel has no battery;
  matches Android FLAG_KEEP_SCREEN_ON). Trade-off: guest shutdown
  also leaves its last frame up.
- lcd.rs wake(): any host key re-lights instantly (keypad set_key).
- 0x0A power-mode readback now reflects tracked sleep/display state.
- present_stale partial-frame flush unchanged (Java canvases);
  desktop window/web now call it like Android nativeFrame.
- Android: Sharp forced once on upgrade (pref shader_v16; new
  installs already defaulted Sharp, persisted LCD reset once),
  toggle persists after that.

## Verification
- Unit: 14/14 c3emu tests pass, incl. new
  display_off_and_sleep_in_do_not_blank and the two stale-partial
  tests (partial Java frame still flushes after drawing stops,
  not mid-draw).
- Desktop paced: fresh boot, centre key at 8 s/14 s to home,
  idle to 85 s wall (guest 77 s since epoch): final frame home
  screen (keyguard, Unlock) lit, presented_lit=76341=gram_lit
  despite display_on=false/sleep-in. Screenshot:
  reports/v16-idle85-home.png. Before the fix the same style run
  ended presented_lit=0 (pure black).
- APK: versionCode 16 / 1.6, same signing cert as v1.5
  (SHA-256 8ba2d64c...), installs over v1.5, no firmware bundled.
- Not verified: on Aleph's phone; a live Java MIDlet partial frame
  (unit tests only); RM-561/2700 still does not boot to UI.
