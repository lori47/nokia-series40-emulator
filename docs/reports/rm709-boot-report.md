# Nokia X2-01 (RM-709) real firmware boot — 2026-12-16

**Result: BOOTS to home screen** (desktop, c3emu fork) with Aleph's own
RM-709 08.75 files (.mcusw + .ppm_ms + .image_ms_059H465). No firmware
redistributed or bundled anywhere.

## Proof (framebuffer screenshots)
- `rm709-no-sim.png` — "No SIM card inserted. Start up phone without SIM card? Accept / Reject"
- `rm709-startup-hands.png` — Nokia startup hands animation
- `rm709-home-screen.png` — home screen, "No SIM card", 09:00, Go to / Menu / Names

## How
Forked c3emu (GPL-3.0-or-later, commit 9b0d3ae; Nokia C3-00 RM-614,
same BCM21351) on branch `rm709-x2`, relocated RM-614 firmware-specific
HLE hook addresses to RM-709 08.75:
- oslog loggers by call-count match (5013/1955/1028 vs 5130/1955/1029)
- storage/XSR ops table found by pointer-run scan (pool 0x801EB6C4);
  open/read/write/delete/block-size/BML-open + sectors table
- adc_read via "ADCMGR returned TIMEOUT" xref (0x80672FF0)
- DSP version-wait patch via phyframe.c:1073 crash (0x8073F4AE)
- i2c delay loops (0x806EE5CC / 0x806EE610)
- PA secure-call return (0x8055CB6E) — unblocked UI_TASK after startup

Boot sequence verified headless: OS init → No SIM dialog (~495M insns)
→ centre key (60) Accept → hands animation (~788-887M) → date/time
setup (~1.49B) → Save (key 60) → home screen (~1.99B insns, ~34 s host
at ~90 MIPS interpreter; phone clock paced in live mode).

## Android APK v0.2
`NokiaX2-v0.2.apk` (489 KB): native ARM64 Rust interpreter core
(libc3emu_android.so, JNI, no Unicorn/JIT — GPL-clean; phone CPU runs
the interpreter), simple UI per Aleph: no codes/logs, only green
"✓ PASS", 3 file pickers + POWER + keypad. Firmware user-picked via
SAF, storage in app-private files, audio via AudioTrack.
GPL source: `NokiaX2-v0.2-source-GPL.zip` + LICENSE in APK assets.
**Phone test pending** (Aleph): install, pick 3 files, POWER, wait
boot (minutes possible on phone), screenshot. Note: first boot shows
No SIM → press OK (centre), then date/time → OK Save → home.
Soft-key indices 43/29 assumed from trace; centre 60 verified.

## Limits (same as c3emu)
No SIM/network, no camera/Bluetooth/WLAN, DSP audio HLE. Interpreter
~100 MIPS desktop; S20 FE ARM64 should be usable, animation may drop
frames. Debug-signed APK.
