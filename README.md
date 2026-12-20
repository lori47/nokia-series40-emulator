# Nokia Series 40 Emulator Research

An open-source research project to run **real Nokia Series 40 firmware** —
bring your own firmware files — on desktop, in the browser, and on Android.

This is a fork of [c3emu](https://github.com/androettop/c3emu) (Nokia C3-00,
RM-614) by androettop, extended by **Aleph Yod** with Nokia X2-01 (RM-709)
support, an Android app, an original Thumb/ARM → AArch64 JIT, and boot
research for the Nokia 2700 (RM-561) and 6300 (RM-217).

> **No firmware is included in this repository.** You must supply firmware
> files from a phone you own (`.mcusw` + `.ppm_*` + `.image_*`). Do not commit
> firmware, ROM dumps, or phone memory images to this repo — `.gitignore`
> blocks the common extensions, but the responsibility is yours.

## Honest status

| Model | Chip | Status |
|---|---|---|
| Nokia C3-00 (RM-614) | Broadcom BCM21351 | Boots to home screen (upstream c3emu) |
| Nokia X2-01 (RM-709) | Broadcom BCM21351 | **Boots real firmware to home screen** on desktop and in the Android APK (v1.8). Menus, gallery, music and Java games run. Game speed is still below real hardware under full load — the JIT helps, full speed is **not** claimed. |
| Nokia 2700 (RM-561) | RAPGSM (ARM926) | **~90% (modelled)** in the Python research harness: clean boot reaches the first real UI — the date/time set screen. **Not home screen yet, no 2700 APK yet.** Several hardware behaviours are labelled models (security data, SIM indication, selftest loopbacks), so the unmodelled figure is lower (~82%). |
| Nokia 6300 (RM-217) | RAPGSM family | ~45% research: battery/timer modelled, stops at an I2C hardware-ID check. No UI, no APK. |

There is **no SIM card and no mobile network** in any model yet. Storage
(phone memory / gallery file injection) works on the X2-01 Android build.

Percentages are milestone estimates, not measurements: files accepted →
code executing → UI reached → input working → speed target met.

## Layout

- `crates/c3emu` — Rust emulator core (ARM926 interpreter + JIT, SoC devices)
- `crates/c3emu-android` — JNI bridge used by the Android app
- `crates/c3emu-web` + `web/` — WebAssembly browser version
- `android-app/` — Android app (Java UI, programmatic layout, no Gradle)
- `research/rm561-2700/` — Nokia 2700 boot-research harness (Python/Unicorn)
- `research/rm217-6300/` — Nokia 6300 boot-research harness
- `tools/` — BB5/FIASCO firmware inspectors and segment analysis (read-only)
- `docs/` — design notes and dated research reports

## Build

### Desktop (C3-00 / X2-01 core)

```bash
# Linux: sudo apt install pkg-config libasound2-dev libx11-dev libxkbcommon-dev libwayland-dev
cargo build --release -p c3emu
./target/release/c3emu path/to/your.mcusw
```

Firmware files named like the `.mcusw` next to it (`.ppm_*`, `.image_*`) are
picked up automatically. Phone memory is kept in `./c3emu-data`.

### Web

```bash
rustup target add wasm32-unknown-unknown
./scripts/build-web.sh
cargo run --release -p c3emu-web --bin serve   # http://localhost:8080
```

### Android APK (X2-01)

Requires JDK 17 and Android SDK build-tools 36 / platform 36, plus the Rust
Android target. No Gradle; a small Python script drives the toolchain.

```bash
rustup target add aarch64-linux-android
cargo build --release -p c3emu-android --target aarch64-linux-android
export JAVA_HOME=/path/to/jdk17
export ANDROID_SDK_ROOT=/path/to/android-sdk
python3 android-app/tools/build.py
# -> android-app/build/NokiaX2-v1.8.apk (debug-signed, for your own testing)
```

Install it, pick your own RM-709 `.mcusw` / `.ppm_*` / `.image_*` files in
the app, then press POWER. The 2700 profile in the app is research UI only —
it does **not** boot RM-561 firmware yet.

### 2700 / 6300 research harness

```bash
pip install unicorn capstone
export RM561_MCU=/path/to/rm561.mcusw
export RM561_PPM=/path/to/rm561.ppm
export RM561_IMAGE=/path/to/rm561.image
cd research/rm561-2700 && python3 idle_trace.py   # see docs/reports/
```

Exact environment flags for the current 2700 milestone are recorded in
`docs/reports/rm561-boot-attempt.md`.

## Build options

| Feature | Notes |
|---|---|
| `desktop` (default) | Window + sound |
| `disasm` | Capstone disassembly in debug reports |
| `unicorn` | Optional Unicorn JIT instead of the built-in interpreter. **GPL-2.0-only: such builds cannot be redistributed.** Default builds do not include it. The research harness uses Unicorn only as a local analysis tool. |

## License

GPL-3.0-or-later — see [LICENSE](LICENSE). This project is a fork of
[c3emu](https://github.com/androettop/c3emu); upstream copyright and license
notices are preserved. See [NOTICE.md](NOTICE.md).

## Legal

Independent project for interoperability, preservation and education. Not
affiliated with or endorsed by Nokia or HMD Global. "Nokia" and "Series 40"
are trademarks of their owners. This repository contains no Nokia firmware
or other copyrighted phone code; use only firmware you are entitled to use.
