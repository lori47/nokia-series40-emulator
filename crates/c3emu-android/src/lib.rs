//! Android JNI frontend for the RM-709 fork of c3emu (GPL-3.0-or-later).
//! Native ARM64 interpreter core; firmware is user-picked, never bundled.

use std::cell::RefCell;
use std::path::PathBuf;

use c3emu::clock::Instant;
use c3emu::machine::{parse_mmio_model, Machine};
use jni::objects::{JByteArray, JClass, JIntArray, JShortArray, JString};
use jni::sys::{jdouble, jint};
use jni::JNIEnv;

#[derive(Default)]
struct Emu {
    muted: bool,
    files: [Option<Vec<u8>>; 3],
    machine: Option<Machine<'static>>,
    sink: c3emu::audio::Sink,
    stopped: bool,
}

thread_local! {
    static EMU: RefCell<Emu> = RefCell::new(Emu::default());
}

fn with<T>(f: impl FnOnce(&mut Emu) -> T) -> T {
    EMU.with(|e| f(&mut e.borrow_mut()))
}

/// Pin this (emulator) thread to the phone's big cores (v0.6, full
/// CPU): cores whose cpu_capacity is at least 75% of the maximum.
/// Best-effort: any failure leaves the default affinity.
fn pin_to_big_cores() {
    let mut caps: Vec<(usize, u64)> = Vec::new();
    for cpu in 0..16 {
        let p = format!("/sys/devices/system/cpu/cpu{cpu}/cpu_capacity");
        if let Ok(s) = std::fs::read_to_string(&p) {
            if let Ok(v) = s.trim().parse::<u64>() {
                caps.push((cpu, v));
            }
        }
    }
    let Some(max) = caps.iter().map(|c| c.1).max() else { return };
    let big: Vec<usize> = caps.iter()
        .filter(|c| c.1 * 4 >= max * 3)
        .map(|c| c.0)
        .collect();
    if big.is_empty() || big.len() == caps.len() {
        return;
    }
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        for cpu in big {
            libc::CPU_SET(cpu, &mut set);
        }
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aleph_nokiax2research_NativeCore_nativeSetFile(
    env: JNIEnv,
    _class: JClass,
    kind: jint,
    data: JByteArray,
) {
    if let Ok(bytes) = env.convert_byte_array(&data) {
        with(|e| {
            if (0..3).contains(&kind) {
                e.files[kind as usize] = Some(bytes);
            }
        });
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aleph_nokiax2research_NativeCore_nativeBoot(
    mut env: JNIEnv,
    _class: JClass,
    storage_dir: JString,
    unix_secs: jni::sys::jlong,
    utc_offset_secs: jni::sys::jlong,
) -> jint {
    let dir: String = match env.get_string(&storage_dir) {
        Ok(s) => s.into(),
        Err(_) => return 1,
    };
    pin_to_big_cores();
    with(|e| {
        e.machine = None;
        e.stopped = false;
        // take, not clone: no second 27 MB copy of the firmware in RAM
        // (Java re-sends the files on every POWER press).
        let Some(fw) = e.files[0].take() else { return 1 };
        let dir = PathBuf::from(dir);
        let _ = std::fs::create_dir_all(&dir);
        // Factory C: drive from the content image, once.
        if let Some(content) = &e.files[2] {
            let target = dir.join("dev0.img");
            if !target.exists() {
                if let Ok(c) = c3emu::content::parse(content) {
                    use std::io::{Seek, SeekFrom, Write};
                    if let Ok(mut f) = std::fs::File::create(&target) {
                        let min = c3emu::storage::DEFAULT_DEV_SECTORS as u64 * c3emu::storage::SECTOR;
                        let _ = f.set_len(c.volume_bytes.max(min));
                        for (addr, d) in &c.blocks {
                            let _ = f.seek(SeekFrom::Start(*addr));
                            let _ = f.write_all(d);
                        }
                    }
                }
            }
        }
        let Ok(model) = parse_mmio_model(c3emu::machine::DEFAULT_MMIO_MODEL) else { return 1 };
        let Ok(mut m) = Machine::new(0, model) else { return 1 };
        let opt = c3emu::boot::BootOptions {
            oslog_echo: false,
            isi: false,
            storage: c3emu::storage::Backend::Dir(dir),
        };
        let Ok((entry, _log)) = c3emu::boot::setup(&mut m, &fw, e.files[1].as_deref(), opt) else {
            return 1;
        };
        if let Ok(mut q) = e.sink.lock() {
            q.clear();
        }
        m.st.borrow_mut().audio.sink = Some(e.sink.clone());
        m.st.borrow_mut().audio.muted = e.muted;
        {
            let mut st = m.st.borrow_mut();
            c3emu::soc::begin_realtime(&mut st);
            st.rtc.epoch = c3emu::rtc::epoch_from_unix(unix_secs, utc_offset_secs);
        }
        m.fast_start(entry);
        e.machine = Some(m);
        0
    })
}

/// Run for about budget_ms of host time. Returns sleep hint ms, or -1 stopped.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aleph_nokiax2research_NativeCore_nativeRun(
    _env: JNIEnv,
    _class: JClass,
    budget_ms: jdouble,
) -> jdouble {
    with(|e| {
        let Some(m) = e.machine.as_mut() else { return -1.0 };
        if e.stopped {
            return -1.0;
        }
        let t0 = Instant::now();
        loop {
            if m.fast_slice(u64::MAX).is_err() {
                e.stopped = true;
                return -1.0;
            }
            let slept = c3emu::clock::take_sleep();
            if slept > 0.0 {
                return slept;
            }
            if t0.elapsed().as_secs_f64() * 1000.0 >= budget_ms {
                return 0.0;
            }
        }
    })
}

/// Fill pixels[320*240] with ARGB. v0.6: write straight into the Java
/// array's elements (no per-frame Vec allocation + extra copy).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aleph_nokiax2research_NativeCore_nativeFrame(
    mut env: JNIEnv,
    _class: JClass,
    pixels: JIntArray,
) {
    with(|e| {
        // SAFETY: single emulator thread owns this array while filling;
        // the UI thread only reads it after we return and hand it over.
        let Ok(mut elems) = (unsafe {
            env.get_array_elements(&pixels, jni::objects::ReleaseMode::CopyBack)
        }) else {
            return;
        };
        if let Some(m) = &e.machine {
            // v1.4: flush partial Java-canvas frames that never
            // completed their LCD window (white-screen MIDlets).
            m.st.borrow_mut().panel.present_stale(m.uc.icount);
            let st = m.st.borrow();
            for (px, rgb) in elems.iter_mut().zip(st.panel.presented.chunks_exact(3)) {
                *px = (0xFF << 24) | ((rgb[0] as i32) << 16) | ((rgb[1] as i32) << 8) | rgb[2] as i32;
            }
        } else {
            elems.fill(0);
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aleph_nokiax2research_NativeCore_nativeKey(
    _env: JNIEnv,
    _class: JClass,
    index: jint,
    down: jint,
) {
    with(|e| {
        if let Some(m) = &e.machine {
            let mut st = m.st.borrow_mut();
            if down != 0 {
                c3emu::keypad::host_down(&mut st, index as u8);
            } else {
                c3emu::keypad::host_up(&mut st, index as u8);
            }
        }
    })
}

/// Drain stereo i16 44.1kHz audio into buf; returns sample count.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aleph_nokiax2research_NativeCore_nativeAudio(
    mut env: JNIEnv,
    _class: JClass,
    buf: JShortArray,
) -> jint {
    with(|e| {
        // v0.6: drain straight into the Java array (no per-call Vec).
        // SAFETY: single emulator thread owns this array while filling.
        let Ok(mut elems) = (unsafe {
            env.get_array_elements(&buf, jni::objects::ReleaseMode::CopyBack)
        }) else {
            return 0;
        };
        let mut n = 0usize;
        if let Ok(mut q) = e.sink.lock() {
            n = q.len().min(elems.len());
            for slot in elems.iter_mut().take(n) {
                *slot = q.pop_front().unwrap_or(0);
            }
            // Bound latency: if the producer ran far ahead (clock jump,
            // long stall), drop stale audio instead of playing it late.
            while q.len() > 44100 {
                q.pop_front();
            }
        }
        n as jint
    })
}

/// v1.3 JIT status for the header (Aleph v1.2 dynarec still very
/// slow - show on-screen whether JIT actually enabled on his phone
/// and what share of instructions run in JIT). Short text only:
/// "JIT ?" (no machine), "JIT OFF", or "JIT ON 62% · 1234 blk"
/// (pct = JIT insns / total insns, blk = blocks compiled).
/// Must be called on the emulator thread (thread-local state),
/// like every native call.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aleph_nokiax2research_NativeCore_nativeJitStatus(
    env: JNIEnv,
    _class: JClass,
) -> jni::sys::jstring {
    let s = with(|e| match &e.machine {
        None => "JIT ?".to_string(),
        Some(m) if !m.uc.jit_enabled => "JIT OFF".to_string(),
        Some(m) => {
            // u128: 100 * stat can never overflow, however long it runs.
            let pct = if m.uc.icount == 0 {
                0
            } else {
                (100u128 * m.uc.stat_jit_insns as u128 / m.uc.icount as u128) as u64
            };
            // M = memfd arena, A = anonymous fallback arena: tells us
            // from Aleph's screenshot which execmem path his Samsung
            // allowed (v1.2 was silent about this).
            let kind = match m.uc.jit_probe_kind { 1 => "M", 2 => "A", _ => "?" };
            // v1.7: guest/wall speed ratio since the pacing epoch
            // (rebased when fast boot ends). JIT % alone is only the
            // share of instructions run in JIT code, not a speed —
            // Aleph's v1.6 Bounce Tales showed JIT ON 99% while the
            // game timer ran ~6x slow. 1.00x = guest time tracks
            // the wall clock; well under 1 = pacing still throttled.
            let ratio = match c3emu::soc::realtime_report(&m.st.borrow()) {
                Some((guest, wall, _)) if wall > 2.0 => {
                    format!(" \u{00B7}{:.2}x", guest / wall)
                }
                _ => String::new(),
            };
            format!("JIT {pct}%{ratio} \u{00B7}{kind} {}blk", m.uc.stat_jit_compiles)
        }
    });
    match env.new_string(s) {
        Ok(js) => js.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// v1.1 performance mode: mute sample generation in the core (the
/// guest still sees normal FIFO consumption). Must be called on the
/// emulator thread (thread-local state), like every native call.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_aleph_nokiax2research_NativeCore_nativeSetMuted(
    _env: JNIEnv,
    _class: JClass,
    muted: jint,
) {
    with(|e| {
        e.muted = muted != 0;
        if let Some(m) = &e.machine {
            m.st.borrow_mut().audio.muted = e.muted;
        }
    });
}
