//! Headless boot benchmark: jit_boot <mcusw> <ppm> <image> <storage-dir>
//! <max-insns> <out.ppm>. C3EMU_JIT=0 runs the pure interpreter for A/B.
use c3emu::machine::{parse_mmio_model, Machine, DEFAULT_MMIO_MODEL};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let fw = std::fs::read(&a[1]).unwrap();
    let ppm = std::fs::read(&a[2]).unwrap();
    let content = std::fs::read(&a[3]).unwrap();
    let dir = PathBuf::from(&a[4]);
    let max_insns: u64 = a[5].parse().unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("dev0.img");
    if !target.exists() {
        if let Ok(c) = c3emu::content::parse(&content) {
            let mut f = std::fs::File::create(&target).unwrap();
            let min = c3emu::storage::DEFAULT_DEV_SECTORS as u64 * c3emu::storage::SECTOR;
            f.set_len(c.volume_bytes.max(min)).unwrap();
            for (addr, d) in &c.blocks {
                f.seek(SeekFrom::Start(*addr)).unwrap();
                f.write_all(d).unwrap();
            }
        }
    }
    let model = parse_mmio_model(DEFAULT_MMIO_MODEL).unwrap();
    let mut m = Machine::new(0, model).unwrap();
    let opt = c3emu::boot::BootOptions {
        oslog_echo: false,
        isi: false,
        storage: c3emu::storage::Backend::Dir(dir),
    };
    let (entry, _log) = c3emu::boot::setup(&mut m, &fw, Some(&ppm), opt).unwrap();
    println!("jit_enabled={}", m.uc.jit_enabled);
    m.fast_start(entry);
    // Scripted centre-key (60) presses: No-SIM Accept, then date/time Save.
    let keys: [(u64, bool); 4] = [(600_000_000, true), (650_000_000, false),
                                  (1_200_000_000, true), (1_250_000_000, false)];
    let mut ki = 0;
    let t = std::time::Instant::now();
    loop {
        if ki < keys.len() && m.uc.icount >= keys[ki].0 {
            let mut st = m.st.borrow_mut();
            if keys[ki].1 { c3emu::keypad::host_down(&mut st, 60); }
            else { c3emu::keypad::host_up(&mut st, 60); }
            ki += 1;
        }
        if std::env::var("TRACE").is_ok() && m.uc.icount > std::env::var("TRACE_FROM").ok().and_then(|v| v.parse().ok()).unwrap_or(9_000_000) {
            let pc = m.uc.reg_read(c3emu::cpu::RegisterARM::PC).unwrap_or(0);
            let cpsr = m.uc.reg_read(c3emu::cpu::RegisterARM::CPSR).unwrap_or(0);
            println!("trace {} pc={pc:#x} cpsr={cpsr:#x}", m.uc.icount);
        }
        match m.fast_slice(max_insns) {
            Ok(()) => {}
            Err(why) => { println!("stop: {why}"); break; }
        }
    }
    let wall = t.elapsed().as_secs_f64();
    println!("icount={} wall={:.2}s MIPS={:.0} jit_compiles={} jit_blocks={} jit_insns={} ({:.1}% of insns)",
        m.uc.icount, wall, m.uc.icount as f64 / wall / 1e6,
        m.uc.stat_jit_compiles, m.uc.stat_jit_blocks, m.uc.stat_jit_insns,
        100.0 * m.uc.stat_jit_insns as f64 / m.uc.icount.max(1) as f64);
    {
        let pc = m.uc.reg_read(c3emu::cpu::RegisterARM::PC).unwrap_or(0);
        let cpsr = m.uc.reg_read(c3emu::cpu::RegisterARM::CPSR).unwrap_or(0);
        let regs: Vec<String> = (0..15).map(|n| format!("r{n}={:#x}", m.reg(n))).collect();
        println!("pc={pc:#x} cpsr={cpsr:#x} {}", regs.join(" "));
    }
    if let Ok(d) = std::env::var("DUMP") {
        let addr = u64::from_str_radix(d.trim_start_matches("0x"), 16).unwrap_or(0);
        match m.uc.mem_read_as_vec(addr, 128) {
            Ok(b) => {
                let hw: Vec<String> = b.chunks_exact(2).map(|c| format!("{:04x}", u16::from_le_bytes([c[0], c[1]]))).collect();
                println!("dump {addr:#x}: {}", hw.join(" "));
            }
            Err(e) => println!("dump err {e:?}"),
        }
    }
    println!("thumb_block_insns={} arm_block_insns={} jit_reject push/pop={} bl/bx={} shiftreg={} hiregpc={} swi={} other={}",
        m.uc.stat_thumb_block_insns, m.uc.stat_arm_block_insns,
        m.uc.stat_jit_reject[0], m.uc.stat_jit_reject[1], m.uc.stat_jit_reject[2],
        m.uc.stat_jit_reject[3], m.uc.stat_jit_reject[4], m.uc.stat_jit_reject[5]);
    if a.len() > 6 {
        let st = m.st.borrow();
        let mut out = Vec::with_capacity(15 + 320 * 240 * 3);
        out.extend_from_slice(b"P6\n320 240\n255\n");
        out.extend_from_slice(&st.panel.presented);
        std::fs::write(&a[6], out).unwrap();
        let lit = st.panel.presented.iter().filter(|&&b| b > 16).count();
        println!("framebuffer lit bytes={lit}");
    }
}
