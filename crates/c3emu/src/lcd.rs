//! The main display: a MIPI-DCS smart panel behind the display controller (LCDC)
//! @0x08030000 (src/display_chipset_api.c).
//!
//! LCDC registers (from the driver @0x808A3E00..0x808A3F30):
//!   +0x00 W  DCS command byte          +0x04 W  parameter / pixel byte
//!   +0x08 W  read request (0x100)      +0x04 R  read data
//!   +0x18 W  bus / chip select         +0x1C R  status (bit31 idle, bit30 FIFO full,
//!                                                bit21 read data valid)
//! The OS initializes the panel with 0x11 (sleep out), 0x26 (gamma), 0x36 (MADCTL),
//! 0x3A = 6 (18 bpp), 0x2B rows 0..239, 0x2A columns 0..319, then 0x2C (memory write)
//! followed by 3 bytes per pixel (R, G, B, 6 significant bits each).
//!
//! This model keeps the panel's GRAM (320 x 240) and can dump it as a PNG.

use crate::machine::State;

pub const WIDTH: usize = 320;
pub const HEIGHT: usize = 240;
const LCDC: u64 = 0x0803_0000;
const REG_CMD: u64 = 0x00;
const REG_DATA: u64 = 0x04;

pub struct Panel {
    /// RGB888 GRAM (being written by the OS).
    pub gram: Vec<u8>,
    /// Last completed frame (v0.8): copied from GRAM when a
    /// memory-write window finishes, so the frontend never presents
    /// a half-written frame (ghosting: old + new text overlapped
    /// during menu transitions in Aleph's v0.7 video).
    pub presented: Vec<u8>,
    /// Pixels written since the last present.
    writes_since_present: u64,
    cmd: u8,
    params: Vec<u8>,
    col: (usize, usize),
    row: (usize, usize),
    /// Write cursor (x, y) and partial pixel bytes.
    x: usize,
    y: usize,
    pix: Vec<u8>,
    bpp_bytes: usize,
    /// MADCTL (0x36): MY/MX/MV mirror+transpose bits. Java canvases
    /// (MIDlets) may set a rotated/mirrored address mode; ignoring it
    /// drew the game transposed/off-window (white screen, v1.3 video).
    madctl: u8,
    /// Display on (0x29) / off (0x28); inversion (0x21/0x20).
    /// Tracked for readback/counters only: v1.6 the host panel
    /// stays visible through guest power-save (see present()).
    pub display_on: bool,
    /// Sleep in (0x10) / out (0x11), likewise tracked only.
    pub sleeping: bool,
    /// Power-command counters (v1.6 diagnosis: Aleph v1.5 home
    /// screen went black at ~15 s — count 0x28/0x29/0x10/0x11 so a
    /// desktop run proves whether the guest powered the panel
    /// down or drew a black frame).
    pub display_offs: u64,
    pub display_ons: u64,
    pub sleep_ins: u64,
    pub sleep_outs: u64,
    pub last_power_cmd: u8,
    pub last_power_icount: u64,
    inverted: bool,
    /// icount of the last present (stale-partial-frame flush).
    last_present_icount: u64,
    /// icount of the last pixel write (v1.5): a partial frame is only
    /// stale once drawing has actually stopped, not merely once the
    /// last present is old — the old test flushed mid-draw whenever
    /// a frame took >10M insns to draw (Java canvas repaint loops),
    /// alternating partial/black/logo on screen.
    last_write_icount: u64,
    pub pixels_written: u64,
    /// Memory-write commands (0x2C) = frame starts.
    pub frames: u64,
    /// Completed frames whose content differed from / matched the previous one
    /// (hash of GRAM taken when the next frame starts).
    pub frames_changed: u64,
    pub frames_same: u64,
    last_hash: u64,
    /// icount when the last changed frame was detected.
    pub last_change_at: u64,
    pub icount_hint: u64,
    /// Bytes the panel returns on reads (+0x04) for the last read command.
    resp: std::collections::VecDeque<u8>,
    /// Save every changed frame as a PNG here (--frames).
    pub dump_dir: Option<String>,
}

/// Panel IDs answered to "read ID1/2/3" (0xDA/0xDB/0xDC). The driver (0x803746D2) only
/// checks that each is not 0, 0xFF or the command itself ("panel present"); the real
/// values are unknown, these are provisional.
pub const PANEL_IDS: [u8; 3] = [0x45, 0x4B, 0x04];

impl Default for Panel {
    fn default() -> Self {
        Self::new()
    }
}

impl Panel {
    pub fn new() -> Self {
        Panel {
            gram: vec![0; WIDTH * HEIGHT * 3],
            presented: vec![0; WIDTH * HEIGHT * 3],
            writes_since_present: 0,
            cmd: 0,
            params: Vec::new(),
            col: (0, WIDTH - 1),
            row: (0, HEIGHT - 1),
            x: 0,
            y: 0,
            pix: Vec::new(),
            bpp_bytes: 3,
            madctl: 0,
            display_on: true,
            sleeping: false,
            display_offs: 0,
            display_ons: 0,
            sleep_ins: 0,
            sleep_outs: 0,
            last_power_cmd: 0,
            last_power_icount: 0,
            inverted: false,
            last_present_icount: 0,
            last_write_icount: 0,
            pixels_written: 0,
            frames: 0,
            frames_changed: 0,
            frames_same: 0,
            last_hash: 0,
            last_change_at: 0,
            icount_hint: 0,
            resp: Default::default(),
            dump_dir: None,
        }
    }

    /// Publish the current GRAM as the presented frame.
    ///
    /// v1.6 (Aleph v1.5 video: home screen, then black at ~15 s,
    /// LCD grid still visible): the guest's idle power-save sends
    /// display-off (0x28) + sleep-in (0x10) — desktop counters
    /// offs=4/sleep_in=4 in 50 s paced — and v1.4's honoring of
    /// 0x28 blanked `presented` while GRAM stayed lit, so the
    /// host screen went black and stayed black until a wake the
    /// user could not see to trigger. An emulator panel has no
    /// battery to save: like the pre-v1.4 GRAM display (and the
    /// Android FLAG_KEEP_SCREEN_ON), power-save state is tracked
    /// for readback but never blanks the presented frame. The
    /// last GRAM stays visible; the guest redraws on wake. Trade
    /// -off: a guest shutdown also leaves its last frame up.
    fn present(&mut self) {
        if self.writes_since_present > 0 {
            self.presented.copy_from_slice(&self.gram);
            if self.inverted {
                for b in self.presented.iter_mut() { *b = 255 - *b; }
            }
            self.writes_since_present = 0;
            self.last_present_icount = self.icount_hint;
        }
    }

    /// Host key wake (v1.6): a key press lights the panel again
    /// immediately, re-presenting GRAM even if the guest has not
    /// yet sent 0x29/0x11 or redrawn — the real phone wakes on
    /// any key, so the emulator screen must too.
    pub fn wake(&mut self) {
        if !self.display_on || self.sleeping {
            self.display_on = true;
            self.sleeping = false;
            self.writes_since_present += 1;
            self.present();
        }
    }

    /// v1.4: flush a partial frame that never completed its window.
    /// Java MIDlet canvases blit partial windows and may keep issuing
    /// 0x3C (write-continue), so neither window-wrap nor a new command
    /// ever presented the frame: the game drew, the screen stayed on
    /// the white fill (Assassin's Creed video). Called by frontends
    /// on frame fetch.
    /// v1.5: stale = drawing stopped (>2M insns since the last pixel
    /// write, ~10 ms guest) and no present since. The v1.4 test
    /// (>10M insns since last present) both waited ~5x longer to show
    /// a finished splash and flushed mid-draw on slow Java repaints.
    pub fn present_stale(&mut self, icount: u64) {
        self.icount_hint = icount;
        if self.writes_since_present > 0
            && icount.saturating_sub(self.last_write_icount) > 2_000_000
            && icount.saturating_sub(self.last_present_icount) > 2_000_000
        {
            self.present();
        }
    }

    fn command(&mut self, c: u8) {
        // A new command ends any partial memory write: publish what
        // was written so the screen never lags a frame behind.
        if c != 0x3C {
            self.present();
        }
        self.cmd = c;
        self.params.clear();
        self.pix.clear();
        self.resp.clear();
        if let 0xDA..=0xDC = c {
            // first byte read is a dummy, then the ID
            self.resp.extend([0, PANEL_IDS[(c - 0xDA) as usize]]);
        }
        match c {
            // get scanline (0x45): dummy + 16-bit line 0. Some Java
            // canvas drivers poll TE/scanline to pace frames; answering
            // nothing could stall the first frame forever.
            0x45 => self.resp.extend([0, 0, 0]),
            // power mode: booster + normal, + sleep-out (bit4)
            // unless sleeping, + display-on (bit2) unless off.
            0x0A => self.resp.extend([0, 0x88
                | if self.sleeping { 0 } else { 0x10 }
                | if self.display_on { 0x04 } else { 0 }]),
            0x0B => self.resp.extend([0, self.madctl]),
            0x0C => self.resp.extend([0, if self.bpp_bytes == 2 { 5 } else { 6 }]),
            0x28 => { self.display_on = false; self.display_offs += 1;
                      self.last_power_cmd = c; self.last_power_icount = self.icount_hint;
                      self.writes_since_present += 1; self.present(); }
            0x29 => { self.display_on = true; self.display_ons += 1;
                      self.last_power_cmd = c; self.last_power_icount = self.icount_hint;
                      self.writes_since_present += 1; self.present(); }
            0x10 => { self.sleeping = true; self.sleep_ins += 1;
                      self.last_power_cmd = c; self.last_power_icount = self.icount_hint;
                      self.writes_since_present += 1; self.present(); }
            0x11 => { self.sleeping = false; self.sleep_outs += 1;
                      self.last_power_cmd = c; self.last_power_icount = self.icount_hint;
                      self.writes_since_present += 1; self.present(); }
            0x20 => { self.inverted = false; self.writes_since_present += 1; self.present(); }
            0x21 => { self.inverted = true; self.writes_since_present += 1; self.present(); }
            _ => {}
        }
        match c {
            0x2C => {
                self.x = self.col.0;
                self.y = self.row.0;
                if self.frames > 0 {
                    self.finish_frame();
                }
                self.frames += 1;
            }
            0x3C => {} // memory write continue: keep the cursor
            _ => {}
        }
    }

    fn data(&mut self, b: u8) {
        match self.cmd {
            0x2C | 0x3C => self.pixel_byte(b),
            _ => {
                self.params.push(b);
                let p = &self.params;
                match (self.cmd, p.len()) {
                    (0x2A, 4) => self.col = (u16::from_be_bytes([p[0], p[1]]) as usize,
                                             u16::from_be_bytes([p[2], p[3]]) as usize),
                    (0x2B, 4) => self.row = (u16::from_be_bytes([p[0], p[1]]) as usize,
                                             u16::from_be_bytes([p[2], p[3]]) as usize),
                    // COLMOD: 3 = 12 bpp, 5 = 16 bpp (2 bytes/pixel),
                    // 6 = 18 bpp / 7 = 24 bpp (3 bytes/pixel)
                    (0x3A, 1) => self.bpp_bytes = match p[0] & 7 { 3 | 5 => 2, _ => 3 },
                    (0x36, 1) => self.madctl = p[0],
                    _ => {}
                }
            }
        }
    }

    fn pixel_byte(&mut self, b: u8) {
        self.pix.push(b);
        if self.pix.len() < self.bpp_bytes {
            return;
        }
        // Expand to full 8-bit range by bit replication (v0.6: plain
        // shifts/masks capped white at 248/252 and washed colours out).
        let (r, g, bl) = if self.bpp_bytes == 2 {
            let v = u16::from_be_bytes([self.pix[0], self.pix[1]]);
            let (r5, g6, b5) = ((v >> 11) as u8, ((v >> 5) & 0x3F) as u8, (v & 0x1F) as u8);
            ((r5 << 3) | (r5 >> 2), (g6 << 2) | (g6 >> 4), (b5 << 3) | (b5 >> 2))
        } else {
            let e = |v: u8| (v & 0xFC) | ((v >> 2) & 3);
            (e(self.pix[0]), e(self.pix[1]), e(self.pix[2]))
        };
        self.pix.clear();
        // MADCTL address transform: MV transposes, MX/MY mirror.
        let (mut px, mut py) = (self.x, self.y);
        if self.madctl & 0x20 != 0 { std::mem::swap(&mut px, &mut py); }
        if self.madctl & 0x40 != 0 { px = WIDTH - 1 - px.min(WIDTH - 1); }
        if self.madctl & 0x80 != 0 { py = HEIGHT - 1 - py.min(HEIGHT - 1); }
        if px < WIDTH && py < HEIGHT {
            let i = (py * WIDTH + px) * 3;
            self.gram[i..i + 3].copy_from_slice(&[r, g, bl]);
        }
        self.pixels_written += 1;
        self.writes_since_present += 1;
        self.last_write_icount = self.icount_hint;
        self.x += 1;
        if self.x > self.col.1 {
            self.x = self.col.0;
            self.y += 1;
            if self.y > self.row.1 {
                self.y = self.row.0;
                // Memory-write window complete: publish the frame.
                self.present();
            }
        }
    }

    /// Classify the frame just completed as changed / identical to the previous one.
    fn finish_frame(&mut self) {
        // FNV-1a over the GRAM
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for &b in &self.gram {
            h = (h ^ b as u64).wrapping_mul(0x0100_0000_01B3);
        }
        if h == self.last_hash {
            self.frames_same += 1;
        } else {
            self.frames_changed += 1;
            self.last_change_at = self.icount_hint;
            if let Some(dir) = &self.dump_dir {
                let path = format!("{dir}/{:04}_{}M.png", self.frames_changed, self.icount_hint / 1_000_000);
                let _ = self.save_png(&path);
            }
        }
        self.last_hash = h;
    }

    /// Non-black pixels in GRAM / presented (diagnosis + tests).
    pub fn gram_lit(&self) -> usize {
        self.gram.chunks_exact(3).filter(|p| p.iter().any(|&b| b > 16)).count()
    }
    pub fn presented_lit(&self) -> usize {
        self.presented.chunks_exact(3).filter(|p| p.iter().any(|&b| b > 16)).count()
    }

    pub fn save_png(&self, path: &str) -> Result<(), String> {
        let f = std::fs::File::create(path).map_err(|e| format!("{path}: {e}"))?;
        let mut enc = png::Encoder::new(std::io::BufWriter::new(f), WIDTH as u32, HEIGHT as u32);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().map_err(|e| e.to_string())?;
        w.write_image_data(&self.presented).map_err(|e| e.to_string())
    }
}

/// Bus read: data returned by the panel.
pub fn read(s: &mut State, addr: u64) -> Option<u32> {
    if addr == LCDC + REG_DATA {
        return Some(s.panel.resp.pop_front().unwrap_or(0) as u32);
    }
    None
}

/// Bus write: DCS command / data bytes.
pub fn write(s: &mut State, addr: u64, val: u32) {
    match addr.wrapping_sub(LCDC) {
        REG_CMD => {
            s.panel.icount_hint = s.icount;
            s.panel.command(val as u8)
        }
        REG_DATA => {
            // v1.5: pixel writes must timestamp too (only commands
            // did), or last_write/last_present ages are meaningless.
            s.panel.icount_hint = s.icount;
            s.panel.data(val as u8)
        }
        _ => {}
    }
}

/// LCDC data register written by the DMA controller: in DMA mode (LCDC +0x18 bit 31)
/// each 32-bit bus word is one xRGB8888 pixel (the OS frame buffer format), which the
/// LCDC sends to the panel in its configured pixel format.
pub fn write_dma(s: &mut State, addr: u64, val: u32, width: usize) {
    if addr.wrapping_sub(LCDC) != REG_DATA || width != 4 {
        return write(s, addr, val);
    }
    s.panel.icount_hint = s.icount;
    let (r, g, b) = ((val >> 16) as u8, (val >> 8) as u8, val as u8);
    if s.panel.bpp_bytes == 2 {
        let v = ((r as u16 >> 3) << 11) | ((g as u16 >> 2) << 5) | (b as u16 >> 3);
        s.panel.data((v >> 8) as u8);
        s.panel.data(v as u8);
    } else {
        s.panel.data(r);
        s.panel.data(g);
        s.panel.data(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Draw one white pixel at the cursor via a 0x2C window write.
    fn draw_pixel(p: &mut Panel, icount: u64) {
        p.icount_hint = icount;
        p.command(0x2C);
        p.icount_hint = icount;
        for b in [0xFF, 0xFF, 0xFF] {
            p.data(b);
        }
    }

    #[test]
    fn stale_partial_flushes_after_drawing_stops() {
        let mut p = Panel::new();
        draw_pixel(&mut p, 1_000_000);
        // Still drawing / just drew: no flush, presented stays black.
        p.present_stale(2_000_000);
        assert!(p.presented.iter().all(|&b| b == 0));
        // Drawing stopped >2M insns ago: partial frame is published.
        p.present_stale(4_000_001);
        assert_eq!(&p.presented[0..3], &[255, 255, 255]);
    }

    #[test]
    fn display_off_and_sleep_in_do_not_blank() {
        // v1.6 regression: guest idle power-save (0x28 + 0x10)
        // after the home screen must not black the host panel.
        let mut p = Panel::new();
        draw_pixel(&mut p, 1_000_000);
        p.icount_hint = 2_000_000;
        p.command(0x29); // present the white pixel
        assert_eq!(&p.presented[0..3], &[255, 255, 255]);
        p.command(0x28); // display off (power-save)
        assert!(!p.display_on);
        assert_eq!(&p.presented[0..3], &[255, 255, 255]);
        p.command(0x10); // sleep in
        assert!(p.sleeping);
        assert_eq!(&p.presented[0..3], &[255, 255, 255]);
        // A partial Java frame drawn while "off" still presents.
        draw_pixel(&mut p, 3_000_000);
        p.present_stale(6_000_001);
        assert_eq!(&p.presented[0..3], &[255, 255, 255]);
        // Host key wake re-lights instantly.
        p.wake();
        assert!(p.display_on && !p.sleeping);
        assert_eq!(&p.presented[0..3], &[255, 255, 255]);
    }

    #[test]
    fn stale_partial_not_flushed_mid_draw() {
        let mut p = Panel::new();
        draw_pixel(&mut p, 1_000_000);
        // A slow Java repaint writes again 2.5M insns later (0x3C
        // write-continue, so no command-present); a fetch 0.5M after
        // that must not present the half-drawn frame even though the
        // last present is >2M insns old (v1.4 flicker).
        p.icount_hint = 3_500_000;
        p.command(0x3C);
        p.icount_hint = 3_500_000;
        for b in [0xFF, 0xFF, 0xFF] {
            p.data(b);
        }
        p.present_stale(4_000_000);
        assert!(p.presented.iter().all(|&b| b == 0));
    }
}
