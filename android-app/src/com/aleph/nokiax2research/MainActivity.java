package com.aleph.nokiax2research;

import android.app.Activity;
import android.content.Intent;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;
import android.net.Uri;
import android.os.Bundle;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.TimeZone;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;

// Nokia X2-01 (RM-709) real firmware emulator v1.7.
// v1.7 (Aleph v1.6 Bounce Tales video: game timer 0:03->0:05 in
// 11.7 s wall, ~6x slow, LCD grid still visible): pacing was the
// throttle, not the JIT — catch-up jumps were capped at 4 OS
// ticks per slice and a slice executes at most 1 tick of
// instructions, so guest time advanced at most ~0.98 ms per slice
// however far behind it was (realtime needed >=42 effective MIPS;
// JIT 99% is only the share of instructions run in JIT code, not
// a speed). Core now jumps the full lag in one step, still never
// past the next wakeup deadline (no lost/coalesced timer IRQ,
// v1.5) and never ahead of the wall clock (no racing, v0.6);
// paced slices are shorter (8192 insns) so dense wakeups are
// delivered promptly. Header JIT line now also shows the
// guest/wall speed ratio (1.00x = realtime). One-time v1.7
// migration forces Sharp + Fast once (new keys, commit() +
// direct assignment — the v1.6 shader_v16 reset evidently did
// not take on Aleph's phone); both toggles work and persist
// after that.
// v1.6 (Aleph v1.5 video: boots to home, black screen at ~15 s
// with the LCD shader grid visible): the guest's idle power-save
// sends display-off/sleep-in and v1.4's panel model blanked the
// presented frame (GRAM stayed lit) — the core now tracks
// power-save state for readback but never blanks the host panel,
// and any key wakes it instantly (see lcd.rs present()/wake()).
// Shader: Sharp is the default and is forced once on upgrade
// (Aleph's persisted LCD grid made the black screen look broken
// and hides exact pixels); the Sharp/LCD toggle still works and
// persists after that one-time migration.
// v1.3 (Aleph: v1.2 dynarec still very slow, other games stuck):
// JIT now chains blocks (guest regs stay in host regs across
// blocks), compiles ARM blocks too (v1.2 Thumb only), hot
// threshold 32 -> 4, one 32 MB code arena instead of per-block
// mmap; header shows JIT ON/OFF + % + block count + M/A arena
// kind so a screenshot proves JIT state on his Samsung. Fixed a
// JIT bug that stuck games: Thumb ldmia with the base register in
// the list loaded the base first, so a TLB miss part-way resumed
// in the interpreter with a corrupted base; base now loads last.
// Correction (Aleph): he wants a Nokia 2700 emulator like
// the X2-01, NOT a button-animation change - the realistic
// press fx added here briefly was reverted to the original
// simple style() + green pressed background + KEYBOARD_TAP
// haptic. Added instead: header model toggle X2-01 / 2700
// classic (persisted pref 'model', default X2). 2700 is
// RM-561, RAPGSM BB5, Series 40 5th FP1, 240x320 portrait
// candybar - a different chip from the X2-01's BCM21351, and
// the core's HLE hooks are RM-709-specific, so RM-561
// firmware may not boot yet; the 2700 profile/layout/picker
// are ready and its firmware is needed from the user.
// Separate fw/phone dirs per model (-2700 suffix) so X2-01
// data is untouched. X2-01 layout unchanged.
// v1.2: own Thumb->AArch64 dynarec (hot blocks, memfd W^X arena
// with anonymous fallback, interpreter fallback everywhere).
// v1.1 (Aleph: v1.0 game still very very lag): deep performance -
// generation-tagged TLB (flush was filling 4096x2 entries, 41k
// flushes/1B insns), Thumb enum dispatch (handlers inline, no
// indirect call per insn), batched icount hot loop, audio batch
// reuse; Fast mode (default ON, header toggle): core audio muted
// (guest still sees FIFO consumption), frame cap 20 fps, longer
// run budget - more CPU for the game, less for UI/audio. Honest
// limit: interpreter, no JIT (GPL) - saturated Java games may
// still run below real speed.
// v0.9 (Aleph v0.8 screenshot: Breeze stuck at 00:03, stuck in sound
// playing): DSP FIFO_LOW refill prompt now re-arms while the audio
// ring stays below threshold (v0.8 latched it until the level rose
// back above threshold, so small-chunk music decode drained the ring
// and playback stalled mid-track); audio tick hoists ring indices
// and batches output (less host work starving the decode task);
// pacing catch-up steps capped at ~2 ms so timer IRQs stay frequent.
// Desktop paced: 43.7 s music played, 0 underruns, progress advancing.
// v0.8 (Aleph v0.7 video: clock stuck 09:00, music 00:01, ghosting,
// slow navigation, screen freezes needing reboot): core pacing now
// catches guest time up to the wall clock in bounded steps (v0.7
// rebased, so guest time crawled at interpreter speed); panel
// presents only completed frames (no half-written ghosting);
// in-app RESTART (↻) recovers a frozen screen without closing the
// app, and a stuck-screen hint appears if keys stop changing it.
// v0.7 (Aleph video: clock 09:32->10:32 in ~6 s, screen/animation too
// fast): guest time pacing fixed in the core - fast boot only until
// first key press (boot idle timeouts are guest-minutes), then real
// time: ahead sleeps, behind rebases, RTC lead corrected. Storage:
// scoped-storage pickers + media permission for gallery files.
// v0.6 (Aleph: screen quality lacking, games lag/stuck): sharp
// nearest-neighbour integer-scaled screen (was bilinear-blurred
// ImageView FIT_XY), frames fetched/posted only when due (60 fps cap,
// double-buffered, no clone), emulator thread priority raised, bigger
// non-blocking audio buffer. Core: pacing no longer jumps the phone
// clock forward under load (that flooded timer IRQs in games).
// v0.5 ergonomics (Aleph: comfortable layout/contents): no scrolling,
// no wasted space - slim one-row header, screen uses full width,
// keyboard fills all remaining height so every key is a big thumb
// target with gaps and press feedback. Key order/codes unchanged.
// v0.2 bug fix: native core state is thread-local in Rust, but v0.2 called
// nativeSetFile on picker threads and nativeBoot on the UI thread, so boot
// saw no firmware and silently returned. v0.3 does EVERY native call
// (setFile/boot/run/frame/audio/key) on the single emulator thread; the UI
// thread only queues keys. Firmware is user-picked, copied to app-private
// storage (remembered next launch), never bundled. GPL-3.0-or-later.
public class MainActivity extends Activity {
    private static final int PICK_MCU = 1, PICK_PPM = 2, PICK_IMG = 3, PICK_FILE = 4, PICK_JAR = 5;
    private static final String[] NAMES = {"1 MCUSW", "2 PPM", "3 IMAGE"};
    private static final String[] FILES = {"mcusw.bin", "ppm.bin", "image.bin"};
    private TextView status;
    private ScreenView screen;
    private Bitmap bmp;
    private final boolean[] have = new boolean[3];
    private volatile boolean running = false;
    private Thread emuThread;
    private volatile long lastKeyMs = 0;
    // v1.1 Fast mode (default on): muted core audio + 20 fps frames.
    private volatile boolean fastMode = true;
    // v1.3 JIT status (Aleph v1.2 dynarec still very slow): cached
    // from nativeJitStatus() on the emulator thread, appended to
    // the green PASS in the header ("✓ PASS · JIT ON 62% · 1234 blk")
    // so a screenshot shows whether JIT is really on. "" = unknown.
    private volatile String jitStatus = "";
    private final ConcurrentLinkedQueue<int[]> keyQueue = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean framePending = new AtomicBoolean(false);
    private AudioTrack track;
    // Firmware profiles P1-P3: separate firmware + phone storage per
    // profile, for trying other RM-709 firmware versions. P1 keeps
    // the original fw/ + phone/ dirs (existing data preserved).
    private int profile = 1;
    private Button profileBtn;
    // Model toggle: false = X2-01 (RM-709, QWERTY, 320x240),
    // true = 2700 classic (RM-561, candybar, 240x320 portrait).
    // Persisted in pref 'model' ("x2" default / "2700"). Honest
    // limit: RM-561 is RAPGSM BB5 Series 40 5th FP1, a different
    // chip from the X2 BCM21351, and the HLE hooks are RM-709
    // specific, so RM-561 firmware may not boot yet - profile,
    // layout and picker are ready; firmware needed from user.
    private boolean model2700 = false;
    private TextView titleView;
    private Button modelBtn;
    private LinearLayout keypadBox;
    private int screenWpx = 0;
    // True while a model switch waits for the old emulator
    // thread to exit; POWER is refused until it has.
    private volatile boolean stopping = false;
    private final android.os.Handler handler =
            new android.os.Handler(android.os.Looper.getMainLooper());
    private Runnable autoBoot;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        // Consistent CPU clocks under sustained emulation load, and
        // don't let the screen dim/sleep while the phone is running.
        getWindow().setSustainedPerformanceMode(true);
        getWindow().addFlags(android.view.WindowManager.LayoutParams
                .FLAG_KEEP_SCREEN_ON);
        model2700 = "2700".equals(getSharedPreferences("nokia",
                MODE_PRIVATE).getString("model", "x2"));
        bmp = Bitmap.createBitmap(320, 240, Bitmap.Config.ARGB_8888);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.rgb(14, 14, 18));
        root.setPadding(dp(6), dp(4), dp(6), dp(6));

        screen = new ScreenView(this);
        screen.bmp = bmp;
        screen.setBackgroundColor(Color.BLACK);
        // Slim one-row header: title left, green PASS right. Saves a
        // whole row for screen + keys.
        LinearLayout header = row();
        titleView = new TextView(this);
        titleView.setTextColor(Color.WHITE);
        titleView.setTextSize(14);
        titleView.setGravity(Gravity.CENTER_VERTICAL);
        header.addView(titleView,
                new LinearLayout.LayoutParams(0, dp(34), 0.9f));
        // Model toggle (Aleph correction): tap to switch between
        // X2-01 and 2700 classic; label shows the other model.
        modelBtn = new Button(this);
        modelBtn.setTextSize(13);
        style(modelBtn, Color.rgb(45, 52, 60), Color.WHITE);
        modelBtn.setLayoutParams(
                new LinearLayout.LayoutParams(dp(62), dp(34)));
        modelBtn.setOnClickListener(v -> toggleModel());
        header.addView(modelBtn);
        profile = getSharedPreferences("nokia", MODE_PRIVATE).getInt("profile", 1);
        profileBtn = new Button(this);
        profileBtn.setText("P" + profile);
        profileBtn.setTextSize(14);
        style(profileBtn, Color.rgb(45, 45, 52), Color.WHITE);
        profileBtn.setLayoutParams(new LinearLayout.LayoutParams(dp(34), dp(34)));
        profileBtn.setOnClickListener(v -> cycleProfile());
        header.addView(profileBtn);
        // Screen shader toggle (v0.7): Sharp (default, exact pixels) /
        // LCD (subtle subpixel + scanline overlay like the real panel).
        final Button shaderBtn = new Button(this);
        shaderBtn.setTextSize(13);
        style(shaderBtn, Color.rgb(45, 45, 52), Color.WHITE);
        shaderBtn.setLayoutParams(new LinearLayout.LayoutParams(dp(50), dp(34)));
        // v1.7 one-time migration: force Sharp + Fast once. The
        // v1.6 shader_v16 reset evidently did not take on Aleph's
        // phone (LCD grid still visible in his v1.6 video), so
        // this uses a fresh key, commit() (synchronous, not
        // apply()) and direct assignment below instead of reading
        // the value back. Fast is forced too so the Bounce Tales
        // speed test runs in the intended mode (a persisted Sound
        // choice would also slow the game). After this one launch
        // both toggles work and their choices persist normally.
        android.content.SharedPreferences prefs =
                getSharedPreferences("nokia", MODE_PRIVATE);
        boolean v17Migration = !prefs.getBoolean("shader_v17", false);
        if (v17Migration) {
            prefs.edit().putInt("shader", 0)
                    .putBoolean("shader_v17", true)
                    .putBoolean("fast", true)
                    .putBoolean("fast_v17", true).commit();
        }
        screen.shader = v17Migration ? 0 : prefs.getInt("shader", 0);
        shaderBtn.setText(screen.shader == 1 ? "LCD" : "Sharp");
        shaderBtn.setOnClickListener(v -> {
            screen.shader = screen.shader == 1 ? 0 : 1;
            shaderBtn.setText(screen.shader == 1 ? "LCD" : "Sharp");
            getSharedPreferences("nokia", MODE_PRIVATE).edit()
                    .putInt("shader", screen.shader).apply();
            screen.invalidate();
        });
        header.addView(shaderBtn);
        // v1.8: Fast truly forced - every app launch starts in
        // Fast (muted core audio, longer run budget). Aleph's v1.7
        // video still showed Sound (one-time migration consumed
        // on an earlier launch, later toggle persisted), and
        // Sound-mode audio work is part of the speed problem.
        // Header toggle still switches to Sound within the
        // session; it does not persist across launches.
        fastMode = true;
        final Button fastBtn = new Button(this);
        fastBtn.setTextSize(13);
        style(fastBtn, Color.rgb(45, 52, 45), Color.WHITE);
        fastBtn.setLayoutParams(new LinearLayout.LayoutParams(dp(44), dp(34)));
        fastBtn.setText(fastMode ? "Fast" : "Sound");
        fastBtn.setOnClickListener(v -> {
            fastMode = !fastMode;
            fastBtn.setText(fastMode ? "Fast" : "Sound");
            getSharedPreferences("nokia", MODE_PRIVATE).edit()
                    .putBoolean("fast", fastMode).apply();
        });
        header.addView(fastBtn);
        // In-app restart (v0.8): recover a frozen screen without
        // closing the app. Stops the emulator thread, then boots
        // the same profile/firmware again.
        Button restartBtn = new Button(this);
        restartBtn.setText("\u21BB");
        restartBtn.setTextSize(17);
        style(restartBtn, Color.rgb(45, 45, 52), Color.WHITE);
        restartBtn.setLayoutParams(new LinearLayout.LayoutParams(dp(34), dp(34)));
        restartBtn.setOnClickListener(v -> restartPhone());
        header.addView(restartBtn);
        status = new TextView(this);
        status.setTextSize(17);
        status.setGravity(Gravity.CENTER_VERTICAL | Gravity.END);
        header.addView(status, new LinearLayout.LayoutParams(0, dp(34), 1.5f));
        root.addView(header);

        // Screen: full width, exact 4:3. Sharp integer scaling inside
        // (nearest neighbour, no bilinear blur) - see ScreenView.
        screenWpx = getResources().getDisplayMetrics().widthPixels - dp(12);
        LinearLayout.LayoutParams screenLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(10));
        screenLp.bottomMargin = dp(4);
        root.addView(screen, screenLp);
        applyModelChrome(); // title + model label + screen aspect

        // v0.4: keys ordered exactly like the real X2-01 photo.
        // Pickers + POWER compact in one row so the whole phone fits.
        LinearLayout pickRow = row();
        pickRow.addView(pickBtn("1 MCUSW", PICK_MCU));
        pickRow.addView(pickBtn("2 PPM", PICK_PPM));
        pickRow.addView(pickBtn("3 IMAGE", PICK_IMG));
        // Add a photo/file into the Nokia Gallery (predefgallery on
        // the C: volume) before POWER. No SIM/data needed.
        pickRow.addView(pickBtn("＋JAR", PICK_JAR));
        pickRow.addView(pickBtn("＋FILE", PICK_FILE));
        Button power = new Button(this);
        power.setText("\u25B6 POWER");
        power.setTextSize(15);
        style(power, Color.rgb(45, 45, 52), Color.WHITE);
        power.setLayoutParams(margins(new LinearLayout.LayoutParams(0, dp(42), 1.2f)));
        power.setOnClickListener(v -> startPhone());
        pickRow.addView(power);
        root.addView(pickRow);

        // Keypad container: swapped wholesale on model toggle.
        // The X2-01 QWERTY layout inside is unchanged; 2700 gets
        // the classic candybar layout. The container takes all
        // remaining height so keys stay big thumb targets and
        // the whole phone fits one screen (no scrolling).
        keypadBox = col();
        root.addView(keypadBox, new LinearLayout.LayoutParams(-1, 0, 1));
        buildKeypad();

        setContentView(root);

        for (int i = 0; i < 3; i++) have[i] = validFile(fwFile(i));
        showPickStatus();
        scheduleAutoBoot();
    }

    // Rebuild the keypad area for the current model.
    private void buildKeypad() {
        keypadBox.removeAllViews();
        if (model2700) build2700Keypad();
        else buildX2Keypad();
    }

    private void buildX2Keypad() {
        // Function cluster like the real phone:
        //   [soft-] [globe] [  nav  ] [mail] [soft-]
        //   [ call ]        [cluster]        [ end ]
        // Left soft = 29, right soft = 43 (v0.3 had them swapped).
        LinearLayout cluster = row();
        LinearLayout leftCol = col();
        leftCol.addView(keyBtn("\u2014", 29, 1), margins(new LinearLayout.LayoutParams(-1, 0, 1)));
        leftCol.addView(keyBtn("\u260E", 30, 1, Color.rgb(60, 220, 90)), margins(new LinearLayout.LayoutParams(-1, 0, 1)));
        cluster.addView(leftCol, new LinearLayout.LayoutParams(0, -1, 1.2f));
        cluster.addView(keyBtn("\u25CE", 38, 1), margins(new LinearLayout.LayoutParams(0, -1, 0.8f)));
        LinearLayout nav = col();
        LinearLayout navTop = row();
        navTop.addView(spacer()); navTop.addView(keyBtn("\u25B2", 56, 1)); navTop.addView(spacer());
        LinearLayout navMid = row();
        navMid.addView(keyBtn("\u25C0", 58, 1)); navMid.addView(keyBtn("OK", 60, 1)); navMid.addView(keyBtn("\u25B6", 59, 1));
        LinearLayout navBot = row();
        navBot.addView(spacer()); navBot.addView(keyBtn("\u25BC", 57, 1)); navBot.addView(spacer());
        nav.addView(navTop, new LinearLayout.LayoutParams(-1, 0, 1));
        nav.addView(navMid, new LinearLayout.LayoutParams(-1, 0, 1.2f));
        nav.addView(navBot, new LinearLayout.LayoutParams(-1, 0, 1));
        cluster.addView(nav, new LinearLayout.LayoutParams(0, -1, 2.0f));
        cluster.addView(keyBtn("\u2709", 52, 1), margins(new LinearLayout.LayoutParams(0, -1, 0.8f)));
        LinearLayout rightCol = col();
        rightCol.addView(keyBtn("\u2014", 43, 1), margins(new LinearLayout.LayoutParams(-1, 0, 1)));
        rightCol.addView(keyBtn("\u23FB", 255, 1, Color.rgb(255, 80, 80)), margins(new LinearLayout.LayoutParams(-1, 0, 1)));
        cluster.addView(rightCol, new LinearLayout.LayoutParams(0, -1, 1.2f));
        keypadBox.addView(cluster, new LinearLayout.LayoutParams(-1, 0, 1.9f));

        // QWERTY rows with the real secondary numbers/symbols printed above
        // each letter, exactly as on the X2-01 keypad photo.
        String[][] labels = {
            {"\"\nQ", "(\nW", ")\nE", "1\nR", "2\nT", "3\nY", "*\nU", "+\nI", "=\nO", "P"},
            {"A", "S", "D", "4\nF", "5\nG", "6\nH", "#\nJ", "-\nK", "'\nL", "\u232B"},
            {"Z", "X", "C", "7\nV", "8\nB", "9\nN", "0\nM", ";\n,", ":\n.", "\u21B5"}};
        int[][] codes = {
            {0, 1, 2, 3, 4, 5, 6, 24, 25, 26},
            {8, 9, 10, 11, 12, 13, 14, 32, 33, 34},
            {16, 17, 18, 19, 20, 21, 22, 45, 28, 42}};
        for (int r = 0; r < labels.length; r++) {
            LinearLayout rowL = row();
            for (int c = 0; c < labels[r].length; c++)
                rowL.addView(keyBtn(labels[r][c], codes[r][c], 1));
            keypadBox.addView(rowL, new LinearLayout.LayoutParams(-1, 0, 1));
        }
        // Bottom row: Fn, Shift, Sym, wide Space, @, ?, Ctrl
        LinearLayout bottom = row();
        bottom.addView(keyBtn("\u2197\nFn", 50, 1));
        bottom.addView(keyBtn("\u21E7", 35, 1));
        bottom.addView(keyBtn("Sym", 48, 1));
        bottom.addView(keyBtn("\u2423", 49, 3));
        bottom.addView(keyBtn("/\n@", 40, 1));
        bottom.addView(keyBtn("!\n?", 41, 1));
        bottom.addView(keyBtn("*\nCtrl", 27, 1));
        keypadBox.addView(bottom, new LinearLayout.LayoutParams(-1, 0, 1.05f));
    }

    // Nokia 2700 classic candybar keypad, big thumb keys:
    //   [soft-] [  nav  ] [soft-]
    //   [ call ] [cluster] [ end ]   (clear = backspace, nav row)
    //   1  2abc 3def / 4ghi 5jkl 6mno / 7pqrs 8tuv 9wxyz / * 0 #
    // Guest codes: soft 29/43, call 30, end 255, nav
    // up/down/left/right/OK 56/57/58/59/60, clear 34. Digit
    // codes are the X2 QWERTY secondary-number positions
    // (1=R3, 2=T4, 3=Y5, 4=F11, 5=G12, 6=H13, 7=V19, 8=B20,
    // 9=N21, 0=M22, *=U6, #=J14) so the guest key matrix sees
    // the same positions the X2 keypad sends.
    private void build2700Keypad() {
        LinearLayout cluster = row();
        LinearLayout leftCol = col();
        leftCol.addView(keyBtn("\u2014", 29, 1), margins(new LinearLayout.LayoutParams(-1, 0, 1)));
        leftCol.addView(keyBtn("\u260E", 30, 1, Color.rgb(60, 220, 90)), margins(new LinearLayout.LayoutParams(-1, 0, 1)));
        cluster.addView(leftCol, new LinearLayout.LayoutParams(0, -1, 1.2f));
        LinearLayout nav = col();
        LinearLayout navTop = row();
        navTop.addView(spacer()); navTop.addView(keyBtn("\u25B2", 56, 1)); navTop.addView(spacer());
        LinearLayout navMid = row();
        navMid.addView(keyBtn("\u25C0", 58, 1)); navMid.addView(keyBtn("OK", 60, 1)); navMid.addView(keyBtn("\u25B6", 59, 1));
        LinearLayout navBot = row();
        navBot.addView(keyBtn("\u232B", 34, 1)); navBot.addView(keyBtn("\u25BC", 57, 1)); navBot.addView(spacer());
        nav.addView(navTop, new LinearLayout.LayoutParams(-1, 0, 1));
        nav.addView(navMid, new LinearLayout.LayoutParams(-1, 0, 1.2f));
        nav.addView(navBot, new LinearLayout.LayoutParams(-1, 0, 1));
        cluster.addView(nav, new LinearLayout.LayoutParams(0, -1, 2.0f));
        LinearLayout rightCol = col();
        rightCol.addView(keyBtn("\u2014", 43, 1), margins(new LinearLayout.LayoutParams(-1, 0, 1)));
        rightCol.addView(keyBtn("\u23FB", 255, 1, Color.rgb(255, 80, 80)), margins(new LinearLayout.LayoutParams(-1, 0, 1)));
        cluster.addView(rightCol, new LinearLayout.LayoutParams(0, -1, 1.2f));
        keypadBox.addView(cluster, new LinearLayout.LayoutParams(-1, 0, 2.2f));

        String[][] labels = {
            {"1", "2 abc", "3 def"},
            {"4 ghi", "5 jkl", "6 mno"},
            {"7 pqrs", "8 tuv", "9 wxyz"},
            {"*", "0", "#"}};
        int[][] codes = {
            {3, 4, 5},
            {11, 12, 13},
            {19, 20, 21},
            {6, 22, 14}};
        for (int r = 0; r < labels.length; r++) {
            LinearLayout rowL = row();
            for (int c = 0; c < labels[r].length; c++)
                rowL.addView(keyBtn(labels[r][c], codes[r][c], 1));
            keypadBox.addView(rowL, new LinearLayout.LayoutParams(-1, 0, 1));
        }
    }

    // Resume on entry: if this profile's firmware is remembered,
    // boot automatically after a short countdown (tap any picker /
    // ＋FILE / P button to cancel and change files first). Phone
    // storage (dev*.img) already persists across exits; a true
    // CPU/RAM save-state is not supported by the core yet, so this
    // is a fast re-boot into the saved phone, not a frozen resume.
    private void scheduleAutoBoot() {
        cancelAutoBoot();
        if (!have[0] || !have[1] || !have[2] || running) return;
        setStatus("✓ PASS — resuming…", Color.rgb(0, 220, 80));
        autoBoot = () -> { if (!running) startPhone(); };
        handler.postDelayed(autoBoot, 4000);
    }

    private void cancelAutoBoot() {
        if (autoBoot != null) handler.removeCallbacks(autoBoot);
        autoBoot = null;
    }

    // Title, toggle label and screen aspect for the model.
    // X2-01: full-width 4:3 landscape. 2700: portrait 240x320
    // area, height capped at 42% of the display so the big
    // candybar keys still fit one screen; ScreenView centres
    // the portrait picture with black sides.
    private void applyModelChrome() {
        titleView.setText(model2700 ? "Nokia 2700" : "Nokia X2-01");
        modelBtn.setText(model2700 ? "\u2192 X2-01" : "\u2192 2700");
        screen.model2700 = model2700;
        int h;
        if (model2700) {
            int maxH = getResources().getDisplayMetrics()
                    .heightPixels * 42 / 100;
            h = Math.min(screenWpx * 4 / 3, maxH);
        } else {
            h = screenWpx * 3 / 4;
        }
        LinearLayout.LayoutParams lp =
                (LinearLayout.LayoutParams) screen.getLayoutParams();
        lp.height = h;
        screen.setLayoutParams(lp);
        screen.invalidate();
    }

    // Switch X2-01 <-> 2700 classic. Stops the phone if it is
    // running (old emulator thread must exit before the next
    // POWER), rebuilds title/screen aspect/keypad, re-checks
    // this model's firmware files and shows honest guidance.
    // No auto-boot after a switch: press POWER when ready.
    private void toggleModel() {
        if (stopping) return;
        cancelAutoBoot();
        boolean wasRunning = running;
        if (wasRunning) {
            running = false;
            keyQueue.clear();
            framePending.set(false);
        }
        model2700 = !model2700;
        getSharedPreferences("nokia", MODE_PRIVATE).edit()
                .putString("model", model2700 ? "2700" : "x2").apply();
        jitStatus = "";
        bmp.eraseColor(Color.BLACK);
        applyModelChrome();
        buildKeypad();
        for (int i = 0; i < 3; i++) have[i] = validFile(fwFile(i));
        if (wasRunning) {
            stopping = true;
            setStatus("Stopping\u2026", Color.rgb(255, 180, 0));
            final Thread old = emuThread;
            new Thread(() -> {
                if (old != null) {
                    try { old.join(5000); }
                    catch (InterruptedException ignored) { }
                }
                stopping = false;
                runOnUiThread(this::showPickStatus);
            }).start();
        } else {
            showPickStatus();
        }
    }

    private void cycleProfile() {
        if (stopping) return;
        cancelAutoBoot();
        boolean wasRunning = running;
        profile = profile % 3 + 1;
        getSharedPreferences("nokia", MODE_PRIVATE).edit()
                .putInt("profile", profile).apply();
        profileBtn.setText("P" + profile);
        for (int i = 0; i < 3; i++) have[i] = validFile(fwFile(i));
        if (wasRunning && have[0] && have[1] && have[2]) {
            restartPhone(); // boot the new profile in-app (v0.8)
        } else {
            showPickStatus();
            scheduleAutoBoot();
        }
    }

    private File profileDir(String base) {
        // Separate firmware + phone storage per model: 2700 gets
        // a -2700 suffix (fw-2700, phone-2700, fw2-2700, ...) so
        // X2-01 data is never touched by the 2700 profile.
        String name = profile == 1 ? base : base + profile;
        if (model2700) name += "-2700";
        File dir = new File(getFilesDir(), name);
        dir.mkdirs();
        return dir;
    }

    // Sharp screen: nearest-neighbour, integer scale (320x240 -> e.g.
    // 960x720 on a 1080p phone), centred on black. Every guest pixel is
    // an exact square - no blur, no uneven pixel widths/shimmer.
    static class ScreenView extends View {
        Bitmap bmp;
        // 0 = Sharp (default, exact guest pixels), 1 = LCD shader
        // (subtle RGB subpixel columns + scanline row, tiled overlay).
        int shader = 0;
        // 2700 classic: the guest framebuffer from the core is
        // still 320x240; draw it rotated -90 degrees into a
        // portrait 240x320 area. Sharp/LCD follow approximately.
        boolean model2700 = false;
        private final Paint paint = new Paint();
        private final Paint lcdPaint = new Paint();
        private final RectF dst = new RectF();
        private Bitmap lcdTile;
        private int lcdTileScale = 0;
        ScreenView(Context c) {
            super(c);
            paint.setFilterBitmap(false); // nearest neighbour
            paint.setDither(false);
        }
        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            if (bmp == null) return;
            int w = getWidth(), h = getHeight();
            int gw = model2700 ? 240 : 320;
            int gh = model2700 ? 320 : 240;
            int scale = Math.min(w / gw, h / gh);
            float dw, dh;
            if (scale >= 1) {
                dw = gw * (float) scale; dh = gh * (float) scale;
            } else {
                dw = w; dh = w * (float) gh / gw;
                if (dh > h) { dh = h; dw = h * (float) gw / gh; }
            }
            if (model2700) {
                canvas.save();
                canvas.translate(w / 2f, h / 2f);
                canvas.rotate(-90);
                // In rotated coords the bitmap's 320-wide axis is
                // vertical: destination is dh wide x dw tall.
                dst.set(-dh / 2f, -dw / 2f, dh / 2f, dw / 2f);
            } else {
                float left = (w - dw) / 2f, top = (h - dh) / 2f;
                dst.set(left, top, left + dw, top + dh);
            }
            canvas.drawBitmap(bmp, null, dst, paint);
            if (shader == 1 && scale >= 2) {
                // LCD overlay: one tile per guest pixel. Columns tint
                // R/G/B subpixels, last row is the scanline gap.
                // Multiply blend, subtle (170/255 on off channels).
                if (lcdTile == null || lcdTileScale != scale) {
                    lcdTileScale = scale;
                    lcdTile = Bitmap.createBitmap(scale, scale,
                            Bitmap.Config.ARGB_8888);
                    for (int y = 0; y < scale; y++) {
                        for (int x = 0; x < scale; x++) {
                            int r = 170, g = 170, b = 170;
                            int col = x * 3 / scale;
                            if (col == 0) r = 255;
                            else if (col == 1) g = 255;
                            else b = 255;
                            if (y == scale - 1) { // scanline
                                r = r * 3 / 4; g = g * 3 / 4; b = b * 3 / 4;
                            }
                            lcdTile.setPixel(x, y, Color.rgb(r, g, b));
                        }
                    }
                    android.graphics.BitmapShader sh =
                            new android.graphics.BitmapShader(lcdTile,
                                    android.graphics.Shader.TileMode.REPEAT,
                                    android.graphics.Shader.TileMode.REPEAT);
                    lcdPaint.setShader(sh);
                    lcdPaint.setXfermode(new android.graphics
                            .PorterDuffXfermode(
                                    android.graphics.PorterDuff.Mode.MULTIPLY));
                }
                android.graphics.Matrix m = new android.graphics.Matrix();
                m.setTranslate(dst.left, dst.top);
                lcdPaint.getShader().setLocalMatrix(m);
                canvas.drawRect(dst, lcdPaint);
            }
            if (model2700) canvas.restore();
        }
    }

    private File fwFile(int kind) {
        return new File(profileDir("fw"), FILES[kind]);
    }

    // BB5 firmware files start with 0xB2 and are several MB.
    private boolean validFile(File f) {
        if (!f.exists() || f.length() < 1_000_000) return false;
        try (InputStream in = new FileInputStream(f)) {
            return in.read() == 0xB2;
        } catch (Exception e) { return false; }
    }

    private void setStatus(String text, int color) {
        // Only the running green PASS gets the JIT suffix; every
        // other message (booting/stuck/stopped/pick…) is unchanged.
        // Smaller font for the longer PASS+JIT line so it fits the
        // slim header; other messages keep the usual size.
        final String jit = jitStatus;
        final boolean pass = text.equals("✓ PASS") && jit != null && !jit.isEmpty();
        final String shown = pass ? text + " · " + jit : text;
        runOnUiThread(() -> {
            status.setText(shown);
            status.setTextColor(color);
            status.setTextSize(pass || shown.length() > 18 ? 13 : 17);
        });
    }

    private void showPickStatus() {
        for (int i = 0; i < 3; i++) {
            if (!have[i]) {
                if (model2700) {
                    // Honest guidance: 2700 firmware is RM-561,
                    // separate from the X2 RM-709 files, and may
                    // not boot yet (different chip, RM-709 HLE).
                    setStatus("2700: pick RM-561 MCUSW/PPM/IMAGE",
                            Color.rgb(255, 180, 0));
                } else {
                    setStatus("Pick " + NAMES[i] + " first",
                            Color.rgb(255, 180, 0));
                }
                return;
            }
        }
        setStatus("✓ PASS — press POWER", Color.rgb(0, 220, 80));
    }

    private LinearLayout row() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.HORIZONTAL);
        return l;
    }

    private Button pickBtn(String label, int req) {
        Button btn = new Button(this);
        btn.setText(label);
        btn.setTextSize(13);
        style(btn, Color.rgb(45, 45, 52), Color.WHITE);
        btn.setLayoutParams(margins(new LinearLayout.LayoutParams(0, dp(42), 1)));
        btn.setOnClickListener(v -> {
            cancelAutoBoot();
            if (req == PICK_FILE || req == PICK_JAR) requestMediaPermission();
            Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            i.setType("*/*");
            i.addCategory(Intent.CATEGORY_OPENABLE);
            startActivityForResult(i, req);
        });
        return btn;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private LinearLayout col() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private android.view.View spacer() {
        android.view.View v = new android.view.View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(0, -1, 1));
        return v;
    }

    // Original simple button style (realistic press fx
    // reverted per Aleph's correction - he asked for the 2700
    // model, not button animation): flat rounded background,
    // no elevation/translation/scale/spring. Returns the
    // normal background so keyBtn can restore it after a press.
    private Drawable style(Button btn, int bg, int fg) {
        Drawable normal = flatBg(bg);
        btn.setBackground(normal);
        btn.setTextColor(fg);
        btn.setAllCaps(false);
        btn.setMinHeight(0);
        btn.setMinimumHeight(0);
        btn.setPadding(0, 0, 0, 0);
        return normal;
    }

    private Drawable flatBg(int bg) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(bg);
        d.setCornerRadius(dp(9));
        d.setStroke(1, Color.rgb(70, 70, 82));
        return d;
    }

    private Button keyBtn(String label, int code, float weight) {
        return keyBtn(label, code, weight, Color.WHITE);
    }


    // Small gap around every key so thumbs don't hit neighbours.
    private LinearLayout.LayoutParams margins(LinearLayout.LayoutParams lp) {
        lp.setMargins(dp(2), dp(2), dp(2), dp(2));
        return lp;
    }

    private Button keyBtn(String label, int code, float weight, int fg) {
        Button btn = new Button(this);
        btn.setText(label);
        btn.setTextSize(label.contains("\n") ? 13 : 16);
        btn.setLineSpacing(0, 0.95f);
        Drawable normal = style(btn, Color.rgb(40, 40, 48), fg);
        // Original simple pressed feedback: green background.
        Drawable pressed = flatBg(Color.rgb(0, 140, 70));
        btn.setLayoutParams(margins(new LinearLayout.LayoutParams(0, -1, weight)));
        btn.setOnTouchListener((v, ev) -> {
            int action = ev.getAction();
            if (action == MotionEvent.ACTION_DOWN) {
                // Queue the key FIRST (latency), then cosmetics.
                lastKeyMs = System.currentTimeMillis();
                if (running) keyQueue.add(new int[]{code, 1});
                btn.setBackground(pressed);
                btn.setTextColor(Color.WHITE);
                btn.performHapticFeedback(
                        android.view.HapticFeedbackConstants.KEYBOARD_TAP);
            } else if (action == MotionEvent.ACTION_UP
                    || action == MotionEvent.ACTION_CANCEL) {
                if (running) keyQueue.add(new int[]{code, 0});
                btn.setBackground(normal);
                btn.setTextColor(fg);
            }
            return false;
        });
        return btn;
    }

    // Media permission (Android 13+: READ_MEDIA_*; older:
    // READ_EXTERNAL_STORAGE) so gallery photos/music/video are visible
    // to the ＋FILE picker. The scoped-storage picker itself works
    // without it, so the picker opens either way.
    private void requestMediaPermission() {
        String[] perms = android.os.Build.VERSION.SDK_INT >= 33
                ? new String[]{"android.permission.READ_MEDIA_IMAGES",
                               "android.permission.READ_MEDIA_VIDEO",
                               "android.permission.READ_MEDIA_AUDIO"}
                : new String[]{"android.permission.READ_EXTERNAL_STORAGE"};
        java.util.List<String> missing = new java.util.ArrayList<>();
        for (String perm : perms) {
            if (checkSelfPermission(perm)
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                missing.add(perm);
            }
        }
        if (!missing.isEmpty()) {
            requestPermissions(missing.toArray(new String[0]), 10);
        }
    }

    @Override protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (res != RESULT_OK || data == null || data.getData() == null) return;
        // Keep read access to the picked software/gallery file across
        // restarts (scoped storage persistable grant).
        try {
            getContentResolver().takePersistableUriPermission(data.getData(),
                    Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (Exception ignored) { }
        if (req == PICK_FILE || req == PICK_JAR) { addFileToGallery(data.getData(), req == PICK_JAR); return; }
        int kind = req - 1;
        Uri uri = data.getData();
        setStatus("Saving " + NAMES[kind] + "…", Color.rgb(255, 180, 0));
        new Thread(() -> {
            try {
                File tmp = new File(fwFile(kind).getParentFile(), FILES[kind] + ".tmp");
                try (InputStream in = getContentResolver().openInputStream(uri);
                     FileOutputStream out = new FileOutputStream(tmp)) {
                    byte[] buf = new byte[1 << 16];
                    int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                }
                if (!validFile(tmp)) {
                    tmp.delete();
                    have[kind] = validFile(fwFile(kind));
                    setStatus("Wrong file — pick " + NAMES[kind], Color.rgb(255, 80, 80));
                    return;
                }
                tmp.renameTo(fwFile(kind));
                have[kind] = true;
                showPickStatus();
            } catch (Exception e) {
                setStatus("Could not read file — try again", Color.rgb(255, 80, 80));
            }
        }).start();
    }

    // --- Gallery file injection (FAT16 writer for the C: volume) ---
    // Writes the picked file into predefgallery inside dev0.img while
    // the phone is off, so it appears in the Nokia Gallery. Streamed
    // cluster by cluster (no whole-file RAM copy).
    private void addFileToGallery(Uri uri, boolean isJar) {
        if (running) {
            // v1.0: stop, inject, reboot — no 4-second-window trap.
            setStatus("Stopping to add " + (isJar ? "JAR" : "file") + "…",
                    Color.rgb(255, 180, 0));
            running = false;
            keyQueue.clear();
            framePending.set(false);
            final Thread old = emuThread;
            new Thread(() -> {
                if (old != null) {
                    try { old.join(5000); } catch (InterruptedException ignored) { }
                }
                runOnUiThread(() -> addFileToGallery(uri, isJar));
            }).start();
            return;
        }
        File dev0 = new File(profileDir("phone"), "dev0.img");
        if (!dev0.exists()) {
            setStatus("Press POWER once first, then ＋FILE", Color.rgb(255, 180, 0));
            return;
        }
        setStatus("Adding file to Gallery…", Color.rgb(255, 180, 0));
        new Thread(() -> {
            try {
                String name = displayName(uri);
                long size = -1;
                try (android.database.Cursor c = getContentResolver().query(uri,
                        new String[]{android.provider.OpenableColumns.SIZE},
                        null, null, null)) {
                    if (c != null && c.moveToFirst() && !c.isNull(0)) size = c.getLong(0);
                }
                if (size < 0) { // measure by streaming to a temp count
                    size = 0;
                    try (InputStream in = getContentResolver().openInputStream(uri)) {
                        byte[] buf = new byte[65536]; int n;
                        while ((n = in.read(buf)) > 0) size += n;
                    }
                }
                try (InputStream in = getContentResolver().openInputStream(uri)) {
                    fat16Inject(dev0, name, size, in);
                }
                setStatus(isJar ? "✓ PASS — JAR in Gallery: POWER, open it there to install"
                        : "✓ PASS — in Gallery, press POWER", Color.rgb(0, 220, 80));
                if (isJar) runOnUiThread(() -> startPhone());
            } catch (Exception e) {
                setStatus("Could not add file — try smaller", Color.rgb(255, 80, 80));
            }
        }).start();
    }

    private String displayName(Uri uri) {
        try (android.database.Cursor c = getContentResolver().query(uri,
                new String[]{android.provider.OpenableColumns.DISPLAY_NAME},
                null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getString(0);
        } catch (Exception ignored) { }
        return "FILE.BIN";
    }

    private static int u16(byte[] b, int o) {
        return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8);
    }
    private static long u32(byte[] b, int o) {
        return (b[o] & 0xFFL) | ((b[o + 1] & 0xFFL) << 8)
                | ((b[o + 2] & 0xFFL) << 16) | ((b[o + 3] & 0xFFL) << 24);
    }

    private void fat16Inject(File dev0, String name, long size, InputStream in)
            throws Exception {
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(dev0, "rw")) {
            byte[] bs = new byte[512];
            raf.readFully(bs);
            int bps = u16(bs, 11), spc = bs[13] & 0xFF, reserved = u16(bs, 14);
            int nfats = bs[16] & 0xFF, rootEnt = u16(bs, 17), fatSz = u16(bs, 22);
            if (bps != 512 || spc == 0 || fatSz == 0) throw new Exception("not FAT16");
            long fatOff = (long) reserved * bps;
            long rootOff = fatOff + (long) nfats * fatSz * bps;
            long dataOff = rootOff + (long) rootEnt * 32;
            int clusterBytes = spc * bps;
            // FAT (first copy) in RAM: ~150 KB, cached for allocation.
            byte[] fat = new byte[fatSz * bps];
            raf.seek(fatOff); raf.readFully(fat);
            int totalClusters = fat.length / 2;
            // Find predefgallery dir (short name PREDEF~1), else root.
            int galleryCluster = 0;
            byte[] root = new byte[rootEnt * 32];
            raf.seek(rootOff); raf.readFully(root);
            for (int i = 0; i < rootEnt; i++) {
                String sn = new String(root, i * 32, 11, "US-ASCII");
                if (sn.equals("PREDEF~1   ")) {
                    galleryCluster = u16(root, i * 32 + 26);
                    break;
                }
            }
            // Allocate data clusters.
            int need = (int) Math.max(1, (size + clusterBytes - 1) / clusterBytes);
            int[] chain = new int[need];
            int found = 0;
            for (int c = 2; c < totalClusters && found < need; c++) {
                if (u16(fat, c * 2) == 0) chain[found++] = c;
            }
            if (found < need) throw new Exception("volume full");
            for (int i = 0; i < need; i++) {
                int v = (i + 1 < need) ? chain[i + 1] : 0xFFFF;
                fat[chain[i] * 2] = (byte) v;
                fat[chain[i] * 2 + 1] = (byte) (v >> 8);
            }
            // Stream file data into the clusters.
            byte[] buf = new byte[clusterBytes];
            long left = size;
            for (int c : chain) {
                int want = (int) Math.min(clusterBytes, Math.max(left, 0));
                int got = 0;
                while (got < want) {
                    int n = in.read(buf, got, want - got);
                    if (n < 0) break;
                    got += n;
                }
                java.util.Arrays.fill(buf, got, clusterBytes, (byte) 0);
                raf.seek(dataOff + (long) (c - 2) * clusterBytes);
                raf.write(buf);
                left -= got;
            }
            // 8.3 name, unique within the target directory.
            byte[] entry = new byte[32];
            String base = name, ext = "";
            int dot = name.lastIndexOf('.');
            if (dot > 0) { base = name.substring(0, dot); ext = name.substring(dot + 1); }
            base = base.toUpperCase().replaceAll("[^A-Z0-9_-]", "");
            ext = ext.toUpperCase().replaceAll("[^A-Z0-9]", "");
            if (base.isEmpty()) base = "FILE";
            if (base.length() > 8) base = base.substring(0, 8);
            if (ext.length() > 3) ext = ext.substring(0, 3);
            // Locate a free directory slot (gallery chain or root).
            long slotOff = -1;
            java.util.Set<String> existing = new java.util.HashSet<>();
            if (galleryCluster >= 2) {
                int c = galleryCluster, last = c;
                while (c >= 2 && c < 0xFFF8) {
                    last = c;
                    long off = dataOff + (long) (c - 2) * clusterBytes;
                    byte[] dir = new byte[clusterBytes];
                    raf.seek(off); raf.readFully(dir);
                    for (int i = 0; i < clusterBytes / 32; i++) {
                        if (dir[i * 32] == 0 || dir[i * 32] == (byte) 0xE5) {
                            if (slotOff < 0) slotOff = off + i * 32L;
                        } else if ((dir[i * 32 + 11] & 0xFF) != 0x0F) {
                            existing.add(new String(dir, i * 32, 11, "US-ASCII"));
                        }
                    }
                    c = u16(fat, c * 2);
                }
                if (slotOff < 0) { // extend gallery dir by one cluster
                    for (int nc = 2; nc < totalClusters; nc++) {
                        if (u16(fat, nc * 2) == 0) {
                            fat[last * 2] = (byte) nc;
                            fat[last * 2 + 1] = (byte) (nc >> 8);
                            fat[nc * 2] = (byte) 0xFF;
                            fat[nc * 2 + 1] = (byte) 0xFF;
                            slotOff = dataOff + (long) (nc - 2) * clusterBytes;
                            raf.seek(slotOff);
                            raf.write(new byte[clusterBytes]);
                            break;
                        }
                    }
                }
            } else {
                for (int i = 0; i < rootEnt; i++) {
                    if (root[i * 32] == 0 || root[i * 32] == (byte) 0xE5) {
                        if (slotOff < 0) slotOff = rootOff + i * 32L;
                    } else if ((root[i * 32 + 11] & 0xFF) != 0x0F) {
                        existing.add(new String(root, i * 32, 11, "US-ASCII"));
                    }
                }
            }
            if (slotOff < 0) throw new Exception("no dir slot");
            String shortName;
            int suffix = 0;
            do {
                String b = suffix == 0 ? base
                        : (base.length() > 6 ? base.substring(0, 6) : base) + "~" + suffix;
                shortName = String.format("%-8s%-3s", b, ext);
                suffix++;
            } while (existing.contains(shortName));
            System.arraycopy(shortName.getBytes("US-ASCII"), 0, entry, 0, 11);
            entry[11] = 0x20; // archive
            java.util.Calendar cal = java.util.Calendar.getInstance();
            int dosTime = (cal.get(java.util.Calendar.HOUR_OF_DAY) << 11)
                    | (cal.get(java.util.Calendar.MINUTE) << 5)
                    | (cal.get(java.util.Calendar.SECOND) / 2);
            int dosDate = ((cal.get(java.util.Calendar.YEAR) - 1980) << 9)
                    | ((cal.get(java.util.Calendar.MONTH) + 1) << 5)
                    | cal.get(java.util.Calendar.DAY_OF_MONTH);
            entry[14] = (byte) dosTime; entry[15] = (byte) (dosTime >> 8);
            entry[16] = (byte) dosDate; entry[17] = (byte) (dosDate >> 8);
            entry[22] = entry[14]; entry[23] = entry[15];
            entry[24] = entry[16]; entry[25] = entry[17];
            entry[26] = (byte) chain[0]; entry[27] = (byte) (chain[0] >> 8);
            long sz = Math.min(size, 0xFFFFFFFFL);
            for (int i = 0; i < 4; i++) entry[28 + i] = (byte) (sz >> (8 * i));
            raf.seek(slotOff); raf.write(entry);
            // Write both FAT copies last (data+dir already on disk).
            for (int f = 0; f < nfats; f++) {
                raf.seek(fatOff + (long) f * fatSz * bps);
                raf.write(fat);
            }
            raf.getFD().sync();
        }
    }

    private byte[] readFile(File f) throws Exception {
        byte[] bytes = new byte[(int) f.length()];
        try (InputStream in = new FileInputStream(f)) {
            int off = 0, n;
            while (off < bytes.length && (n = in.read(bytes, off, bytes.length - off)) > 0)
                off += n;
        }
        return bytes;
    }

    private void startPhone() {
        if (stopping) { setStatus("Stopping\u2026 wait", Color.rgb(255, 180, 0)); return; }
        if (running) { setStatus("Booting… wait", Color.rgb(255, 180, 0)); return; }
        for (int i = 0; i < 3; i++) {
            if (!have[i]) {
                if (model2700) {
                    setStatus("2700: pick RM-561 MCUSW/PPM/IMAGE",
                            Color.rgb(255, 180, 0));
                } else {
                    setStatus("Pick " + NAMES[i] + " first",
                            Color.rgb(255, 180, 0));
                }
                return;
            }
        }
        running = true;
        jitStatus = ""; // no stale JIT % from the previous boot
        setStatus("Booting… wait", Color.rgb(255, 180, 0));
        // ALL native calls happen on this one thread (native state is
        // thread-local; v0.2 split them across threads and boot saw nothing).
        emuThread = new Thread(() -> {
            // Games need the CPU: urgent-display priority so UI/audio
            // work doesn't starve the interpreter thread.
            android.os.Process.setThreadPriority(
                    android.os.Process.THREAD_PRIORITY_URGENT_DISPLAY);
            try {
                for (int i = 0; i < 3; i++)
                    NativeCore.nativeSetFile(i, readFile(fwFile(i)));
                File dir = profileDir("phone");
                long now = System.currentTimeMillis() / 1000;
                long offset = TimeZone.getDefault()
                        .getOffset(System.currentTimeMillis()) / 1000;
                if (NativeCore.nativeBoot(dir.getAbsolutePath(), now, offset) != 0) {
                    running = false;
                    setStatus("Boot failed — pick files again", Color.rgb(255, 80, 80));
                    return;
                }
            } catch (Throwable t) {
                running = false;
                setStatus("Boot failed — pick files again", Color.rgb(255, 80, 80));
                return;
            }
            NativeCore.nativeSetMuted(fastMode ? 1 : 0);
            boolean appliedMute = fastMode;
            startAudio();
            // Double-buffered frames: emulator fills one buffer, UI
            // reads the other. No per-frame clone/allocation.
            int[][] bufs = {new int[320 * 240], new int[320 * 240]};
            int bufIdx = 0;
            short[] audio = new short[8192];
            long t0 = System.currentTimeMillis();
            long lastFrame = 0, lastStatus = 0, lastJit = 0;
            boolean sawScreen = false;
            // Stuck-screen detection (v0.8): sampled frame checksum;
            // if keys were pressed but the screen has not changed for
            // 12 s, hint at the ↻ restart instead of a silent freeze.
            long frameHash = 0, lastChangeMs = t0;
            boolean stuckHinted = false;
            while (running) {
                int[] k;
                boolean keyed = false;
                while ((k = keyQueue.poll()) != null) {
                    NativeCore.nativeKey(k[0], k[1]);
                    keyed = true;
                }
                if (appliedMute != fastMode) {
                    appliedMute = fastMode;
                    NativeCore.nativeSetMuted(fastMode ? 1 : 0);
                }
                // Short budget: keys picked up fast; Fast mode runs
                // longer slices (less Java/JNI loop overhead).
                double sleep = NativeCore.nativeRun(fastMode ? 24 : 8);
                if (sleep < 0) {
                    running = false;
                    setStatus("Stopped — press POWER", Color.rgb(255, 80, 80));
                    break;
                }
                long nowMs = System.currentTimeMillis();
                // Fetch + post a frame only when due (60 fps cap) and
                // the UI has consumed the previous one. v0.5 fetched
                // the frame every loop iteration and cloned it, and
                // posted at most every 33 ms. After a key press, post
                // immediately so the response shows with least delay.
                if ((keyed || nowMs - lastFrame >= (fastMode ? 50 : 33))
                        && framePending.compareAndSet(false, true)) {
                    // After a key, allow the next frame in 8 ms (the
                    // guest may need a slice or two to render the
                    // response) instead of a full 16 ms.
                    lastFrame = keyed ? nowMs - 8 : nowMs;
                    int[] pixels = bufs[bufIdx];
                    bufIdx ^= 1;
                    NativeCore.nativeFrame(pixels);
                    long h = 1469598103934665603L;
                    for (int i = 0; i < pixels.length; i += 97)
                        h = (h ^ pixels[i]) * 1099511628211L;
                    if (h != frameHash) {
                        frameHash = h;
                        lastChangeMs = nowMs;
                        if (stuckHinted) {
                            stuckHinted = false;
                            jitStatus = NativeCore.nativeJitStatus();
                            setStatus("✓ PASS", Color.rgb(0, 220, 80));
                        }
                    }
                    if (!sawScreen) {
                        int lit = 0;
                        for (int i = 0; i < pixels.length; i += 16)
                            if ((pixels[i] & 0xFFFFFF) != 0) lit++;
                        if (lit > 10) {
                            sawScreen = true;
                            jitStatus = NativeCore.nativeJitStatus();
                            lastJit = nowMs;
                            setStatus("✓ PASS", Color.rgb(0, 220, 80));
                        }
                    }
                    runOnUiThread(() -> {
                        bmp.setPixels(pixels, 0, 320, 0, 0, 320, 240);
                        screen.invalidate();
                        framePending.set(false);
                    });
                }
                if (!sawScreen && nowMs - lastStatus > 1000) {
                    lastStatus = nowMs;
                    setStatus("Booting… " + ((nowMs - t0) / 1000) + "s wait",
                            Color.rgb(255, 180, 0));
                }
                // v1.3: refresh the header JIT status ~every 1.5 s
                // (native call on this emulator thread; setStatus
                // appends it to the green PASS only, so the stuck
                // hint below is never overwritten by a JIT update).
                if (sawScreen && nowMs - lastJit >= 1500) {
                    lastJit = nowMs;
                    String jit = NativeCore.nativeJitStatus();
                    if (jit != null && !jit.equals(jitStatus)) {
                        jitStatus = jit;
                        if (!stuckHinted)
                            setStatus("✓ PASS", Color.rgb(0, 220, 80));
                    }
                }
                if (sawScreen && !stuckHinted
                        && lastKeyMs > lastChangeMs + 2000
                        && nowMs - lastChangeMs > 12000
                        && nowMs - lastKeyMs > 10000) {
                    stuckHinted = true;
                    setStatus("Stuck? tap \u21BB restart",
                            Color.rgb(255, 180, 0));
                }
                int n = fastMode ? 0 : NativeCore.nativeAudio(audio);
                if (n > 0 && track != null)
                    track.write(audio, 0, n, AudioTrack.WRITE_NON_BLOCKING);
                if (sleep > 0) {
                    try { Thread.sleep(Math.min((long) sleep, 50)); }
                    catch (InterruptedException ignored) { }
                }
            }
            // Thread exit (restart/stop): release audio so the next
            // boot does not stack a second AudioTrack.
            if (track != null) {
                try { track.stop(); track.release(); } catch (Exception ignored) { }
                track = null;
            }
        });
        emuThread.start();
    }

    // In-app restart/recovery (v0.8): stop the emulator thread and
    // boot the same profile again without closing the app. The old
    // thread must fully exit first (native state is thread-local,
    // phone storage files must not be written by two machines).
    private void restartPhone() {
        cancelAutoBoot();
        if (!running) { startPhone(); return; }
        setStatus("Restarting…", Color.rgb(255, 180, 0));
        running = false;
        keyQueue.clear();
        framePending.set(false);
        final Thread old = emuThread;
        new Thread(() -> {
            if (old != null) {
                try { old.join(5000); } catch (InterruptedException ignored) { }
            }
            runOnUiThread(() -> {
                bmp.eraseColor(Color.BLACK);
                screen.invalidate();
                startPhone();
            });
        }).start();
    }

    private void startAudio() {
        try {
            int min = AudioTrack.getMinBufferSize(44100,
                    AudioFormat.CHANNEL_OUT_STEREO, AudioFormat.ENCODING_PCM_16BIT);
            track = new AudioTrack.Builder()
                    .setAudioAttributes(new AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_MEDIA)
                            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                    .setAudioFormat(new AudioFormat.Builder()
                            .setSampleRate(44100)
                            .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT).build())
                    .setBufferSizeInBytes(Math.max(min * 2, 65536))
                    .build();
            track.play();
        } catch (Exception ignored) { track = null; }
    }

    @Override protected void onDestroy() {
        running = false;
        super.onDestroy();
    }
}
