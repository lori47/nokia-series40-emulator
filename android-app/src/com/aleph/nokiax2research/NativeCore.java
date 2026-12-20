package com.aleph.nokiax2research;

public final class NativeCore {
    static { System.loadLibrary("c3emu_android"); }
    public static native void nativeSetFile(int kind, byte[] data);
    public static native int nativeBoot(String storageDir, long unixSecs, long utcOffsetSecs);
    public static native double nativeRun(double budgetMs);
    public static native void nativeFrame(int[] pixels);
    public static native void nativeKey(int index, int down);
    public static native int nativeAudio(short[] buf);
    public static native void nativeSetMuted(int muted);
    // v1.3: short JIT status for the header ("JIT OFF" /
    // "JIT ON 62% · 1234 blk"). Emulator thread only, like all natives.
    public static native String nativeJitStatus();
}
