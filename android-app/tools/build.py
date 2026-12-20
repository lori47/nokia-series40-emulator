#!/usr/bin/env python3
"""Build the X2-01 research shell APK with the manual toolchain in
<your-android-toolchain> (JDK 17, SDK build-tools 36). No Gradle,
no network, no firmware bundled. Debug-signed only."""
import os, subprocess, zipfile, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOME = os.path.expanduser("~")
JAVA = os.path.join(HOME, "workspace/android-build/jdk")
SDK = os.path.join(HOME, "workspace/android-build/android-sdk")
BT = os.path.join(SDK, "build-tools/36.0.0")
AJ = os.path.join(SDK, "platforms/android-36/android.jar")
B = os.path.join(ROOT, "build")
shutil.rmtree(B, ignore_errors=True)
os.makedirs(B + "/classes"); os.makedirs(B + "/dex")

env = dict(os.environ); env["JAVA_HOME"] = JAVA
env["PATH"] = JAVA + "/bin:" + env["PATH"]

def run(c):
    print("+", " ".join(c[:6]))
    r = subprocess.run(c, env=env)
    assert r.returncode == 0, c

# debug keystore (local only, generated once; not a release key)
ks = os.path.join(ROOT, "debug.keystore")
if not os.path.exists(ks):
    run([JAVA + "/bin/keytool", "-genkeypair", "-keystore", ks,
         "-storepass", "android", "-keypass", "android", "-alias", "debug",
         "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
         "-dname", "CN=X2 Research Debug,O=Aleph,C=ET"])

# manifest-only APK base (no res/ needed: UI is programmatic)
run([BT + "/aapt2", "compile", "--dir", ROOT + "/res", "-o", B + "/res.zip"])
run([BT + "/aapt2", "link", "-o", B + "/base.apk", "-I", AJ,
     "--manifest", ROOT + "/AndroidManifest.xml", B + "/res.zip"])

srcs = []
for dp, _, fs in os.walk(ROOT + "/src"):
    for f in fs:
        if f.endswith(".java"):
            srcs.append(os.path.join(dp, f))
run([JAVA + "/bin/javac", "-source", "17", "-target", "17",
     "-cp", AJ, "-d", B + "/classes"] + sorted(srcs))
run([BT + "/d8", "--lib", AJ, "--min-api", "26", "--output", B + "/dex"]
    + [os.path.join(dp, f) for dp, _, fs in os.walk(B + "/classes")
       for f in fs if f.endswith(".class")])

shutil.copy(B + "/base.apk", B + "/unsigned.apk")
with zipfile.ZipFile(B + "/unsigned.apk", "a", zipfile.ZIP_DEFLATED) as z:
    for name in sorted(os.listdir(B + "/dex")):
        z.write(B + "/dex/" + name, name)
    # native ARM64 core (Rust interpreter, GPL-3.0-or-later) + license
    so = os.path.join(ROOT, "..", "target",
                      "aarch64-linux-android", "release", "libc3emu_android.so")
    z.write(so, "lib/arm64-v8a/libc3emu_android.so")
    z.write(os.path.join(ROOT, "..", "LICENSE"), "assets/LICENSE-GPL-3.0.txt")

run([BT + "/zipalign", "-f", "-p", "4", B + "/unsigned.apk", B + "/aligned.apk"])
out = os.path.join(B, "NokiaX2-v1.8.apk")
run([BT + "/apksigner", "sign", "--ks", ks, "--ks-pass", "pass:android",
     "--key-pass", "pass:android", "--out", out, B + "/aligned.apk"])
run([BT + "/apksigner", "verify", "--verbose", out])
print("done", out, os.path.getsize(out), "bytes")
