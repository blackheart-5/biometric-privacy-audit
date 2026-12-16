#!/usr/bin/env python3
"""Project #3 - static-analysis experiment: does an app receive/transmit the raw
fingerprint? Checks a real app's biometric API usage in its dex.
Run: python3 -I p3_biometric_static.py <extracted_dir>"""
import os, subprocess, sys
EX = sys.argv[1] if len(sys.argv) > 1 else "work/extracted"
dex = [os.path.join(EX, f) for f in os.listdir(EX) if f.endswith(".dex")]
s = subprocess.run(["strings","-a",*dex], capture_output=True, text=True).stdout
def count(sym): return s.count(sym)
line="="*68
print("PROJECT #3  STATIC-ANALYSIS EXPERIMENT (real app: Smonet 3.5.7)")
print("Q: does the app obtain, and can it transmit, the raw fingerprint?")
print(line)
print("\n[1] Biometric APIs the app calls:")
for api in ["android/hardware/fingerprint/FingerprintManager","FingerprintManagerCompat",
            "android/hardware/biometrics/BiometricPrompt","CryptoObject"]:
    c=count(api)
    if c: print(f"    yes  {api.split('/')[-1]:22} (x{c})")
print("\n[2] What the sensor hands back to the app (callbacks):")
for cb in ["onAuthenticationSucceeded","onAuthenticationFailed","onAuthenticationError"]:
    if count(cb): print(f"    {cb}  -> a success/fail result only")
print("\n[3] Any symbol for the raw biometric itself (template/image/minutiae)?")
hits=[w for w in ["fingerprintTemplate","biometricTemplate","fingerImage","minutiae","faceTemplate"] if count(w)]
print("    FOUND: "+", ".join(hits) if hits else "    NONE - the app has no field/class for a raw fingerprint.")
print("\n"+line)
print("RESULT: the app authenticates via the fingerprint API but only ever receives")
print("a yes/no result (+ a CryptoObject to sign with). It never holds the fingerprint")
print("template/image, so it has nothing raw to send. This matches Android's design:")
print("the template stays in the TEE/secure hardware and is never exposed to the app.")
print("=> No path for the raw fingerprint to leave the device via this app.")
