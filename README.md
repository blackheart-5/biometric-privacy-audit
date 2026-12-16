# Mobile Biometric Privacy Audit

An investigation of a single question: **does a smart-lock app obtain and transmit
the raw fingerprint?** It combines static analysis of the app with a live,
TLS-decrypted capture of a phone's real network traffic.

## Static analysis (`p3_biometric_static.py`)

Inspected the app's compiled code for biometric API usage. The app calls Android's
`FingerprintManager` / `BiometricPrompt` APIs, but the callbacks only ever return a
**success/fail result plus a `CryptoObject`** — there is no field or class for a raw
fingerprint template, image or minutiae. This matches Android's design: the
biometric template stays in the hardware-backed TEE and is never exposed to the app,
so the app has nothing raw to send.

## Dynamic analysis — live traffic capture

To confirm the static finding against real traffic I decrypted the phone's HTTPS:

- Routed the phone's Wi-Fi through **mitmproxy** on a laptop and installed the proxy
  CA so TLS could be decrypted.
- Because many apps pin certificates, used a **Frida** script (`frida/unpin_tls.js`)
  to bypass common pinning implementations (default TrustManager, OkHttp
  `CertificatePinner`, and Conscrypt `TrustManagerImpl`) on my own device.
- Used the phone normally, then searched the entire capture (~24 MB, 92 distinct
  hosts) for any biometric data.

**Result:** zero biometric data anywhere in the capture (`live_capture_analysis_output.txt`).
The phone contacted normal app, analytics and Apple servers and sent no fingerprint,
face, or other biometric identifiers — confirming the static-analysis conclusion
with real, decrypted traffic.

## Why it matters

The audit demonstrates hands-on TLS interception, certificate-trust and pinning
internals, and a disciplined way to answer a privacy question with both code review
and decrypted network evidence.

## Files

| Path | What |
|------|------|
| `p3_biometric_static.py` | static analysis of biometric API usage |
| `frida/` | TLS-pinning bypass and biometric-call monitor (own-device use) |
| `mitmproxy/` | capture-scanning helper |
| `analyze_flows.py`, `*_output.txt` | capture analysis and results |
| `screenshots/` | evidence |

*Academic security project, performed only on my own device and my own data.*
