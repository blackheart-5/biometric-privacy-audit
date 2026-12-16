/*
 * Project #3 — Biometric / fingerprint monitor (Frida, Android)
 * Hooks the biometric APIs and the outbound network paths on YOUR OWN device
 * to observe (1) when an app touches fingerprint/biometric subsystems and
 * (2) whether anything biometric-looking leaves the device.
 *
 * Usage:
 *   frida -U -f <target.package> -l biometric_monitor.js --no-pause
 *   # or attach:  frida -U <target.package> -l biometric_monitor.js
 *
 * Scope: run only against apps on a device you own, for this course study.
 */

'use strict';

function ts() { return new Date().toISOString(); }
function log(tag, msg) { console.log(`[${ts()}] [${tag}] ${msg}`); }
function stack() {
  return Java.use('android.util.Log').getStackTraceString(
    Java.use('java.lang.Exception').$new());
}

Java.perform(function () {
  log('init', 'biometric monitor attached');

  // ---- 1. Legacy FingerprintManager -------------------------------------
  try {
    var FP = Java.use('android.hardware.fingerprint.FingerprintManager');
    FP.authenticate.overload(
      'android.hardware.fingerprint.FingerprintManager$CryptoObject',
      'android.os.CancellationSignal', 'int',
      'android.hardware.fingerprint.FingerprintManager$AuthenticationCallback',
      'android.os.Handler'
    ).implementation = function (crypto, cancel, flags, cb, handler) {
      log('FINGERPRINT', 'FingerprintManager.authenticate() called');
      log('FINGERPRINT', 'from:\n' + stack());
      return this.authenticate(crypto, cancel, flags, cb, handler);
    };
  } catch (e) { log('info', 'FingerprintManager not present: ' + e); }

  // ---- 2. Modern BiometricPrompt ----------------------------------------
  try {
    var BP = Java.use('android.hardware.biometrics.BiometricPrompt');
    // authenticate(CancellationSignal, Executor, AuthenticationCallback)
    BP.authenticate.overload(
      'android.os.CancellationSignal', 'java.util.concurrent.Executor',
      'android.hardware.biometrics.BiometricPrompt$AuthenticationCallback'
    ).implementation = function (cancel, exec, cb) {
      log('BIOMETRIC', 'BiometricPrompt.authenticate() called');
      log('BIOMETRIC', 'from:\n' + stack());
      return this.authenticate(cancel, exec, cb);
    };
  } catch (e) { log('info', 'BiometricPrompt not present: ' + e); }

  // ---- 3. AndroidX BiometricPrompt (common in apps) ---------------------
  try {
    var XBP = Java.use('androidx.biometric.BiometricPrompt');
    XBP.authenticate.overload('androidx.biometric.BiometricPrompt$PromptInfo')
      .implementation = function (info) {
        log('BIOMETRIC', 'androidx BiometricPrompt.authenticate() called');
        return this.authenticate(info);
      };
  } catch (e) { /* app may not bundle androidx.biometric */ }

  // ---- 4. Watch outbound HTTP bodies (OkHttp) for exfiltration ----------
  //   Flags request bodies whose field names hint at biometrics.
  var SUSPECT = /(finger|biometric|template|minuti|face|iris|voiceprint)/i;
  try {
    var RequestBody = Java.use('okhttp3.RequestBody');
    var Buffer = Java.use('okio.Buffer');
    // Hook the call that actually sends: RealCall.execute / enqueue
    var Request = Java.use('okhttp3.Request');
    var origUrl = Request.url;
    // Lightweight: log every request URL, deep-inspect bodies that look risky
    Java.use('okhttp3.internal.connection.RealCall').getResponseWithInterceptorChain
      .implementation = function () {
        try {
          var req = this.originalRequest();
          var url = req.url().toString();
          var body = req.body();
          var sketch = SUSPECT.test(url);
          if (body) {
            var b = Buffer.$new();
            body.writeTo(b);
            var txt = b.readUtf8();
            if (SUSPECT.test(txt)) { sketch = true;
              log('EXFIL?', 'biometric-looking field in body -> ' + url);
              log('EXFIL?', 'body(trunc): ' + txt.substring(0, 300));
            }
          }
          if (sketch) log('NET', 'POST ' + url);
        } catch (e) {}
        return this.getResponseWithInterceptorChain();
      };
    log('init', 'OkHttp outbound hook installed');
  } catch (e) { log('info', 'OkHttp not present (app may use another stack): ' + e); }

  // ---- 5. HttpURLConnection fallback ------------------------------------
  try {
    var URL = Java.use('java.net.URL');
    URL.openConnection.overload().implementation = function () {
      log('NET', 'URL.openConnection -> ' + this.toString());
      return this.openConnection();
    };
  } catch (e) {}

  log('init', 'all available hooks installed — exercise the app to collect events');
});
