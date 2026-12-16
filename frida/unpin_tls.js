/*
 * Project #3 (bonus) — TLS trust/unpinning helper for YOUR OWN device.
 * Many apps pin certificates, so a user-installed mitmproxy CA alone won't let you
 * read the plaintext. This disables common pinning implementations so the traffic
 * of apps *on a device you own* becomes visible to your own proxy — demonstrating
 * whether biometric data is sent to the back-end.
 *
 * Usage: frida -U -f <package> -l unpin_tls.js -l biometric_monitor.js --no-pause
 * Scope: your own device and your own study only.
 */
'use strict';
Java.perform(function () {
  var log = function (m) { console.log('[unpin] ' + m); };

  // 1. Default TrustManager override (accept the mitm CA chain)
  try {
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustManager = Java.registerClass({
      name: 'org.course.TrustAll',
      implements: [X509TrustManager],
      methods: {
        checkClientTrusted: function () {},
        checkServerTrusted: function () {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    var tms = [TrustManager.$new()];
    var init = SSLContext.init.overload(
      '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;',
      'java.security.SecureRandom');
    init.implementation = function (km, tm, sr) {
      log('SSLContext.init() patched to trust user CA');
      init.call(this, km, tms, sr);
    };
  } catch (e) { log('TrustManager hook failed: ' + e); }

  // 2. OkHttp CertificatePinner.check -> no-op
  try {
    var CP = Java.use('okhttp3.CertificatePinner');
    CP.check.overload('java.lang.String', 'java.util.List').implementation =
      function (host, peerCerts) { log('OkHttp pin bypass for ' + host); return; };
  } catch (e) {}

  // 3. TrustManagerImpl (Android N+ Conscrypt) verifyChain -> return input
  try {
    var TMI = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TMI.verifyChain.implementation = function (chain, atype, host, clientAuth, ocsp, tlsSct) {
      log('Conscrypt verifyChain bypass for ' + host);
      return chain;
    };
  } catch (e) {}

  console.log('[unpin] pinning-bypass hooks installed');
});
