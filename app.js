// StegoVault v3.1 — complete fixed version
// Fixes:
//  - drawImage wrapper bug fixed (extracts real source from decoded image)
//  - Works on file:// double-click (plain script + automatic WebCrypto -> pure-JS crypto fallback)
//  - Accepts ANY image file (screenshot, WhatsApp JFIF/WEBP/JPG, PNG, GIF, BMP, AVIF)
//  - Global paste (Ctrl+V) + drag & drop
//  - Fast pure-JS PBKDF2 + AES-256-GCM when crypto.subtle is unavailable

(function () {
  'use strict';

  window.__STEGOVAULT_READY__ = true;

  var $ = function (id) { return document.getElementById(id); };
  var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

  var MAGIC = new TextEncoder().encode('STGV');
  var VERSION = 2;
  var SALT_BYTES = 16;
  var IV_BYTES = 12;
  var ITER_BYTES = 4;
  var LEN_BYTES = 4;
  var HEADER_BYTES = 4 + 1 + ITER_BYTES + SALT_BYTES + IV_BYTES + LEN_BYTES; // 41
  var PBKDF2_ITERS = 200000;
  var AAD = new TextEncoder().encode('StegoVault-v2');
  var MIN_PASS_LEN = 8;
  var GCM_TAG_BYTES = 16;
  var MAX_DIM = 8192;

  var cryptoMode = (window.crypto && window.crypto.subtle) ? 'native' : 'js';

  var state = {
    hide:    { file: null, loaded: false, w: 0, h: 0, orig: null },
    extract: { file: null, loaded: false, w: 0, h: 0 }
  };

  var toastTimer;
  function toast(msg, kind) {
    kind = kind || 'info';
    var t = $('toast');
    if (!t) return;
    t.textContent = msg;
    t.className = 'toast toast-' + kind;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 3600);
  }

  function fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function sanitizeName(name) {
    return (name || 'image')
      .replace(/\.(png|jpe?g|jfif|jpe|webp|gif|bmp|tiff?|avif|heic)$/i, '')
      .replace(/[^a-z0-9_-]+/gi, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 40) || 'image';
  }

  function randomBytes(len) {
    var out = new Uint8Array(len);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(out);
    } else {
      for (var i = 0; i < len; i++) out[i] = Math.floor(Math.random() * 256);
    }
    return out;
  }

  function passwordStrength(pass) {
    if (!pass) return { level: 0, label: 'Enter a passphrase' };
    var score = 0;
    if (pass.length >= 8) score++;
    if (pass.length >= 12) score++;
    if (pass.length >= 16) score++;
    if (/[a-z]/.test(pass) && /[A-Z]/.test(pass)) score++;
    if (/\d/.test(pass)) score++;
    if (/[^a-zA-Z0-9]/.test(pass)) score++;
    var level = Math.min(4, Math.floor((score * 4) / 6));
    var labels = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'];
    return { level: level, label: labels[level] };
  }

  // ==========================================================================
  // Pure-JS SHA-256 / HMAC-SHA256 / PBKDF2 / AES-256-GCM
  // ==========================================================================
  var SHA_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  function sha256Bytes(msg) {
    var len = msg.length;
    var bitLen = len * 8;
    var padLen = ((len + 9 + 63) & ~63);
    var buf = new Uint8Array(padLen);
    buf.set(msg);
    buf[len] = 0x80;
    var view = new DataView(buf.buffer);
    view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(padLen - 4, bitLen >>> 0, false);

    var H = new Uint32Array([
      0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
      0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    ]);
    var W = new Uint32Array(64);

    for (var off = 0; off < padLen; off += 64) {
      for (var i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
      for (var j = 16; j < 64; j++) {
        var s0 = rotr(W[j - 15], 7) ^ rotr(W[j - 15], 18) ^ (W[j - 15] >>> 3);
        var s1 = rotr(W[j - 2], 17) ^ rotr(W[j - 2], 19) ^ (W[j - 2] >>> 10);
        W[j] = (W[j - 16] + s0 + W[j - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (var r = 0; r < 64; r++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + SHA_K[r] + W[r]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }

    var out = new Uint8Array(32);
    var ov = new DataView(out.buffer);
    for (var k = 0; k < 8; k++) ov.setUint32(k * 4, H[k], false);
    return out;
  }

  // Fast SHA-256 for pre-padded 96/128-byte blocks used inside PBKDF2
  function sha256Fixed2Blocks(buf128, W, H) {
    var view = new DataView(buf128.buffer);
    H[0] = 0x6a09e667; H[1] = 0xbb67ae85; H[2] = 0x3c6ef372; H[3] = 0xa54ff53a;
    H[4] = 0x510e527f; H[5] = 0x9b05688c; H[6] = 0x1f83d9ab; H[7] = 0x5be0cd19;

    for (var blk = 0; blk < 2; blk++) {
      var off = blk * 64;
      for (var i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
      for (var j = 16; j < 64; j++) {
        var s0 = rotr(W[j - 15], 7) ^ rotr(W[j - 15], 18) ^ (W[j - 15] >>> 3);
        var s1 = rotr(W[j - 2], 17) ^ rotr(W[j - 2], 19) ^ (W[j - 2] >>> 10);
        W[j] = (W[j - 16] + s0 + W[j - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (var r = 0; r < 64; r++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + SHA_K[r] + W[r]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
  }

  function makeHmacState(key) {
    var k = key;
    if (k.length > 64) k = sha256Bytes(k);
    var kpad = new Uint8Array(64);
    kpad.set(k);
    var ipadBase = new Uint8Array(64);
    var opadBase = new Uint8Array(64);
    for (var i = 0; i < 64; i++) {
      ipadBase[i] = kpad[i] ^ 0x36;
      opadBase[i] = kpad[i] ^ 0x5c;
    }
    return {
      ipadBase: ipadBase,
      opadBase: opadBase,
      innerBuf: new Uint8Array(128), // 64 ipad + up to 32 data + padding (2 blocks)
      outerBuf: new Uint8Array(128), // 64 opad + 32 inner + padding (2 blocks)
      W: new Uint32Array(64),
      H: new Uint32Array(8)
    };
  }

  function hmacSha256Fast(st, data) {
    var dlen = data.length;
    var inner = st.innerBuf;
    inner.set(st.ipadBase);
    inner.set(data, 64);
    inner[64 + dlen] = 0x80;
    var totalInner = 64 + dlen + 1; // 65+dlen
    // zero padding bytes between totalInner and 128
    for (var z = totalInner; z < 128; z++) inner[z] = 0;
    var dvIn = new DataView(inner.buffer);
    var innerBits = (64 + dlen) * 8;
    dvIn.setUint32(120, 0, false);
    dvIn.setUint32(124, innerBits >>> 0, false);

    sha256Fixed2Blocks(inner, st.W, st.H);

    var outer = st.outerBuf;
    outer.set(st.opadBase);
    // write 32-byte inner hash
    var dvOut = new DataView(outer.buffer);
    for (var i = 0; i < 8; i++) dvOut.setUint32(64 + i * 4, st.H[i], false);
    outer[96] = 0x80;
    for (var z2 = 97; z2 < 128; z2++) outer[z2] = 0;
    // outer length = (64+32)*8 = 768 bits
    dvOut.setUint32(120, 0, false);
    dvOut.setUint32(124, 768, false);

    sha256Fixed2Blocks(outer, st.W, st.H);

    var result = new Uint8Array(32);
    var dvRes = new DataView(result.buffer);
    for (var j = 0; j < 8; j++) dvRes.setUint32(j * 4, st.H[j], false);
    return result;
  }

  function hmacSha256OneShot(key, data) {
    return hmacSha256Fast(makeHmacState(key), data);
  }

  async function pbkdf2Sha256Async(passwordBytes, saltBytes, iterations, dkLen, onProgress) {
    dkLen = dkLen || 32;
    var blocks = Math.ceil(dkLen / 32);
    var out = new Uint8Array(blocks * 32);
    var st = makeHmacState(passwordBytes);
    var saltPlus = new Uint8Array(saltBytes.length + 4);
    saltPlus.set(saltBytes);
    var dv = new DataView(saltPlus.buffer);

    for (var b = 1; b <= blocks; b++) {
      dv.setUint32(saltBytes.length, b, false);
      var u = hmacSha256Fast(st, saltPlus);
      var t = new Uint8Array(u);
      for (var i = 1; i < iterations; i++) {
        u = hmacSha256Fast(st, u);
        for (var j = 0; j < 32; j++) t[j] ^= u[j];
        if ((i % 4000) === 0) {
          if (onProgress) {
            var pct = Math.round((((b - 1) + i / iterations) / blocks) * 100);
            onProgress(pct);
          }
          await new Promise(function (r) { setTimeout(r, 0); });
        }
      }
      out.set(t, (b - 1) * 32);
    }
    return out.slice(0, dkLen);
  }

  // AES-256
  var AES_SBOX = new Uint8Array([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
  ]);

  function xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff; }

  function aes256ExpandKey(key) {
    var Nk = 8, Nr = 14;
    var W = new Uint32Array(4 * (Nr + 1));
    for (var i = 0; i < Nk; i++) {
      W[i] = ((key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3]) >>> 0;
    }
    var Rcon = [0, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    for (var n = Nk; n < 4 * (Nr + 1); n++) {
      var temp = W[n - 1];
      if (n % Nk === 0) {
        var t = ((temp << 8) | (temp >>> 24)) >>> 0;
        var b0 = AES_SBOX[(t >>> 24) & 0xff] ^ Rcon[n / Nk];
        var b1 = AES_SBOX[(t >>> 16) & 0xff];
        var b2 = AES_SBOX[(t >>> 8) & 0xff];
        var b3 = AES_SBOX[t & 0xff];
        temp = ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
      } else if (n % Nk === 4) {
        var c0 = AES_SBOX[(temp >>> 24) & 0xff];
        var c1 = AES_SBOX[(temp >>> 16) & 0xff];
        var c2 = AES_SBOX[(temp >>> 8) & 0xff];
        var c3 = AES_SBOX[temp & 0xff];
        temp = ((c0 << 24) | (c1 << 16) | (c2 << 8) | c3) >>> 0;
      }
      W[n] = (W[n - Nk] ^ temp) >>> 0;
    }
    return W;
  }

  function aes256EncryptBlock(W, input16) {
    var s = new Uint8Array(16);
    for (var i = 0; i < 4; i++) {
      var w = W[i];
      s[4 * i]     = input16[4 * i]     ^ ((w >>> 24) & 0xff);
      s[4 * i + 1] = input16[4 * i + 1] ^ ((w >>> 16) & 0xff);
      s[4 * i + 2] = input16[4 * i + 2] ^ ((w >>> 8) & 0xff);
      s[4 * i + 3] = input16[4 * i + 3] ^ (w & 0xff);
    }

    for (var round = 1; round <= 14; round++) {
      for (var sb = 0; sb < 16; sb++) s[sb] = AES_SBOX[s[sb]];

      var tmp;
      tmp = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = tmp;
      tmp = s[2]; s[2] = s[10]; s[10] = tmp;
      tmp = s[6]; s[6] = s[14]; s[14] = tmp;
      tmp = s[3]; s[3] = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = tmp;

      if (round !== 14) {
        for (var c = 0; c < 4; c++) {
          var idx = c * 4;
          var a0 = s[idx], a1 = s[idx + 1], a2 = s[idx + 2], a3 = s[idx + 3];
          var tt = a0 ^ a1 ^ a2 ^ a3;
          s[idx]     = a0 ^ tt ^ xtime(a0 ^ a1);
          s[idx + 1] = a1 ^ tt ^ xtime(a1 ^ a2);
          s[idx + 2] = a2 ^ tt ^ xtime(a2 ^ a3);
          s[idx + 3] = a3 ^ tt ^ xtime(a3 ^ a0);
        }
      }

      for (var rc = 0; rc < 4; rc++) {
        var rw = W[round * 4 + rc];
        s[4 * rc]     ^= (rw >>> 24) & 0xff;
        s[4 * rc + 1] ^= (rw >>> 16) & 0xff;
        s[4 * rc + 2] ^= (rw >>> 8) & 0xff;
        s[4 * rc + 3] ^= rw & 0xff;
      }
    }
    return s;
  }

  function gf128Mul(X, Y) {
    var Z = new Uint8Array(16);
    var V = new Uint8Array(Y);
    for (var i = 0; i < 128; i++) {
      var bit = (X[i >> 3] >> (7 - (i & 7))) & 1;
      if (bit) {
        for (var j = 0; j < 16; j++) Z[j] ^= V[j];
      }
      var lsb = V[15] & 1;
      for (var k = 15; k > 0; k--) {
        V[k] = ((V[k] >>> 1) | ((V[k - 1] & 1) << 7)) & 0xff;
      }
      V[0] = (V[0] >>> 1) & 0xff;
      if (lsb) V[0] ^= 0xe1;
    }
    return Z;
  }

  function ghash(H, aad, cipher) {
    var Y = new Uint8Array(16);
    function processBlock(block16) {
      for (var i = 0; i < 16; i++) Y[i] ^= block16[i];
      Y = gf128Mul(Y, H);
    }
    for (var off = 0; off < aad.length; off += 16) {
      var blk = new Uint8Array(16);
      blk.set(aad.subarray(off, Math.min(off + 16, aad.length)));
      processBlock(blk);
    }
    for (var coff = 0; coff < cipher.length; coff += 16) {
      var cblk = new Uint8Array(16);
      cblk.set(cipher.subarray(coff, Math.min(coff + 16, cipher.length)));
      processBlock(cblk);
    }
    var lenBlk = new Uint8Array(16);
    var dv = new DataView(lenBlk.buffer);
    dv.setUint32(0, Math.floor((aad.length * 8) / 0x100000000), false);
    dv.setUint32(4, (aad.length * 8) >>> 0, false);
    dv.setUint32(8, Math.floor((cipher.length * 8) / 0x100000000), false);
    dv.setUint32(12, (cipher.length * 8) >>> 0, false);
    processBlock(lenBlk);
    return Y;
  }

  function inc32(ctr) {
    var dv = new DataView(ctr.buffer, ctr.byteOffset, 16);
    var n = (dv.getUint32(12, false) + 1) >>> 0;
    dv.setUint32(12, n, false);
  }

  function gctr(W, icb, input) {
    var out = new Uint8Array(input.length);
    var ctr = new Uint8Array(icb);
    for (var off = 0; off < input.length; off += 16) {
      var ks = aes256EncryptBlock(W, ctr);
      var chunk = Math.min(16, input.length - off);
      for (var i = 0; i < chunk; i++) out[off + i] = input[off + i] ^ ks[i];
      inc32(ctr);
    }
    return out;
  }

  function aesGcmEncryptJS(keyBytes, ivBytes, plaintext, aadBytes) {
    var W = aes256ExpandKey(keyBytes);
    var H = aes256EncryptBlock(W, new Uint8Array(16));
    var J0 = new Uint8Array(16);
    J0.set(ivBytes);
    J0[15] = 1;

    var ctr = new Uint8Array(J0);
    inc32(ctr);
    var cipher = gctr(W, ctr, plaintext);

    var S = ghash(H, aadBytes, cipher);
    var E_J0 = aes256EncryptBlock(W, J0);
    var tag = new Uint8Array(16);
    for (var i = 0; i < 16; i++) tag[i] = S[i] ^ E_J0[i];

    var out = new Uint8Array(cipher.length + 16);
    out.set(cipher);
    out.set(tag, cipher.length);
    return out;
  }

  function aesGcmDecryptJS(keyBytes, ivBytes, cipherWithTag, aadBytes) {
    if (cipherWithTag.length < 16) {
      var e0 = new Error('Decryption failed'); e0.name = 'OperationError'; throw e0;
    }
    var W = aes256ExpandKey(keyBytes);
    var H = aes256EncryptBlock(W, new Uint8Array(16));
    var J0 = new Uint8Array(16);
    J0.set(ivBytes);
    J0[15] = 1;

    var cipher = cipherWithTag.subarray(0, cipherWithTag.length - 16);
    var providedTag = cipherWithTag.subarray(cipherWithTag.length - 16);

    var ctr = new Uint8Array(J0);
    inc32(ctr);
    var plain = gctr(W, ctr, cipher);

    var S = ghash(H, aadBytes, cipher);
    var E_J0 = aes256EncryptBlock(W, J0);
    var diff = 0;
    for (var i = 0; i < 16; i++) {
      diff |= (S[i] ^ E_J0[i]) ^ providedTag[i];
    }
    if (diff !== 0) {
      var e1 = new Error('Decryption failed'); e1.name = 'OperationError'; throw e1;
    }
    return plain;
  }

  // ==========================================================================
  // Unified crypto with automatic fallback
  // ==========================================================================
  async function deriveKeyMaterial(passphrase, salt, iterations, onProgress) {
    var passBytes = new TextEncoder().encode(passphrase);
    if (cryptoMode === 'native') {
      try {
        var keyMaterial = await crypto.subtle.importKey(
          'raw', passBytes, 'PBKDF2', false, ['deriveKey']
        );
        return await crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
          keyMaterial,
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt']
        );
      } catch (err) {
        console.warn('WebCrypto unavailable/failed, switching to pure-JS mode:', err);
        cryptoMode = 'js';
        updateEngineBadge();
      }
    }
    return pbkdf2Sha256Async(passBytes, salt, iterations, 32, onProgress);
  }

  async function encryptMessage(message, passphrase, onProgress) {
    var iterations = PBKDF2_ITERS;
    var salt = randomBytes(SALT_BYTES);
    var iv = randomBytes(IV_BYTES);
    var msgBytes = new TextEncoder().encode(message);

    if (cryptoMode === 'native') {
      try {
        var key = await deriveKeyMaterial(passphrase, salt, iterations, onProgress);
        if (cryptoMode === 'native' && key instanceof CryptoKey) {
          var cipherBuf = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: iv, additionalData: AAD },
            key,
            msgBytes
          );
          return { iterations: iterations, salt: salt, iv: iv, cipher: new Uint8Array(cipherBuf) };
        }
        var cipherJS = aesGcmEncryptJS(key, iv, msgBytes, AAD);
        return { iterations: iterations, salt: salt, iv: iv, cipher: cipherJS };
      } catch (err) {
        if (err && err.name === 'OperationError') throw err;
        console.warn('Native encrypt failed, using pure-JS:', err);
        cryptoMode = 'js';
        updateEngineBadge();
      }
    }

    var keyBytes = await deriveKeyMaterial(passphrase, salt, iterations, onProgress);
    var cipherJs = aesGcmEncryptJS(keyBytes, iv, msgBytes, AAD);
    return { iterations: iterations, salt: salt, iv: iv, cipher: cipherJs };
  }

  async function decryptMessage(salt, iv, cipher, passphrase, iterations, onProgress) {
    if (cryptoMode === 'native') {
      try {
        var key = await deriveKeyMaterial(passphrase, salt, iterations, onProgress);
        if (cryptoMode === 'native' && key instanceof CryptoKey) {
          var plainBuf = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: iv, additionalData: AAD },
            key,
            cipher
          );
          return new TextDecoder().decode(plainBuf);
        }
        var plainJS = aesGcmDecryptJS(key, iv, cipher, AAD);
        return new TextDecoder().decode(plainJS);
      } catch (err) {
        if (err && err.name === 'OperationError') throw err;
        console.warn('Native decrypt failed, using pure-JS:', err);
        cryptoMode = 'js';
        updateEngineBadge();
      }
    }

    var keyBytes = await deriveKeyMaterial(passphrase, salt, iterations, onProgress);
    var plainBytes = aesGcmDecryptJS(keyBytes, iv, cipher, AAD);
    return new TextDecoder().decode(plainBytes);
  }

  // ---------- Header ----------
  function packPayload(iterations, salt, iv, cipher) {
    var buf = new Uint8Array(HEADER_BYTES + cipher.length);
    var o = 0;
    buf.set(MAGIC, o); o += 4;
    buf[o++] = VERSION;
    buf[o++] = (iterations >>> 24) & 0xff;
    buf[o++] = (iterations >>> 16) & 0xff;
    buf[o++] = (iterations >>> 8) & 0xff;
    buf[o++] = iterations & 0xff;
    buf.set(salt, o); o += SALT_BYTES;
    buf.set(iv, o); o += IV_BYTES;
    var len = cipher.length;
    buf[o++] = (len >>> 24) & 0xff;
    buf[o++] = (len >>> 16) & 0xff;
    buf[o++] = (len >>> 8) & 0xff;
    buf[o++] = len & 0xff;
    buf.set(cipher, o);
    return buf;
  }

  function parseHeader(bytes) {
    if (bytes.length < HEADER_BYTES) return null;
    if (bytes[0] !== 0x53 || bytes[1] !== 0x54 || bytes[2] !== 0x47 || bytes[3] !== 0x56) return null;
    if (bytes[4] !== VERSION) return null;
    var iterations = ((bytes[5] << 24) | (bytes[6] << 16) | (bytes[7] << 8) | bytes[8]) >>> 0;
    if (iterations < 10000 || iterations > 10000000) return null;
    var salt = bytes.slice(9, 25);
    var iv = bytes.slice(25, 37);
    var cipherLen = ((bytes[37] << 24) | (bytes[38] << 16) | (bytes[39] << 8) | bytes[40]) >>> 0;
    if (cipherLen < GCM_TAG_BYTES || cipherLen > bytes.length - HEADER_BYTES) return null;
    return { iterations: iterations, salt: salt, iv: iv, cipherLen: cipherLen };
  }

  // ---------- Capacity ----------
  function totalCapacityBytes(w, h) { return Math.floor((w * h * 3) / 8); }
  function capacityBytes(w, h) { return Math.max(0, totalCapacityBytes(w, h) - HEADER_BYTES); }
  function cipherBytesForMessage(msg) { return new TextEncoder().encode(msg).length + GCM_TAG_BYTES; }

  // ---------- LSB ----------
  function embedLSBAt(imageData, payload, startChannel) {
    var data = imageData.data;
    var neededBits = payload.length * 8;
    var totalChannels = (data.length / 4) * 3;
    var bitPos = 0;
    for (var ch = startChannel; ch < totalChannels && bitPos < neededBits; ch++) {
      var pixel = (ch / 3) | 0;
      var sub = ch % 3;
      var idx = pixel * 4 + sub;
      var byteIndex = bitPos >> 3;
      var bitInByte = 7 - (bitPos & 7);
      var bit = (payload[byteIndex] >> bitInByte) & 1;
      data[idx] = (data[idx] & 0xfe) | bit;
      bitPos++;
    }
  }

  function readLSBAt(imageData, maxBytes, startChannel) {
    var data = imageData.data;
    var totalChannels = (data.length / 4) * 3;
    var available = totalChannels - startChannel;
    var maxBits = Math.min(maxBytes * 8, available);
    var out = new Uint8Array(Math.ceil(maxBits / 8));
    var bitPos = 0;
    for (var ch = startChannel; ch < totalChannels && bitPos < maxBits; ch++) {
      var pixel = (ch / 3) | 0;
      var sub = ch % 3;
      var idx = pixel * 4 + sub;
      var bit = data[idx] & 1;
      var byteIndex = bitPos >> 3;
      var bitInByte = 7 - (bitPos & 7);
      out[byteIndex] |= (bit << bitInByte);
      bitPos++;
    }
    return out;
  }

  function embedWithRedundancy(imageData, payload) {
    var totalChannels = (imageData.data.length / 4) * 3;
    var payloadBits = payload.length * 8;
    embedLSBAt(imageData, payload, 0);
    var halfChannel = Math.floor(totalChannels / 2 / 8) * 8;
    if (halfChannel >= payloadBits && halfChannel + payloadBits <= totalChannels) {
      embedLSBAt(imageData, payload, halfChannel);
      return true;
    }
    return false;
  }

  function findPayload(imageData) {
    var totalChannels = (imageData.data.length / 4) * 3;
    var totalCap = Math.floor(totalChannels / 8);

    if (totalCap >= HEADER_BYTES) {
      var bytes1 = readLSBAt(imageData, totalCap, 0);
      var header1 = parseHeader(bytes1);
      if (header1) return { bytes: bytes1, header: header1, offset: 0 };
    }

    var halfChannel = Math.floor(totalChannels / 2 / 8) * 8;
    if (halfChannel > 0 && halfChannel < totalChannels) {
      var avail = Math.floor((totalChannels - halfChannel) / 8);
      if (avail >= HEADER_BYTES) {
        var bytes2 = readLSBAt(imageData, avail, halfChannel);
        var header2 = parseHeader(bytes2);
        if (header2) return { bytes: bytes2, header: header2, offset: halfChannel };
      }
    }
    return null;
  }

  // ---------- Image decoding (ALWAYS returns { source, width, height }) ----------
  function decodeViaObjectURL(file) {
    return new Promise(function (resolve, reject) {
      var url = URL.createObjectURL(file);
      var img = new Image();
      img.onload = function () {
        URL.revokeObjectURL(url);
        resolve({
          source: img,
          width: img.naturalWidth || img.width,
          height: img.naturalHeight || img.height
        });
      };
      img.onerror = function () {
        URL.revokeObjectURL(url);
        reject(new Error('object-url-decode-failed'));
      };
      img.src = url;
    });
  }

  function decodeViaFileReader(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onerror = function () { reject(new Error('Could not read the file.')); };
      reader.onload = function () {
        var img = new Image();
        img.onload = function () {
          resolve({
            source: img,
            width: img.naturalWidth || img.width,
            height: img.naturalHeight || img.height
          });
        };
        img.onerror = function () { reject(new Error('Could not decode this file as an image.')); };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    });
  }

  function decodeViaBitmap(file) {
    if (!window.createImageBitmap) return Promise.reject(new Error('createImageBitmap unsupported'));
    return window.createImageBitmap(file).then(function (bmp) {
      return {
        source: bmp,
        width: bmp.width,
        height: bmp.height,
        _bitmap: bmp
      };
    });
  }

  function decodeImageBlob(file) {
    // Try standard Image decoding first (most compatible across formats), then fallbacks
    return decodeViaObjectURL(file)
      .catch(function () { return decodeViaFileReader(file); })
      .catch(function () { return decodeViaBitmap(file); });
  }

  async function loadImageIntoState(file, which) {
    if (!file) throw new Error('No image provided.');

    var decoded;
    try {
      decoded = await decodeImageBlob(file);
    } catch (err) {
      throw new Error(
        'Could not decode this image. Supported formats: PNG, JPG, JFIF, WEBP, GIF, BMP, AVIF (browser-dependent).'
      );
    }

    // FIX: Extract the actual drawable source (HTMLImageElement or ImageBitmap)
    var source = decoded.source;
    var w = decoded.width || (source && source.width) || 0;
    var h = decoded.height || (source && source.height) || 0;

    if (!source) {
      throw new Error('Internal error: decoded image source is missing.');
    }
    if (!w || !h) throw new Error('Image has zero dimensions.');
    if (w > MAX_DIM || h > MAX_DIM) {
      throw new Error('Image is too large (' + w + '×' + h + '). Max ' + MAX_DIM + 'px per side — resize it first.');
    }
    if (w < 32 || h < 32) throw new Error('Image is too small (min 32×32).');

    var canvas = $(which + '-preview');
    var wrap = $(which + '-preview-wrap');
    var meta = $(which + '-meta');

    canvas.width = w;
    canvas.height = h;
    var ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.clearRect(0, 0, w, h);

    // FIX: Pass the real drawable source to drawImage
    ctx.drawImage(source, 0, 0);

    if (decoded._bitmap && decoded._bitmap.close) {
      try { decoded._bitmap.close(); } catch (e) {}
    }

    // Normalize alpha to 255 so LSB round-trip is deterministic
    var imgData = ctx.getImageData(0, 0, w, h);
    var hasAlpha = false;
    for (var i = 3; i < imgData.data.length; i += 4) {
      if (imgData.data[i] !== 255) { hasAlpha = true; break; }
    }
    if (hasAlpha) {
      for (var a = 3; a < imgData.data.length; a += 4) imgData.data[a] = 255;
      ctx.putImageData(imgData, 0, 0);
    }

    wrap.hidden = false;
    var mime = (file.type || 'image').replace('image/', '').toUpperCase();
    var name = file.name ? ' · ' + file.name : ' · clipboard';
    var size = file.size ? ' · ' + fmtBytes(file.size) : '';
    meta.textContent = w + ' × ' + h + ' px · ' + mime + size + name;

    state[which].file = file;
    state[which].loaded = true;
    state[which].w = w;
    state[which].h = h;

    if (which === 'hide') {
      state.hide.orig = ctx.getImageData(0, 0, w, h);
    }
  }

  // ---------- UI helpers ----------
  function setStatus(el, msg, kind) {
    if (!el) return;
    el.textContent = msg;
    el.className = 'status' + (kind ? ' status-' + kind : '');
  }

  function engineLabel() {
    return cryptoMode === 'native' ? 'WebCrypto' : 'pure-JS offline';
  }

  function updateEngineBadge() {
    var b = $('engine-badge');
    if (b) b.textContent = 'v3 · ' + engineLabel();
  }

  function updateHideCapacity() {
    var capEl = $('hide-capacity');
    if (!capEl) return;
    if (!state.hide.loaded) {
      capEl.textContent = 'Select an image to see capacity.';
      capEl.classList.remove('is-over');
      return;
    }
    var cap = capacityBytes(state.hide.w, state.hide.h);
    var msg = $('hide-message').value || '';
    var need = cipherBytesForMessage(msg);
    var dual = need * 2 <= cap;
    capEl.textContent =
      'Image capacity: ' + fmtBytes(cap) + ' of ciphertext · message needs ' + fmtBytes(need) +
      (dual ? ' · dual copy' : ' · single copy');
    capEl.classList.toggle('is-over', need > cap);
  }

  function updateStrength() {
    var pass = $('hide-pass').value || '';
    var s = passwordStrength(pass);
    var fill = document.querySelector('#hide-strength .strength-fill');
    var text = document.querySelector('#hide-strength .strength-text');
    if (fill) fill.setAttribute('data-level', String(s.level));
    if (text) text.textContent = pass ? (s.label + ' — ' + pass.length + ' characters') : 'Enter a passphrase';
  }

  async function applyImageToPanel(file, which) {
    try {
      await loadImageIntoState(file, which);
      if (which === 'hide') {
        updateHideCapacity();
        setStatus($('hide-status'), 'Image loaded (' + engineLabel() + ' ready).', 'ok');
      } else {
        $('extract-result').hidden = true;
        setStatus($('extract-status'), 'Image loaded (' + engineLabel() + ' ready).', 'ok');
      }
      toast('Image loaded.', 'ok');
    } catch (err) {
      var msg = (err && err.message) ? err.message : 'Image could not be loaded.';
      if (which === 'hide') setStatus($('hide-status'), msg, 'error');
      else setStatus($('extract-status'), msg, 'error');
      toast(msg, 'error');
    }
  }

  // ---------- Tabs ----------
  document.querySelectorAll('.tab').forEach(function (btn) {
    btn.addEventListener('click', function () {
      document.querySelectorAll('.tab').forEach(function (b) {
        b.classList.toggle('is-active', b === btn);
        b.setAttribute('aria-selected', b === btn ? 'true' : 'false');
      });
      var hidePanel = $('panel-hide');
      var extractPanel = $('panel-extract');
      if (btn.dataset.tab === 'hide') {
        hidePanel.hidden = false;
        hidePanel.classList.add('is-active');
        extractPanel.hidden = true;
        extractPanel.classList.remove('is-active');
      } else {
        extractPanel.hidden = false;
        extractPanel.classList.add('is-active');
        hidePanel.hidden = true;
        hidePanel.classList.remove('is-active');
      }
    });
  });

  // ---------- File inputs ----------
  $('hide-file').addEventListener('change', function (e) {
    var f = e.target.files && e.target.files[0];
    if (!f) return;
    applyImageToPanel(f, 'hide');
    e.target.value = '';
  });

  $('extract-file').addEventListener('change', function (e) {
    var f = e.target.files && e.target.files[0];
    if (!f) return;
    applyImageToPanel(f, 'extract');
    e.target.value = '';
  });

  // ---------- Paste ----------
  async function pasteFromClipboard(which) {
    if (navigator.clipboard && navigator.clipboard.read) {
      try {
        var items = await navigator.clipboard.read();
        for (var i = 0; i < items.length; i++) {
          var item = items[i];
          var imgType = null;
          for (var j = 0; j < item.types.length; j++) {
            if (item.types[j].indexOf('image/') === 0) { imgType = item.types[j]; break; }
          }
          if (imgType) {
            var blob = await item.getType(imgType);
            await applyImageToPanel(blob, which);
            return;
          }
        }
        toast('No image found in clipboard.', 'error');
        return;
      } catch (err) {
        // fall through
      }
    }
    toast('Press Ctrl+V (or Cmd+V) on the page to paste a screenshot.', 'info');
  }

  $('btn-paste-hide').addEventListener('click', function () { pasteFromClipboard('hide'); });
  $('btn-paste-extract').addEventListener('click', function () { pasteFromClipboard('extract'); });

  document.addEventListener('paste', function (e) {
    var cd = e.clipboardData;
    if (!cd) return;
    var imageBlob = null;
    if (cd.items) {
      for (var i = 0; i < cd.items.length; i++) {
        var it = cd.items[i];
        if (it.type && it.type.indexOf('image/') === 0) {
          imageBlob = it.getAsFile();
          break;
        }
      }
    }
    if (!imageBlob && cd.files) {
      for (var j = 0; j < cd.files.length; j++) {
        if (cd.files[j].type && cd.files[j].type.indexOf('image/') === 0) {
          imageBlob = cd.files[j];
          break;
        }
      }
    }
    if (!imageBlob) return;
    e.preventDefault();
    var which = $('panel-hide').classList.contains('is-active') ? 'hide' : 'extract';
    applyImageToPanel(imageBlob, which);
  });

  // ---------- Global drag & drop ----------
  window.addEventListener('dragover', function (e) { e.preventDefault(); });
  window.addEventListener('drop', function (e) { e.preventDefault(); });

  document.querySelectorAll('.card').forEach(function (card) {
    card.addEventListener('dragover', function (e) {
      e.preventDefault();
      card.classList.add('is-dragover');
    });
    card.addEventListener('dragleave', function () {
      card.classList.remove('is-dragover');
    });
    card.addEventListener('drop', function (e) {
      e.preventDefault();
      card.classList.remove('is-dragover');
      var files = e.dataTransfer && e.dataTransfer.files;
      if (!files || !files.length) return;
      var which = card.closest('.panel').id.indexOf('hide') !== -1 ? 'hide' : 'extract';
      applyImageToPanel(files[0], which);
    });
  });

  $('hide-message').addEventListener('input', updateHideCapacity);
  $('hide-pass').addEventListener('input', updateStrength);

  // ---------- Embed ----------
  $('btn-embed').addEventListener('click', async function () {
    var statusEl = $('hide-status');
    if (!state.hide.loaded || !state.hide.orig) {
      setStatus(statusEl, 'Choose an image first.', 'error');
      return;
    }
    var message = $('hide-message').value || '';
    var pass = $('hide-pass').value || '';
    if (!message.trim()) { setStatus(statusEl, 'Message cannot be empty.', 'error'); return; }
    if (pass.length < MIN_PASS_LEN) {
      setStatus(statusEl, 'Passphrase must be at least ' + MIN_PASS_LEN + ' characters.', 'error');
      return;
    }

    var cap = capacityBytes(state.hide.w, state.hide.h);
    var need = cipherBytesForMessage(message);
    if (need > cap) { setStatus(statusEl, 'Message is too large for this image.', 'error'); return; }

    try {
      setStatus(statusEl, 'Encrypting and embedding (' + engineLabel() + ')…');
      await new Promise(function (r) { setTimeout(r, 30); });

      var enc = await encryptMessage(message, pass, function (pct) {
        setStatus(statusEl, 'Deriving key (' + engineLabel() + ')… ' + pct + '%');
      });
      var payload = packPayload(enc.iterations, enc.salt, enc.iv, enc.cipher);

      var canvas = $('hide-preview');
      var ctx = canvas.getContext('2d', { willReadFrequently: true });
      var copy = new ImageData(
        new Uint8ClampedArray(state.hide.orig.data),
        state.hide.w,
        state.hide.h
      );

      var dual = embedWithRedundancy(copy, payload);
      ctx.putImageData(copy, 0, 0);

      // Verify payload survives on canvas
      var verifyData = ctx.getImageData(0, 0, state.hide.w, state.hide.h);
      var verified = findPayload(verifyData);
      if (!verified) throw new Error('Embedding failed verification — please retry.');

      var baseName = sanitizeName(state.hide.file && state.hide.file.name);

      await new Promise(function (resolve) {
        canvas.toBlob(function (blob) {
          if (!blob) {
            setStatus(statusEl, 'Could not export PNG.', 'error');
            resolve();
            return;
          }
          var url = URL.createObjectURL(blob);
          var a = document.createElement('a');
          a.href = url;
          a.download = 'stego-' + baseName + '.png';
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(function () { URL.revokeObjectURL(url); }, 2000);

          var copyNote = dual ? ' (dual copy)' : '';
          setStatus(statusEl, 'Done. Exported lossless PNG with ' + fmtBytes(payload.length) + ' payload' + copyNote + '.', 'ok');
          toast('Stego PNG exported.', 'ok');

          if ($('hide-autoclear').checked) {
            $('hide-message').value = '';
            $('hide-pass').value = '';
            updateStrength();
            updateHideCapacity();
            setTimeout(function () {
              setStatus(statusEl, 'Sensitive fields cleared.', 'ok');
            }, 2600);
          }
          resolve();
        }, 'image/png');
      });
    } catch (err) {
      setStatus(statusEl, (err && err.message) ? err.message : 'Embedding failed.', 'error');
    }
  });

  // ---------- Verify ----------
  $('btn-verify').addEventListener('click', function () {
    var statusEl = $('extract-status');
    if (!state.extract.loaded) { setStatus(statusEl, 'Choose a stego image first.', 'error'); return; }
    try {
      var canvas = $('extract-preview');
      var ctx = canvas.getContext('2d', { willReadFrequently: true });
      var imgData = ctx.getImageData(0, 0, state.extract.w, state.extract.h);
      var found = findPayload(imgData);
      if (found) {
        var total = found.header.cipherLen + HEADER_BYTES;
        setStatus(
          statusEl,
          '✓ Valid StegoVault payload detected (' + fmtBytes(total) + ', ' +
          found.header.iterations.toLocaleString() + ' PBKDF2 iterations, copy at offset ' +
          found.offset + '). Ready to decrypt.',
          'ok'
        );
      } else {
        setStatus(
          statusEl,
          '✗ No StegoVault payload found. Either this is not a stego image, or its LSB data was destroyed by WhatsApp/Telegram photo compression, a screenshot, or social-media re-encoding. Send the PNG as a document/ZIP instead.',
          'error'
        );
      }
    } catch (err) {
      setStatus(statusEl, (err && err.message) ? err.message : 'Verification failed.', 'error');
    }
  });

  // ---------- Extract ----------
  $('btn-extract').addEventListener('click', async function () {
    var statusEl = $('extract-status');
    var resultWrap = $('extract-result');
    if (!state.extract.loaded) { setStatus(statusEl, 'Choose a stego image first.', 'error'); return; }
    var pass = $('extract-pass').value || '';
    if (pass.length < MIN_PASS_LEN) {
      setStatus(statusEl, 'Enter the passphrase (' + MIN_PASS_LEN + '+ characters).', 'error');
      return;
    }

    try {
      var canvas = $('extract-preview');
      var ctx = canvas.getContext('2d', { willReadFrequently: true });
      var imgData = ctx.getImageData(0, 0, state.extract.w, state.extract.h);

      var found = findPayload(imgData);
      if (!found) {
        throw new Error(
          'No StegoVault payload found. If this image was sent through WhatsApp/Telegram as a photo or saved from social media, recompression destroyed the LSB data. Send the PNG as a document/file (or inside a ZIP) instead.'
        );
      }

      var bytes = found.bytes;
      var header = found.header;
      var cipher = bytes.slice(HEADER_BYTES, HEADER_BYTES + header.cipherLen);

      setStatus(statusEl, 'Decrypting (' + engineLabel() + ')…');
      await new Promise(function (r) { setTimeout(r, 30); });

      var plain = await decryptMessage(header.salt, header.iv, cipher, pass, header.iterations, function (pct) {
        setStatus(statusEl, 'Deriving key (' + engineLabel() + ')… ' + pct + '%');
      });

      $('extract-text').textContent = plain;
      resultWrap.hidden = false;
      setStatus(statusEl, 'Message recovered' + (found.offset ? ' (from backup copy)' : '') + '.', 'ok');
      toast('Message recovered.', 'ok');

      if ($('extract-autoclear').checked) {
        $('extract-pass').value = '';
      }
    } catch (err) {
      resultWrap.hidden = true;
      var msg;
      if (err && err.name === 'OperationError') {
        msg = 'Decryption failed. Wrong passphrase, or the image was edited/recompressed after hiding (invalidating the GCM tag).';
      } else {
        msg = (err && err.message) ? err.message : 'Extraction failed.';
      }
      setStatus(statusEl, msg, 'error');
    }
  });

  // ---------- Copy ----------
  $('btn-copy').addEventListener('click', async function () {
    var text = $('extract-text').textContent || '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      toast('Copied to clipboard.', 'ok');
    } catch (e) {
      toast('Copy failed. Select and copy manually.', 'error');
    }
  });

  // ---------- 3D tilt & parallax ----------
  document.querySelectorAll('.card').forEach(function (card) {
    card.addEventListener('pointermove', function (e) {
      if (reduceMotion.matches) return;
      var r = card.getBoundingClientRect();
      var px = (e.clientX - r.left) / r.width - 0.5;
      var py = (e.clientY - r.top) / r.height - 0.5;
      var rx = (-py * 6).toFixed(2);
      var ry = (px * 6).toFixed(2);
      card.style.transform = 'perspective(900px) rotateX(' + rx + 'deg) rotateY(' + ry + 'deg)';
    });
    card.addEventListener('pointerleave', function () {
      card.style.transform = '';
    });
  });

  var ambient = document.querySelector('.ambient');
  if (ambient) {
    window.addEventListener('pointermove', function (e) {
      if (reduceMotion.matches) return;
      var x = e.clientX / window.innerWidth - 0.5;
      var y = e.clientY / window.innerHeight - 0.5;
      ambient.style.transform =
        'translate3d(' + (-x * 14).toFixed(1) + 'px, ' + (-y * 14).toFixed(1) + 'px, 0)';
    }, { passive: true });
  }

  // init
  updateHideCapacity();
  updateStrength();
  updateEngineBadge();
  console.info('StegoVault v3.1 ready — crypto mode:', cryptoMode);
})();