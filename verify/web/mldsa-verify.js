/* 7TYPX: independent ML-DSA signature VERIFICATION (FIPS 204, Algorithms 3 and 8), plain JavaScript, no dependencies.
 *
 * Verification only: no secret keys are ever handled here, so key-recovery side channels do not apply.
 * Written from the FIPS 204 text (August 2024). Tested against pyca/cryptography signatures (valid and tampered)
 * and against NIST ACVP sigVer vectors: tests/test_mldsa_js.py.
 * Supports ML-DSA-44, ML-DSA-65, ML-DSA-87, "pure" mode with a context string (ctx, up to 255 bytes).
 *
 * API: MLDSA.verify(paramName, publicKey, message, signature, context) -> boolean
 *      MLDSA.shake128 / MLDSA.shake256 (bytes, outLen) -> Uint8Array  (exported for testing)
 */
(function (root) {
  "use strict";

  // ---------------------------------------------------------------- Keccak-f[1600] on 32-bit halves
  const RC = [
    "0000000000000001", "0000000000008082", "800000000000808a", "8000000080008000", "000000000000808b",
    "0000000080000001", "8000000080008081", "8000000000008009", "000000000000008a", "0000000000000088",
    "0000000080008009", "000000008000000a", "000000008000808b", "800000000000008b", "8000000000008089",
    "8000000000008003", "8000000000008002", "8000000000000080", "000000000000800a", "800000008000000a",
    "8000000080008081", "8000000000008080", "0000000080000001", "8000000080008008"];
  const RC_HI = RC.map(h => parseInt(h.slice(0, 8), 16) | 0), RC_LO = RC.map(h => parseInt(h.slice(8), 16) | 0);
  // rotation offsets, lane index x + 5y
  const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

  function keccakF(s) {                      // s: Uint32Array(50), lane i = (lo s[2i], hi s[2i+1])
    const C = new Int32Array(10), B = new Int32Array(50);
    for (let round = 0; round < 24; round++) {
      for (let x = 0; x < 5; x++) {          // theta
        C[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
        C[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
      }
      for (let x = 0; x < 5; x++) {
        const p = (x + 4) % 5, n = (x + 1) % 5;
        const nlo = C[2 * n], nhi = C[2 * n + 1];
        const dlo = C[2 * p] ^ ((nlo << 1) | (nhi >>> 31)), dhi = C[2 * p + 1] ^ ((nhi << 1) | (nlo >>> 31));
        for (let y = 0; y < 25; y += 5) { s[2 * (x + y)] ^= dlo; s[2 * (x + y) + 1] ^= dhi; }
      }
      for (let x = 0; x < 5; x++) {          // rho + pi: B[y, 2x+3y] = rot(A[x,y])
        for (let y = 0; y < 5; y++) {
          const i = x + 5 * y, r = ROT[i], lo = s[2 * i], hi = s[2 * i + 1];
          let rlo, rhi;
          if (r === 0) { rlo = lo; rhi = hi; }
          else if (r < 32) { rlo = (lo << r) | (hi >>> (32 - r)); rhi = (hi << r) | (lo >>> (32 - r)); }
          else if (r === 32) { rlo = hi; rhi = lo; }
          else { const m = r - 32; rlo = (hi << m) | (lo >>> (32 - m)); rhi = (lo << m) | (hi >>> (32 - m)); }
          const j = y + 5 * ((2 * x + 3 * y) % 5);
          B[2 * j] = rlo; B[2 * j + 1] = rhi;
        }
      }
      for (let y = 0; y < 25; y += 5) {      // chi
        for (let x = 0; x < 5; x++) {
          const a = 2 * (x + y), b = 2 * ((x + 1) % 5 + y), c = 2 * ((x + 2) % 5 + y);
          s[a] = B[a] ^ (~B[b] & B[c]); s[a + 1] = B[a + 1] ^ (~B[b + 1] & B[c + 1]);
        }
      }
      s[0] ^= RC_LO[round]; s[1] ^= RC_HI[round];  // iota
    }
  }

  function xof(rate, data) {                 // SHAKE: domain bits 0x1F, pad10*1
    const s = new Uint32Array(50), st = new Uint8Array(s.buffer);
    let off = 0;
    for (; data.length - off >= rate; off += rate) {
      for (let i = 0; i < rate; i++) st[i] ^= data[off + i];
      keccakF(s);
    }
    const rest = data.length - off;
    for (let i = 0; i < rest; i++) st[i] ^= data[off + i];
    st[rest] ^= 0x1f; st[rate - 1] ^= 0x80;
    keccakF(s);
    let pos = 0;
    return function read(n) {                // squeeze n more bytes
      const out = new Uint8Array(n);
      for (let i = 0; i < n; i++) {
        if (pos === rate) { keccakF(s); pos = 0; }
        out[i] = st[pos++];
      }
      return out;
    };
  }
  if (new Uint8Array(new Uint32Array([1]).buffer)[0] !== 1) throw new Error("little-endian platform required");
  const shake128 = (d, n) => xof(168, d)(n), shake256 = (d, n) => xof(136, d)(n);

  // ---------------------------------------------------------------- ML-DSA arithmetic
  const Q = 8380417, N = 256, D = 13;
  const PARAMS = {
    "ml-dsa-44": { k: 4, l: 4, tau: 39, beta: 78, g1: 1 << 17, g2: (Q - 1) / 88, omega: 80, lambda: 128 },
    "ml-dsa-65": { k: 6, l: 5, tau: 49, beta: 196, g1: 1 << 19, g2: (Q - 1) / 32, omega: 55, lambda: 192 },
    "ml-dsa-87": { k: 8, l: 7, tau: 60, beta: 120, g1: 1 << 19, g2: (Q - 1) / 32, omega: 75, lambda: 256 },
  };
  const mod = x => { const r = x % Q; return r < 0 ? r + Q : r; };
  const mul = (a, b) => (a * b) % Q;         // a, b in [0, Q): product < 2^46, exact in doubles
  const bitlen = x => { let n = 0; while (x > 0) { n++; x = Math.floor(x / 2); } return n; };
  const brv8 = k => { let r = 0; for (let i = 0; i < 8; i++) r |= ((k >> i) & 1) << (7 - i); return r; };
  const ZETAS = (() => {
    const pw = [1]; for (let i = 1; i < 256; i++) pw.push(mul(pw[i - 1], 1753));
    return Array.from({ length: 256 }, (_, k) => pw[brv8(k)]);
  })();

  function ntt(w) {                          // FIPS 204 Algorithm 41
    let m = 0;
    for (let len = 128; len >= 1; len >>= 1)
      for (let start = 0; start < N; start += 2 * len) {
        const z = ZETAS[++m];
        for (let j = start; j < start + len; j++) {
          const t = mul(z, w[j + len]);
          w[j + len] = mod(w[j] - t); w[j] = mod(w[j] + t);
        }
      }
    return w;
  }
  function invNtt(w) {                       // FIPS 204 Algorithm 42
    let m = 256;
    for (let len = 1; len < N; len <<= 1)
      for (let start = 0; start < N; start += 2 * len) {
        const z = Q - ZETAS[--m];
        for (let j = start; j < start + len; j++) {
          const t = w[j];
          w[j] = mod(t + w[j + len]); w[j + len] = mul(z, mod(t - w[j + len]));
        }
      }
    for (let j = 0; j < N; j++) w[j] = mul(w[j], 8347681);
    return w;
  }

  function unpack(bytes, off, bits, count) { // SimpleBitUnpack: little-endian bit stream
    const out = new Array(count);
    let acc = 0, have = 0, p = off;
    for (let i = 0; i < count; i++) {
      while (have < bits) { acc += bytes[p++] * 2 ** have; have += 8; }
      out[i] = acc % 2 ** bits; acc = Math.floor(acc / 2 ** bits); have -= bits;
    }
    return out;
  }

  function rejNttPoly(seed) {                // Algorithm 30 + 14
    const rd = xof(168, seed), a = new Array(N);
    for (let j = 0; j < N;) {
      const b = rd(3), z = ((b[2] & 127) << 16) | (b[1] << 8) | b[0];
      if (z < Q) a[j++] = z;
    }
    return a;
  }

  function sampleInBall(ct, tau) {           // Algorithm 29 (rho = the whole commitment hash c~)
    const rd = xof(136, ct), s = rd(8), c = new Array(N).fill(0);
    for (let i = N - tau; i < N; i++) {
      let j; do { j = rd(1)[0]; } while (j > i);
      const h = (s[(i + tau - N) >> 3] >> ((i + tau - N) & 7)) & 1;
      c[i] = c[j]; c[j] = h ? Q - 1 : 1;
    }
    return c;
  }

  function hintUnpack(y, off, k, omega) {    // Algorithm 21; null if malformed
    const h = Array.from({ length: k }, () => new Array(N).fill(0));
    let index = 0;
    for (let i = 0; i < k; i++) {
      const end = y[off + omega + i];
      if (end < index || end > omega) return null;
      const first = index;
      while (index < end) {
        if (index > first && y[off + index - 1] >= y[off + index]) return null;
        h[i][y[off + index]] = 1; index++;
      }
    }
    for (let i = index; i < omega; i++) if (y[off + i] !== 0) return null;
    return h;
  }

  function useHint(hint, r, g2) {            // Algorithms 36 + 40
    const m = (Q - 1) / (2 * g2), rp = mod(r);
    let r0 = rp % (2 * g2); if (r0 > g2) r0 -= 2 * g2;
    let r1;
    if (rp - r0 === Q - 1) { r1 = 0; r0 -= 1; } else r1 = (rp - r0) / (2 * g2);
    if (!hint) return r1;
    return r0 > 0 ? (r1 + 1) % m : (r1 - 1 + m) % m;
  }

  function concat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }

  // Verify_internal (Algorithm 8). getMu(pk) returns the 64-byte message representative mu.
  function core(name, pk, sig, getMu) {
    const P = PARAMS[name];
    if (!P) throw new Error("unknown parameter set " + name);
    const { k, l, tau, beta, g1, g2, omega, lambda } = P;
    const zbits = bitlen(2 * g1 - 1), cl = lambda / 4, w1bits = bitlen((Q - 1) / (2 * g2) - 1);
    if (pk.length !== 32 + 320 * k || sig.length !== cl + 32 * zbits * l + omega + k) return false;
    // pkDecode (Algorithm 23)
    const rho = pk.subarray(0, 32);
    const t1 = []; for (let i = 0; i < k; i++) t1.push(unpack(pk, 32 + 320 * i, 10, N));
    // sigDecode (Algorithm 27)
    const ct = sig.subarray(0, cl), z = [];
    for (let i = 0; i < l; i++) z.push(unpack(sig, cl + 32 * zbits * i, zbits, N).map(v => g1 - v));
    const h = hintUnpack(sig, cl + 32 * zbits * l, k, omega);
    if (!h) return false;
    for (const zi of z) for (const v of zi) if (Math.abs(v) >= g1 - beta) return false;   // ||z||inf < g1 - beta
    const mu = getMu(pk);
    const c = ntt(sampleInBall(ct, tau));
    const zh = z.map(zi => ntt(zi.map(mod)));
    const w1 = [];
    for (let i = 0; i < k; i++) {
      const acc = new Array(N).fill(0);
      for (let j = 0; j < l; j++) {
        const a = rejNttPoly(concat(rho, new Uint8Array([j, i])));
        for (let n = 0; n < N; n++) acc[n] = mod(acc[n] + mul(a[n], zh[j][n]));
      }
      const t = ntt(t1[i].map(v => mul(v, 1 << D)));
      for (let n = 0; n < N; n++) acc[n] = mod(acc[n] - mul(c[n], t[n]));
      invNtt(acc);
      w1.push(acc.map((v, n) => useHint(h[i][n], v, g2)));
    }
    // w1Encode (Algorithm 28): SimpleBitPack, little-endian bit stream
    const enc = new Uint8Array(32 * w1bits * k);
    let acc = 0, have = 0, p = 0;
    for (const poly of w1) for (const v of poly) {
      acc |= v << have; have += w1bits;
      while (have >= 8) { enc[p++] = acc & 255; acc >>>= 8; have -= 8; }
    }
    const ct2 = shake256(concat(mu, enc), cl);
    let diff = 0; for (let i = 0; i < cl; i++) diff |= ct[i] ^ ct2[i];
    return diff === 0;
  }

  // Pure ML-DSA.Verify (Algorithm 3): M' = 0 || |ctx| || ctx || M; mu = H(H(pk, 64) || M', 64)
  function verify(name, pk, msg, sig, ctx) {
    ctx = ctx || new Uint8Array(0);
    if (ctx.length > 255) return false;
    return core(name, pk, sig, p => shake256(concat(shake256(p, 64), new Uint8Array([0, ctx.length]), ctx, msg), 64));
  }
  // Test entry points (NIST ACVP "internal" groups): M' given directly, or mu given directly
  const verifyInternal = (name, pk, mPrime, sig) => core(name, pk, sig, p => shake256(concat(shake256(p, 64), mPrime), 64));
  const verifyMu = (name, pk, mu, sig) => mu.length === 64 && core(name, pk, sig, () => mu);

  const api = { verify, verifyInternal, verifyMu, shake128, shake256, PARAMS: Object.keys(PARAMS) };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.MLDSA = api;
})(typeof self !== "undefined" ? self : this);
