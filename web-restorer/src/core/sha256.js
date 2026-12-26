/**
 * Pure JavaScript synchronous/streaming SHA-256 (FIPS 180-4).
 * Self-contained implementation without Web Crypto SubtleCrypto or Node crypto dependencies,
 * guaranteeing 100% deterministic offline operation in non-secure `file://` browser contexts.
 */

import { bytesToHex } from "./constants.js";

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_INIT = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

/**
 * Compress a single 64-byte block starting at `offset` in `data` into `state`.
 * @param {Uint32Array} state
 * @param {Uint32Array} w
 * @param {Uint8Array} data
 * @param {number} offset
 */
function compressBlock(state, w, data, offset) {
  for (let i = 0; i < 16; i += 1) {
    const j = offset + i * 4;
    w[i] =
      ((data[j] << 24) |
        (data[j + 1] << 16) |
        (data[j + 2] << 8) |
        data[j + 3]) >>> 0;
  }

  for (let i = 16; i < 64; i += 1) {
    const w15 = w[i - 15];
    const w2 = w[i - 2];
    const s0 =
      (((w15 >>> 7) | (w15 << 25)) ^
        ((w15 >>> 18) | (w15 << 14)) ^
        (w15 >>> 3)) >>> 0;
    const s1 =
      (((w2 >>> 17) | (w2 << 15)) ^
        ((w2 >>> 19) | (w2 << 13)) ^
        (w2 >>> 10)) >>> 0;
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
  }

  let a = state[0];
  let b = state[1];
  let c = state[2];
  let d = state[3];
  let e = state[4];
  let f = state[5];
  let g = state[6];
  let h = state[7];

  for (let i = 0; i < 64; i += 1) {
    const S1 =
      (((e >>> 6) | (e << 26)) ^
        ((e >>> 11) | (e << 21)) ^
        ((e >>> 25) | (e << 7))) >>> 0;
    const ch = ((e & f) ^ (~e & g)) >>> 0;
    const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
    const S0 =
      (((a >>> 2) | (a << 30)) ^
        ((a >>> 13) | (a << 19)) ^
        ((a >>> 22) | (a << 10))) >>> 0;
    const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
    const temp2 = (S0 + maj) >>> 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  state[0] = (state[0] + a) >>> 0;
  state[1] = (state[1] + b) >>> 0;
  state[2] = (state[2] + c) >>> 0;
  state[3] = (state[3] + d) >>> 0;
  state[4] = (state[4] + e) >>> 0;
  state[5] = (state[5] + f) >>> 0;
  state[6] = (state[6] + g) >>> 0;
  state[7] = (state[7] + h) >>> 0;
}

/**
 * Coerce supported binary inputs to a Uint8Array view without copying.
 * @param {Uint8Array | ArrayBuffer | ArrayBufferView} input
 * @returns {Uint8Array}
 */
function toUint8Array(input) {
  if (input instanceof Uint8Array) {
    return input;
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  throw new TypeError("Sha256.update expects a Uint8Array, ArrayBuffer, or ArrayBufferView");
}

export class Sha256 {
  constructor() {
    this._state = new Uint32Array(8);
    this._w = new Uint32Array(64);
    this._buffer = new Uint8Array(64);
    this._bufferLength = 0;
    this._totalBytes = 0n;
    this.reset();
  }

  /**
   * Reset the hash state to initial SHA-256 IV.
   * @returns {Sha256}
   */
  reset() {
    this._state.set(SHA256_INIT);
    this._buffer.fill(0);
    this._bufferLength = 0;
    this._totalBytes = 0n;
    return this;
  }

  /**
   * Stream bytes into the SHA-256 state.
   * Supports arbitrarily large streams (>4 GiB) via 64-bit BigInt byte tracking.
   * @param {Uint8Array | ArrayBuffer | ArrayBufferView} input
   * @returns {Sha256}
   */
  update(input) {
    const bytes = toUint8Array(input);
    const len = bytes.byteLength;
    if (len === 0) {
      return this;
    }

    this._totalBytes += BigInt(len);
    let offset = 0;

    if (this._bufferLength > 0) {
      const needed = 64 - this._bufferLength;
      if (len < needed) {
        this._buffer.set(bytes, this._bufferLength);
        this._bufferLength += len;
        return this;
      }
      this._buffer.set(bytes.subarray(0, needed), this._bufferLength);
      compressBlock(this._state, this._w, this._buffer, 0);
      this._bufferLength = 0;
      offset = needed;
    }

    while (offset + 64 <= len) {
      compressBlock(this._state, this._w, bytes, offset);
      offset += 64;
    }

    if (offset < len) {
      this._buffer.set(bytes.subarray(offset), 0);
      this._bufferLength = len - offset;
    }

    return this;
  }

  /**
   * Compute the 32-byte digest without mutating the running streaming state,
   * so calling digest()/digestHex() repeatedly is idempotent and safe.
   * @returns {Uint8Array}
   */
  digest() {
    const state = new Uint32Array(this._state);
    const w = new Uint32Array(64);
    const pad = new Uint8Array(64);
    if (this._bufferLength > 0) {
      pad.set(this._buffer.subarray(0, this._bufferLength), 0);
    }

    let pos = this._bufferLength;
    pad[pos] = 0x80;
    pos += 1;

    if (pos > 56) {
      pad.fill(0, pos, 64);
      compressBlock(state, w, pad, 0);
      pad.fill(0);
    } else {
      pad.fill(0, pos, 56);
    }

    const totalBits = this._totalBytes * 8n;
    const highBits = Number((totalBits >> 32n) & 0xffffffffn);
    const lowBits = Number(totalBits & 0xffffffffn);

    pad[56] = (highBits >>> 24) & 0xff;
    pad[57] = (highBits >>> 16) & 0xff;
    pad[58] = (highBits >>> 8) & 0xff;
    pad[59] = highBits & 0xff;
    pad[60] = (lowBits >>> 24) & 0xff;
    pad[61] = (lowBits >>> 16) & 0xff;
    pad[62] = (lowBits >>> 8) & 0xff;
    pad[63] = lowBits & 0xff;

    compressBlock(state, w, pad, 0);

    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i += 1) {
      const word = state[i];
      out[i * 4] = (word >>> 24) & 0xff;
      out[i * 4 + 1] = (word >>> 16) & 0xff;
      out[i * 4 + 2] = (word >>> 8) & 0xff;
      out[i * 4 + 3] = word & 0xff;
    }
    return out;
  }

  /**
   * Compute the lowercase 64-character hex SHA-256 digest.
   * @returns {string}
   */
  digestHex() {
    return bytesToHex(this.digest());
  }
}

/**
 * Create a new streaming SHA-256 instance.
 * @returns {Sha256}
 */
export function createSha256() {
  return new Sha256();
}

/**
 * Compute SHA-256 digest bytes for a single buffer.
 * @param {Uint8Array | ArrayBuffer | ArrayBufferView} input
 * @returns {Uint8Array}
 */
export function sha256Bytes(input) {
  return new Sha256().update(input).digest();
}

/**
 * Compute lowercase hex SHA-256 digest for a single buffer.
 * @param {Uint8Array | ArrayBuffer | ArrayBufferView} input
 * @returns {string}
 */
export function sha256Hex(input) {
  return new Sha256().update(input).digestHex();
}
