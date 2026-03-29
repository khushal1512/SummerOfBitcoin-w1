'use strict';

/**
 * BufferReader — Bounds-checked sequential binary reader for Bitcoin data.
 * Every read operation is validated to prevent buffer overruns.
 */
class BufferReader {
  constructor(buffer) {
    if (!Buffer.isBuffer(buffer)) {
      throw new Error('BufferReader requires a Buffer instance');
    }
    this.buffer = buffer;
    this.offset = 0;
  }

  /** Remaining unread bytes */
  get remaining() {
    return this.buffer.length - this.offset;
  }

  /** Check if there are more bytes to read */
  hasMore() {
    return this.offset < this.buffer.length;
  }

  /** Throw if we cannot read n bytes */
  _checkBounds(n) {
    if (this.offset + n > this.buffer.length) {
      throw new Error(
        `Buffer overrun: tried to read ${n} bytes at offset ${this.offset}, ` +
        `but buffer length is ${this.buffer.length} (remaining: ${this.remaining})`
      );
    }
  }

  /** Throw if there are unread trailing bytes */
  assertEmpty() {
    if (this.remaining > 0) {
      throw new Error(
        `Expected end of buffer but ${this.remaining} bytes remain at offset ${this.offset}`
      );
    }
  }

  /** Read n raw bytes as a new Buffer */
  readSlice(n) {
    this._checkBounds(n);
    const slice = this.buffer.slice(this.offset, this.offset + n);
    this.offset += n;
    return slice;
  }

  /** Read 1 byte unsigned */
  readUInt8() {
    this._checkBounds(1);
    const val = this.buffer[this.offset];
    this.offset += 1;
    return val;
  }

  /** Read 2 bytes LE unsigned */
  readUInt16LE() {
    this._checkBounds(2);
    const val = this.buffer.readUInt16LE(this.offset);
    this.offset += 2;
    return val;
  }

  /** Read 4 bytes LE unsigned */
  readUInt32LE() {
    this._checkBounds(4);
    const val = this.buffer.readUInt32LE(this.offset);
    this.offset += 4;
    return val;
  }

  /** Read 4 bytes LE signed */
  readInt32LE() {
    this._checkBounds(4);
    const val = this.buffer.readInt32LE(this.offset);
    this.offset += 4;
    return val;
  }

  /** Read 8 bytes LE as Number (safe for values up to 2^53-1) */
  readUInt64LE() {
    this._checkBounds(8);
    const lo = this.buffer.readUInt32LE(this.offset);
    const hi = this.buffer.readUInt32LE(this.offset + 4);
    this.offset += 8;
    const val = hi * 0x100000000 + lo;
    if (!Number.isSafeInteger(val)) {
      throw new Error(`UInt64 value ${val} exceeds Number.MAX_SAFE_INTEGER`);
    }
    return val;
  }

  /**
   * Read a Bitcoin compact-size varint.
   * 0x00-0xfc: 1 byte
   * 0xfd: 2 bytes LE
   * 0xfe: 4 bytes LE
   * 0xff: 8 bytes LE
   */
  readVarInt() {
    const first = this.readUInt8();
    if (first < 0xfd) return first;
    if (first === 0xfd) return this.readUInt16LE();
    if (first === 0xfe) return this.readUInt32LE();
    // 0xff
    return this.readUInt64LE();
  }

  /**
   * Read a Bitcoin Core custom varint (used in undo/UTXO data).
   * Different from compact-size: uses MSB continuation bit.
   * Each byte: bits 0-6 = data, bit 7 = "more bytes follow"
   */
  readBitcoinVarInt() {
    let n = 0;
    while (true) {
      const b = this.readUInt8();
      // Use multiplication instead of bitwise shift to avoid 32-bit overflow
      n = n * 128 + (b & 0x7f);
      if ((b & 0x80) === 0) {
        return n;
      }
      n += 1; // offset for continuation
    }
  }

  /** Read n bytes and return as hex string */
  readHex(n) {
    return this.readSlice(n).toString('hex');
  }

  /** Read 32 bytes and return reversed hex (for txid/block hash display) */
  readHash256() {
    const hash = this.readSlice(32);
    return Buffer.from(hash).reverse().toString('hex');
  }

  /** Peek at the next byte without advancing */
  peekUInt8() {
    this._checkBounds(1);
    return this.buffer[this.offset];
  }

  /** Save and restore cursor position */
  save() {
    return this.offset;
  }

  restore(pos) {
    this.offset = pos;
  }
}

module.exports = { BufferReader };
