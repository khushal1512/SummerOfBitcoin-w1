'use strict';

/**
 * undo-parser.js — Bitcoin Core undo data (rev*.dat) parser.
 * Handles custom varint, amount decompression, and script decompression
 * including secp256k1 Y-coordinate recovery for nSize 4/5.
 *
 * Rev file format per block:
 *   magic (4 bytes) + size (4 bytes) + CBlockUndo data + hash (32 bytes)
 *
 * CBlockUndo:
 *   compact_size(numTxUndo)          — number of non-coinbase transactions
 *   for each CTxUndo:
 *     compact_size(numPrevouts)      — number of inputs for this tx
 *     for each prevout (Coin):
 *       bitcoin_varint(nCode)        — height*2 + isCoinbase
 *       bitcoin_varint(amount)       — compressed amount
 *       bitcoin_varint(nSize)        — script compression type
 *       script data                  — varies based on nSize
 */

const { BufferReader } = require('./buffer-reader');

// ─── secp256k1 Constants ─────────────────────────────────────────────────────
const SECP256K1_P = 2n ** 256n - 2n ** 32n - 977n;

/**
 * Modular exponentiation: base^exp mod mod.
 * Uses square-and-multiply algorithm with BigInt.
 */
function modPow(base, exp, mod) {
  base = ((base % mod) + mod) % mod;
  let result = 1n;
  while (exp > 0n) {
    if (exp & 1n) {
      result = (result * base) % mod;
    }
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

/**
 * Recover the Y-coordinate from an X-coordinate on secp256k1.
 * @param {string} xHex - 32-byte X-coordinate as hex
 * @param {boolean} isOdd - Whether Y should be odd
 * @returns {string} 32-byte Y-coordinate as hex (zero-padded)
 */
function recoverY(xHex, isOdd) {
  const x = BigInt('0x' + xHex);
  // y² = x³ + 7 (mod P)
  const x3 = modPow(x, 3n, SECP256K1_P);
  const y_sq = (x3 + 7n) % SECP256K1_P;

  // Since P ≡ 3 (mod 4), sqrt is: y = y_sq ^ ((P+1)/4) mod P
  let y = modPow(y_sq, (SECP256K1_P + 1n) / 4n, SECP256K1_P);

  const yIsOdd = (y % 2n === 1n);
  if (yIsOdd !== isOdd) {
    y = SECP256K1_P - y; // flip to the other root
  }

  return y.toString(16).padStart(64, '0');
}

/**
 * Bitcoin Core DecompressAmount algorithm.
 * Converts compressed amount representation back to satoshis.
 */
function decompressAmount(n) {
  if (n === 0) return 0;
  n -= 1;
  let e = n % 10;
  n = Math.floor(n / 10);
  let nAmount;
  if (e < 9) {
    const d = (n % 9) + 1;
    n = Math.floor(n / 9);
    nAmount = n * 10 + d;
  } else {
    nAmount = n + 1;
  }
  while (e > 0) {
    nAmount *= 10;
    e -= 1;
  }
  return nAmount;
}

/**
 * Decompress a script based on nSize value from undo data.
 * 
 * nSize values:
 *   0 = P2PKH (20 bytes hash → 76a914{hash}88ac)
 *   1 = P2SH  (20 bytes hash → a914{hash}87)
 *   2 = compressed P2PK even (32 bytes x-coord → 21 02{x} ac)
 *   3 = compressed P2PK odd  (32 bytes x-coord → 21 03{x} ac)
 *   4 = uncompressed P2PK even Y (32 bytes x-coord → recover Y)
 *   5 = uncompressed P2PK odd Y  (32 bytes x-coord → recover Y)
 *   ≥6 = raw script of length (nSize - 6)
 *
 * @param {number} nSize - Script compression type
 * @param {BufferReader} reader - Reader positioned at script data
 * @returns {string} Reconstructed scriptPubKey as hex
 */
function decompressScript(nSize, reader) {
  switch (nSize) {
    case 0: {
      // P2PKH: 76a914{20 bytes}88ac
      const hash = reader.readHex(20);
      return '76a914' + hash + '88ac';
    }
    case 1: {
      // P2SH: a914{20 bytes}87
      const hash = reader.readHex(20);
      return 'a914' + hash + '87';
    }
    case 2:
    case 3: {
      // Compressed P2PK: 21 {02|03}{32 bytes} ac
      const prefix = nSize === 2 ? '02' : '03';
      const xCoord = reader.readHex(32);
      // OP_PUSHBYTES_33 (0x21) + prefix + x-coordinate + OP_CHECKSIG (0xac)
      return '21' + prefix + xCoord + 'ac';
    }
    case 4:
    case 5: {
      // Uncompressed P2PK: Need to recover full public key
      // nSize 4 = even Y, nSize 5 = odd Y
      const xHex = reader.readHex(32);
      const isOdd = nSize === 5;
      const yHex = recoverY(xHex, isOdd);
      // OP_PUSHBYTES_65 (0x41) + 04 + X + Y + OP_CHECKSIG (0xac)
      return '41' + '04' + xHex + yHex + 'ac';
    }
    default: {
      // nSize >= 6: raw script of length nSize - 6
      const scriptLen = nSize - 6;
      if (scriptLen <= 0) return '';
      return reader.readHex(scriptLen);
    }
  }
}

/**
 * Parse undo data for a set of transactions in a block.
 * Populates prevout information for each non-coinbase transaction's inputs.
 *
 * The CBlockUndo is serialized as:
 *   compact_size(numTxUndo)
 *   for each CTxUndo:
 *     compact_size(numPrevouts)
 *     for each prevout: nCode + amount + script
 *
 * @param {Array} transactions - Array of parsed transactions (from block parser)
 * @param {BufferReader} undoReader - Reader for the CBlockUndo data
 */
function parseUndoData(transactions, undoReader) {
  // Read the number of CTxUndo entries (compact-size varint)
  const numTxUndo = undoReader.readVarInt();

  for (let txIdx = 0; txIdx < numTxUndo; txIdx++) {
    const tx = transactions[txIdx + 1]; // +1 to skip coinbase

    // Read the number of prevouts for this CTxUndo (compact-size varint)
    const numPrevouts = undoReader.readVarInt();

    for (let inIdx = 0; inIdx < numPrevouts; inIdx++) {
      // Read nCode = height * 2 — Bitcoin custom varint
      const nCode = undoReader.readBitcoinVarInt();
      const height = nCode >>> 1;

      // The actual on-disk format stores fCoinBase as a SEPARATE uint8
      // AFTER the nCode VARINT (even though nCode's lowest bit also encodes it).
      const fCoinBase = undoReader.readUInt8() !== 0;

      // Read compressed amount — Bitcoin custom varint
      const compressedAmount = undoReader.readBitcoinVarInt();
      const valueSats = decompressAmount(compressedAmount);

      // Read script compression type — Bitcoin custom varint
      const nSize = undoReader.readBitcoinVarInt();

      // Read and decompress script
      const scriptPubKeyHex = decompressScript(nSize, undoReader);

      // Attach prevout to input
      if (tx && inIdx < tx.vin.length) {
        tx.vin[inIdx].prevout = {
          value_sats: valueSats,
          script_pubkey_hex: scriptPubKeyHex,
          height,
          is_coinbase: fCoinBase,
        };
      }
    }
  }
}


module.exports = { parseUndoData, decompressAmount, decompressScript, recoverY, modPow };
