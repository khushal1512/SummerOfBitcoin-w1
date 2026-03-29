'use strict';

/**
 * address.js — Bitcoin address derivation for all standard script types.
 * Implements Base58Check natively; uses bech32 library for SegWit.
 */

const crypto = require('crypto');
const { bech32, bech32m } = require('bech32');

// ─── Base58 Alphabet ─────────────────────────────────────────────────────────
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Encode a Buffer into Base58.
 */
function base58Encode(buffer) {
  // Count leading zeros
  let zeros = 0;
  for (let i = 0; i < buffer.length && buffer[i] === 0; i++) zeros++;

  // Convert to BigInt
  let num = 0n;
  for (let i = 0; i < buffer.length; i++) {
    num = num * 256n + BigInt(buffer[i]);
  }

  // Encode to base58
  let result = '';
  while (num > 0n) {
    const remainder = Number(num % 58n);
    num = num / 58n;
    result = BASE58_ALPHABET[remainder] + result;
  }

  // Add leading '1's for each leading zero byte
  return '1'.repeat(zeros) + result;
}

/**
 * Encode a payload with Base58Check (version byte is already prepended).
 * Adds 4-byte checksum.
 * @param {Buffer} payload - Version byte + hash
 * @returns {string} Base58Check encoded string
 */
function base58CheckEncode(payload) {
  const hash1 = crypto.createHash('sha256').update(payload).digest();
  const hash2 = crypto.createHash('sha256').update(hash1).digest();
  const checksum = hash2.slice(0, 4);
  const full = Buffer.concat([payload, checksum]);
  return base58Encode(full);
}

/**
 * Derive a Bitcoin mainnet address from a scriptPubKey hex string.
 * @param {string} scriptHex - The scriptPubKey hex
 * @param {string} scriptType - The classified script type
 * @returns {string|null} The address string, or null for non-addressable types
 */
function deriveAddress(scriptHex, scriptType) {
  try {
    switch (scriptType) {
      case 'p2pkh': {
        // Extract 20-byte hash from position 6..46 (3 bytes prefix = 6 hex chars)
        const hash = Buffer.from(scriptHex.substring(6, 46), 'hex');
        const payload = Buffer.alloc(21);
        payload[0] = 0x00;
        hash.copy(payload, 1);
        return base58CheckEncode(payload);
      }
      case 'p2sh': {
        // Extract 20-byte hash from position 4..44
        const hash = Buffer.from(scriptHex.substring(4, 44), 'hex');
        const payload = Buffer.alloc(21);
        payload[0] = 0x05;
        hash.copy(payload, 1);
        return base58CheckEncode(payload);
      }
      case 'p2wpkh': {
        // Extract 20-byte program from position 4..44
        const program = Buffer.from(scriptHex.substring(4, 44), 'hex');
        const words = bech32.toWords(program);
        words.unshift(0); // witness version 0
        return bech32.encode('bc', words);
      }
      case 'p2wsh': {
        // Extract 32-byte program from position 4..68
        const program = Buffer.from(scriptHex.substring(4, 68), 'hex');
        const words = bech32.toWords(program);
        words.unshift(0); // witness version 0
        return bech32.encode('bc', words);
      }
      case 'p2tr': {
        // Extract 32-byte program from position 4..68
        const program = Buffer.from(scriptHex.substring(4, 68), 'hex');
        const words = bech32m.toWords(program);
        words.unshift(1); // witness version 1
        return bech32m.encode('bc', words);
      }
      default:
        return null;
    }
  } catch (e) {
    return null;
  }
}

module.exports = { deriveAddress };
