'use strict';

/**
 * timelock.js — RBF signaling, absolute locktime, and BIP68 relative timelock detection.
 */

/**
 * Check if the transaction signals RBF (BIP125).
 * True if ANY input has sequence < 0xFFFFFFFE.
 * @param {Array<{ sequence: number }>} inputs
 * @returns {boolean}
 */
function isRbfSignaling(inputs) {
  return inputs.some(inp => inp.sequence < 0xfffffffe);
}

/**
 * Classify the absolute locktime.
 * @param {number} locktime
 * @returns {{ type: string, value: number }}
 */
function classifyLocktime(locktime) {
  if (locktime === 0) {
    return { type: 'none', value: 0 };
  }
  if (locktime < 500000000) {
    return { type: 'block_height', value: locktime };
  }
  return { type: 'unix_timestamp', value: locktime };
}

/**
 * Parse BIP68 relative timelock from an input's sequence number.
 * @param {number} sequence
 * @returns {{ enabled: boolean, type?: string, value?: number }}
 */
function parseRelativeTimelock(sequence) {
  // Bit 31: disable flag
  if (sequence & 0x80000000) {
    return { enabled: false };
  }
  // Bit 22: type flag
  if (sequence & 0x00400000) {
    // Time-based: value is in 512-second increments
    const units = sequence & 0xffff;
    return { enabled: true, type: 'time', value: units * 512 };
  }
  // Block-based
  const blocks = sequence & 0xffff;
  return { enabled: true, type: 'blocks', value: blocks };
}

module.exports = { isRbfSignaling, classifyLocktime, parseRelativeTimelock };
