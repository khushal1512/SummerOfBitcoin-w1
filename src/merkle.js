'use strict';

/**
 * merkle.js — Bitcoin Merkle root computation.
 */

const crypto = require('crypto');

/**
 * Double-SHA256 a buffer.
 */
function doubleSha256(buffer) {
  const first = crypto.createHash('sha256').update(buffer).digest();
  return crypto.createHash('sha256').update(first).digest();
}

/**
 * Compute the Merkle root from an array of transaction hash buffers.
 * The hashes should be in their raw (non-reversed) form.
 *
 * @param {Buffer[]} hashes - Array of 32-byte tx hash buffers (raw, NOT display order)
 * @returns {Buffer} 32-byte Merkle root (raw)
 */
function computeMerkleRoot(hashes) {
  if (hashes.length === 0) {
    throw new Error('Cannot compute Merkle root of empty array');
  }

  let level = hashes.map(h => Buffer.from(h)); // copy

  while (level.length > 1) {
    const next = [];
    // If odd number, duplicate the last
    if (level.length % 2 !== 0) {
      level.push(Buffer.from(level[level.length - 1]));
    }
    for (let i = 0; i < level.length; i += 2) {
      const combined = Buffer.concat([level[i], level[i + 1]]);
      next.push(doubleSha256(combined));
    }
    level = next;
  }

  return level[0];
}

module.exports = { computeMerkleRoot, doubleSha256 };
