'use strict';

/**
 * weight.js — Transaction size, weight, vbytes, and SegWit savings calculation per BIP141.
 */

/**
 * Compute all size/weight metrics for a parsed transaction.
 *
 * @param {Buffer} rawTxBuf - Full serialized transaction bytes
 * @param {boolean} isSegwit - Whether the transaction has witness data
 * @param {number} witnessStartOffset - Byte offset where witness data begins (after all outputs)
 * @param {number} witnessEndOffset - Byte offset where witness data ends (before locktime)
 * @returns {{ size_bytes, weight, vbytes, segwit_savings }}
 */
function computeWeight(rawTxBuf, isSegwit, witnessStartOffset, witnessEndOffset) {
  const size_bytes = rawTxBuf.length;

  if (!isSegwit) {
    const weight = size_bytes * 4;
    const vbytes = size_bytes;
    return {
      size_bytes,
      weight,
      vbytes,
      segwit_savings: null,
    };
  }

  // SegWit: witness bytes = marker(1) + flag(1) + witness data
  // marker is at offset 4, flag at offset 5
  const markerFlagBytes = 2; // marker + flag
  const witnessDataBytes = witnessEndOffset - witnessStartOffset;
  const witness_bytes = markerFlagBytes + witnessDataBytes;
  const non_witness_bytes = size_bytes - witness_bytes;

  const weight = non_witness_bytes * 4 + witness_bytes * 1;
  const vbytes = Math.ceil(weight / 4);

  // SegWit savings
  const weight_if_legacy = size_bytes * 4;
  const savings_pct = Math.round((1 - weight / weight_if_legacy) * 10000) / 100;

  return {
    size_bytes,
    weight,
    vbytes,
    segwit_savings: {
      witness_bytes,
      non_witness_bytes,
      total_bytes: size_bytes,
      weight_actual: weight,
      weight_if_legacy,
      savings_pct,
    },
  };
}

module.exports = { computeWeight };
