'use strict';

/**
 * warnings.js — Emit standardized warning codes based on transaction fields.
 */

/**
 * Generate warnings array for a parsed transaction.
 * @param {{ fee_sats: number, fee_rate_sat_vb: number, rbf_signaling: boolean, vout: Array }} tx
 * @returns {Array<{ code: string }>}
 */
function generateWarnings(tx) {
  const warnings = [];

  // HIGH_FEE: fee > 1M sats OR fee_rate > 200 sat/vB
  if (tx.fee_sats > 1000000 || tx.fee_rate_sat_vb > 200) {
    warnings.push({ code: 'HIGH_FEE' });
  }

  // DUST_OUTPUT: non-op_return output with value < 546
  const hasDust = tx.vout.some(
    out => out.script_type !== 'op_return' && out.value_sats < 546
  );
  if (hasDust) {
    warnings.push({ code: 'DUST_OUTPUT' });
  }

  // UNKNOWN_OUTPUT_SCRIPT: any output with unknown type
  const hasUnknown = tx.vout.some(out => out.script_type === 'unknown');
  if (hasUnknown) {
    warnings.push({ code: 'UNKNOWN_OUTPUT_SCRIPT' });
  }

  // RBF_SIGNALING
  if (tx.rbf_signaling) {
    warnings.push({ code: 'RBF_SIGNALING' });
  }

  return warnings;
}

module.exports = { generateWarnings };
