'use strict';

/**
 * tx-parser.js — Core Bitcoin transaction deserializer.
 * Parses raw_tx hex and prevouts into the full JSON report.
 */

const crypto = require('crypto');
const { BufferReader } = require('./buffer-reader');
const { classifyOutputScript, classifyInputScript, disassembleScript, decodeOpReturn } = require('./script');
const { deriveAddress } = require('./address');
const { computeWeight } = require('./weight');
const { isRbfSignaling, classifyLocktime, parseRelativeTimelock } = require('./timelock');
const { generateWarnings } = require('./warnings');

/**
 * Double-SHA256 helper.
 */
function doubleSha256(buffer) {
  const first = crypto.createHash('sha256').update(buffer).digest();
  return crypto.createHash('sha256').update(first).digest();
}

/**
 * Parse a raw Bitcoin transaction and produce the full analysis report.
 *
 * @param {string} rawTxHex - Hex-encoded raw transaction
 * @param {Array} prevouts - Array of { txid, vout, value_sats, script_pubkey_hex }
 * @param {string} network - 'mainnet'
 * @returns {object} Full transaction analysis report
 */
function parseTransaction(rawTxHex, prevouts, network) {
  // Validate hex
  if (!rawTxHex || typeof rawTxHex !== 'string' || !/^[0-9a-fA-F]*$/.test(rawTxHex)) {
    throw Object.assign(new Error('raw_tx contains invalid hex characters'), { code: 'INVALID_HEX' });
  }
  if (rawTxHex.length % 2 !== 0) {
    throw Object.assign(new Error('raw_tx has odd-length hex string'), { code: 'INVALID_HEX' });
  }
  if (rawTxHex.length === 0) {
    throw Object.assign(new Error('raw_tx is empty'), { code: 'INVALID_TX' });
  }

  const rawBuf = Buffer.from(rawTxHex, 'hex');
  const reader = new BufferReader(rawBuf);

  // ─── Parse version ───
  const version = reader.readInt32LE();

  // ─── Detect SegWit ───
  let isSegwit = false;
  const afterVersion = reader.save();
  const marker = reader.readUInt8();
  if (marker === 0x00) {
    const flag = reader.readUInt8();
    if (flag !== 0x01) {
      throw Object.assign(new Error('Invalid SegWit flag byte'), { code: 'INVALID_TX' });
    }
    isSegwit = true;
  } else {
    // Not segwit, rewind
    reader.restore(afterVersion);
  }

  // ─── Parse inputs ───
  const vinCount = reader.readVarInt();
  if (vinCount === 0 && !isSegwit) {
    throw Object.assign(new Error('Transaction has zero inputs'), { code: 'INVALID_TX' });
  }

  const vin = [];
  for (let i = 0; i < vinCount; i++) {
    const txidBytes = reader.readSlice(32);
    const txid = Buffer.from(txidBytes).reverse().toString('hex');
    const vout = reader.readUInt32LE();
    const scriptSigLen = reader.readVarInt();
    const scriptSigBuf = reader.readSlice(scriptSigLen);
    const sequence = reader.readUInt32LE();

    vin.push({
      txid,
      vout,
      sequence,
      script_sig_hex: scriptSigBuf.toString('hex'),
      script_sig_buf: scriptSigBuf,
      witness: [],
    });
  }

  // ─── Parse outputs ───
  const voutCount = reader.readVarInt();
  const vout = [];
  for (let i = 0; i < voutCount; i++) {
    const valueSats = reader.readUInt64LE();
    if (valueSats > 2100000000000000) {
      throw Object.assign(new Error(`Output value ${valueSats} exceeds 21M BTC`), { code: 'INVALID_TX' });
    }
    const scriptPubKeyLen = reader.readVarInt();
    const scriptPubKeyBuf = reader.readSlice(scriptPubKeyLen);

    vout.push({
      n: i,
      value_sats: valueSats,
      script_pubkey_hex: scriptPubKeyBuf.toString('hex'),
      script_pubkey_buf: scriptPubKeyBuf,
    });
  }

  // ─── Parse witness data ───
  let witnessStartOffset = 0;
  let witnessEndOffset = 0;

  if (isSegwit) {
    witnessStartOffset = reader.offset;
    for (let i = 0; i < vinCount; i++) {
      const witnessItemCount = reader.readVarInt();
      const items = [];
      for (let j = 0; j < witnessItemCount; j++) {
        const itemLen = reader.readVarInt();
        const itemBuf = reader.readSlice(itemLen);
        items.push(itemBuf.toString('hex'));
      }
      vin[i].witness = items;
    }
    witnessEndOffset = reader.offset;
  }

  // ─── Parse locktime ───
  const locktime = reader.readUInt32LE();

  // Verify no trailing bytes
  if (reader.hasMore()) {
    throw Object.assign(
      new Error(`Trailing ${reader.remaining} bytes after locktime`),
      { code: 'INVALID_TX' }
    );
  }

  // ─── Compute TXID ───
  // Non-witness serialization: version + vin + vout + locktime
  const nonWitnessParts = [];
  // version (4 bytes)
  const versionBuf = Buffer.alloc(4);
  versionBuf.writeInt32LE(version, 0);
  nonWitnessParts.push(versionBuf);

  if (isSegwit) {
    // Skip marker(byte4) + flag(byte5), grab from byte6 to witnessStart, then locktime
    nonWitnessParts.push(rawBuf.slice(6, witnessStartOffset));
  } else {
    // Everything after version to before locktime
    nonWitnessParts.push(rawBuf.slice(4, rawBuf.length - 4));
  }

  const locktimeBuf = Buffer.alloc(4);
  locktimeBuf.writeUInt32LE(locktime, 0);
  nonWitnessParts.push(locktimeBuf);

  const nonWitnessSerialization = Buffer.concat(nonWitnessParts);
  const txidHash = doubleSha256(nonWitnessSerialization);
  const txid = Buffer.from(txidHash).reverse().toString('hex');

  // ─── Compute WTXID ───
  let wtxid = null;
  if (isSegwit) {
    const wtxidHash = doubleSha256(rawBuf);
    wtxid = Buffer.from(wtxidHash).reverse().toString('hex');
  }

  // ─── Match prevouts ───
  const prevoutMap = new Map();
  for (const p of prevouts) {
    const key = `${p.txid}:${p.vout}`;
    if (prevoutMap.has(key)) {
      throw Object.assign(new Error(`Duplicate prevout: ${key}`), { code: 'PREVOUT_MISMATCH' });
    }
    prevoutMap.set(key, p);
  }

  let totalInputSats = 0;
  for (const inp of vin) {
    const key = `${inp.txid}:${inp.vout}`;
    const prevout = prevoutMap.get(key);
    if (!prevout) {
      throw Object.assign(new Error(`Missing prevout for input ${key}`), { code: 'PREVOUT_MISMATCH' });
    }
    inp.prevout = {
      value_sats: prevout.value_sats,
      script_pubkey_hex: prevout.script_pubkey_hex,
    };
    totalInputSats += prevout.value_sats;
    prevoutMap.delete(key);
  }

  if (prevoutMap.size > 0) {
    const extra = Array.from(prevoutMap.keys()).join(', ');
    throw Object.assign(new Error(`Extra prevouts not matching any input: ${extra}`), { code: 'PREVOUT_MISMATCH' });
  }

  // ─── Compute fees ───
  let totalOutputSats = 0;
  for (const out of vout) {
    totalOutputSats += out.value_sats;
  }

  const feeSats = totalInputSats - totalOutputSats;
  if (feeSats < 0) {
    throw Object.assign(new Error('Outputs exceed inputs (negative fee)'), { code: 'INVALID_TX' });
  }

  // ─── Compute weight/size ───
  const { size_bytes, weight, vbytes, segwit_savings } = computeWeight(
    rawBuf, isSegwit, witnessStartOffset, witnessEndOffset
  );

  const feeRateSatVb = vbytes > 0 ? Math.round((feeSats / vbytes) * 100) / 100 : 0;

  // ─── Classify outputs ───
  for (const out of vout) {
    const scriptType = classifyOutputScript(out.script_pubkey_hex);
    out.script_type = scriptType;
    out.script_asm = disassembleScript(out.script_pubkey_buf);
    out.address = deriveAddress(out.script_pubkey_hex, scriptType);

    if (scriptType === 'op_return') {
      const opReturnData = decodeOpReturn(out.script_pubkey_hex);
      out.op_return_data_hex = opReturnData.data_hex;
      out.op_return_data_utf8 = opReturnData.data_utf8;
      out.op_return_protocol = opReturnData.protocol;
    }

    // OPTIMIZATION: Use undefined instead of delete
    out.script_pubkey_buf = undefined;
  }

  // ─── Classify inputs ───
  for (const inp of vin) {
    const inputType = classifyInputScript(
      inp.prevout.script_pubkey_hex,
      inp.script_sig_hex,
      inp.witness
    );
    inp.script_type = inputType;
    inp.script_asm = disassembleScript(inp.script_sig_buf);
    inp.address = deriveAddress(inp.prevout.script_pubkey_hex, classifyOutputScript(inp.prevout.script_pubkey_hex));

    // witness_script_asm for p2wsh and p2sh-p2wsh
    if ((inputType === 'p2wsh' || inputType === 'p2sh-p2wsh') && inp.witness.length > 0) {
      const witnessScript = Buffer.from(inp.witness[inp.witness.length - 1], 'hex');
      inp.witness_script_asm = disassembleScript(witnessScript);
    }

    // OPTIMIZATION: Use undefined instead of delete
    inp.script_sig_buf = undefined;
  }

  // ─── Timelocks ───
  const rbfSignaling = isRbfSignaling(vin);
  const lt = classifyLocktime(locktime);

  // Per-input relative timelocks
  for (const inp of vin) {
    inp.relative_timelock = parseRelativeTimelock(inp.sequence);
  }

  // ─── Build result ───
  const result = {
    ok: true,
    network,
    segwit: isSegwit,
    txid,
    wtxid,
    version,
    locktime,
    size_bytes,
    weight,
    vbytes,
    total_input_sats: totalInputSats,
    total_output_sats: totalOutputSats,
    fee_sats: feeSats,
    fee_rate_sat_vb: feeRateSatVb,
    rbf_signaling: rbfSignaling,
    locktime_type: lt.type,
    locktime_value: lt.value,
    segwit_savings,
    vin,
    vout,
    warnings: [],
  };

  // ─── Warnings ───
  result.warnings = generateWarnings(result);

  return result;
}

module.exports = { parseTransaction, doubleSha256 };