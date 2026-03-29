'use strict';

/**
 * script.js — Bitcoin script classification, disassembly, and OP_RETURN decoding.
 */

// ─── Opcode Table ────────────────────────────────────────────────────────────
const OPCODES = {
  0x00: 'OP_0',
  0x4f: 'OP_1NEGATE',
  0x50: 'OP_RESERVED',
  0x51: 'OP_1', 0x52: 'OP_2', 0x53: 'OP_3', 0x54: 'OP_4',
  0x55: 'OP_5', 0x56: 'OP_6', 0x57: 'OP_7', 0x58: 'OP_8',
  0x59: 'OP_9', 0x5a: 'OP_10', 0x5b: 'OP_11', 0x5c: 'OP_12',
  0x5d: 'OP_13', 0x5e: 'OP_14', 0x5f: 'OP_15', 0x60: 'OP_16',
  0x61: 'OP_NOP',
  0x62: 'OP_VER',
  0x63: 'OP_IF',
  0x64: 'OP_NOTIF',
  0x65: 'OP_VERIF',
  0x66: 'OP_VERNOTIF',
  0x67: 'OP_ELSE',
  0x68: 'OP_ENDIF',
  0x69: 'OP_VERIFY',
  0x6a: 'OP_RETURN',
  0x6b: 'OP_TOALTSTACK',
  0x6c: 'OP_FROMALTSTACK',
  0x6d: 'OP_2DROP',
  0x6e: 'OP_2DUP',
  0x6f: 'OP_3DUP',
  0x70: 'OP_2OVER',
  0x71: 'OP_2ROT',
  0x72: 'OP_2SWAP',
  0x73: 'OP_IFDUP',
  0x74: 'OP_DEPTH',
  0x75: 'OP_DROP',
  0x76: 'OP_DUP',
  0x77: 'OP_NIP',
  0x78: 'OP_OVER',
  0x79: 'OP_PICK',
  0x7a: 'OP_ROLL',
  0x7b: 'OP_ROT',
  0x7c: 'OP_SWAP',
  0x7d: 'OP_TUCK',
  0x7e: 'OP_CAT',
  0x7f: 'OP_SUBSTR',
  0x80: 'OP_LEFT',
  0x81: 'OP_RIGHT',
  0x82: 'OP_SIZE',
  0x83: 'OP_INVERT',
  0x84: 'OP_AND',
  0x85: 'OP_OR',
  0x86: 'OP_XOR',
  0x87: 'OP_EQUAL',
  0x88: 'OP_EQUALVERIFY',
  0x89: 'OP_RESERVED1',
  0x8a: 'OP_RESERVED2',
  0x8b: 'OP_1ADD',
  0x8c: 'OP_1SUB',
  0x8d: 'OP_2MUL',
  0x8e: 'OP_2DIV',
  0x8f: 'OP_NEGATE',
  0x90: 'OP_ABS',
  0x91: 'OP_NOT',
  0x92: 'OP_0NOTEQUAL',
  0x93: 'OP_ADD',
  0x94: 'OP_SUB',
  0x95: 'OP_MUL',
  0x96: 'OP_DIV',
  0x97: 'OP_MOD',
  0x98: 'OP_LSHIFT',
  0x99: 'OP_RSHIFT',
  0x9a: 'OP_BOOLAND',
  0x9b: 'OP_BOOLOR',
  0x9c: 'OP_NUMEQUAL',
  0x9d: 'OP_NUMEQUALVERIFY',
  0x9e: 'OP_NUMNOTEQUAL',
  0x9f: 'OP_LESSTHAN',
  0xa0: 'OP_GREATERTHAN',
  0xa1: 'OP_LESSTHANOREQUAL',
  0xa2: 'OP_GREATERTHANOREQUAL',
  0xa3: 'OP_MIN',
  0xa4: 'OP_MAX',
  0xa5: 'OP_WITHIN',
  0xa6: 'OP_RIPEMD160',
  0xa7: 'OP_SHA1',
  0xa8: 'OP_SHA256',
  0xa9: 'OP_HASH160',
  0xaa: 'OP_HASH256',
  0xab: 'OP_CODESEPARATOR',
  0xac: 'OP_CHECKSIG',
  0xad: 'OP_CHECKSIGVERIFY',
  0xae: 'OP_CHECKMULTISIG',
  0xaf: 'OP_CHECKMULTISIGVERIFY',
  0xb0: 'OP_NOP1',
  0xb1: 'OP_CHECKLOCKTIMEVERIFY',
  0xb2: 'OP_CHECKSEQUENCEVERIFY',
  0xb3: 'OP_NOP4',
  0xb4: 'OP_NOP5',
  0xb5: 'OP_NOP6',
  0xb6: 'OP_NOP7',
  0xb7: 'OP_NOP8',
  0xb8: 'OP_NOP9',
  0xb9: 'OP_NOP10',
  0xba: 'OP_CHECKSIGADD',
};

// ─── Script Disassembly ──────────────────────────────────────────────────────

/**
 * Disassemble raw script bytes into human-readable ASM string.
 * @param {Buffer} scriptBuf - Raw script bytes
 * @returns {string} Space-separated ASM tokens
 */
function disassembleScript(scriptBuf) {
  if (!scriptBuf || scriptBuf.length === 0) return '';

  const tokens = [];
  let i = 0;

  while (i < scriptBuf.length) {
    const opcode = scriptBuf[i];
    i++;

    if (opcode === 0x00) {
      tokens.push('OP_0');
    } else if (opcode >= 0x01 && opcode <= 0x4b) {
      // Direct push: opcode IS the length
      const len = opcode;
      const end = Math.min(i + len, scriptBuf.length);
      const data = scriptBuf.slice(i, end).toString('hex');
      tokens.push(`OP_PUSHBYTES_${len}`, data);
      i = end;
    } else if (opcode === 0x4c) {
      // OP_PUSHDATA1: 1-byte length
      if (i >= scriptBuf.length) break;
      const len = scriptBuf[i]; i++;
      const end = Math.min(i + len, scriptBuf.length);
      const data = scriptBuf.slice(i, end).toString('hex');
      tokens.push('OP_PUSHDATA1', data);
      i = end;
    } else if (opcode === 0x4d) {
      // OP_PUSHDATA2: 2-byte LE length
      if (i + 2 > scriptBuf.length) break;
      const len = scriptBuf.readUInt16LE(i); i += 2;
      const end = Math.min(i + len, scriptBuf.length);
      const data = scriptBuf.slice(i, end).toString('hex');
      tokens.push('OP_PUSHDATA2', data);
      i = end;
    } else if (opcode === 0x4e) {
      // OP_PUSHDATA4: 4-byte LE length
      if (i + 4 > scriptBuf.length) break;
      const len = scriptBuf.readUInt32LE(i); i += 4;
      const end = Math.min(i + len, scriptBuf.length);
      const data = scriptBuf.slice(i, end).toString('hex');
      tokens.push('OP_PUSHDATA4', data);
      i = end;
    } else if (OPCODES[opcode]) {
      tokens.push(OPCODES[opcode]);
    } else {
      const hex = opcode.toString(16).padStart(2, '0');
      tokens.push(`OP_UNKNOWN_<0x${hex}>`);
    }
  }

  return tokens.join(' ');
}

// ─── Output Script Classification ────────────────────────────────────────────

/**
 * Classify an output scriptPubKey hex string.
 * @param {string} scriptHex
 * @returns {string} One of: p2pkh, p2sh, p2wpkh, p2wsh, p2tr, op_return, unknown
 */
function classifyOutputScript(scriptHex) {
  const len = scriptHex.length / 2; // byte length

  // P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG = 25 bytes
  if (len === 25 && scriptHex.startsWith('76a914') && scriptHex.endsWith('88ac')) {
    return 'p2pkh';
  }
  // P2SH: OP_HASH160 <20> OP_EQUAL = 23 bytes
  if (len === 23 && scriptHex.startsWith('a914') && scriptHex.endsWith('87')) {
    return 'p2sh';
  }
  // P2WPKH: OP_0 <20> = 22 bytes
  if (len === 22 && scriptHex.startsWith('0014')) {
    return 'p2wpkh';
  }
  // P2WSH: OP_0 <32> = 34 bytes
  if (len === 34 && scriptHex.startsWith('0020')) {
    return 'p2wsh';
  }
  // P2TR: OP_1 <32> = 34 bytes
  if (len === 34 && scriptHex.startsWith('5120')) {
    return 'p2tr';
  }
  // OP_RETURN
  if (scriptHex.startsWith('6a')) {
    return 'op_return';
  }

  return 'unknown';
}

// ─── Input Script Classification ─────────────────────────────────────────────

/**
 * Classify an input's spend type based on prevout scriptPubKey, scriptSig, and witness.
 * @param {string} prevoutScriptHex - The prevout's scriptPubKey hex
 * @param {string} scriptSigHex - The input's scriptSig hex
 * @param {string[]} witness - The input's witness stack (hex strings)
 * @returns {string} Input script type
 */
function classifyInputScript(prevoutScriptHex, scriptSigHex, witness) {
  const prevoutType = classifyOutputScript(prevoutScriptHex);

  switch (prevoutType) {
    case 'p2pkh':
      return 'p2pkh';

    case 'p2wpkh':
      return 'p2wpkh';

    case 'p2wsh':
      return 'p2wsh';

    case 'p2tr': {
      // Determine keypath vs scriptpath
      // Check for annex: ≥2 witness items AND last item starts with 0x50
      let effectiveWitness = witness;
      if (witness.length >= 2 && witness[witness.length - 1].startsWith('50')) {
        // Last item is annex, remove it for classification
        effectiveWitness = witness.slice(0, -1);
      }

      if (effectiveWitness.length === 1) {
        // Single item = keypath (signature, 64 or 65 bytes)
        return 'p2tr_keypath';
      }
      // Multiple items: check if last item is a control block (starts with 0xc0 or 0xc1)
      if (effectiveWitness.length >= 2) {
        const lastItem = effectiveWitness[effectiveWitness.length - 1];
        const firstByte = parseInt(lastItem.substring(0, 2), 16);
        if ((firstByte & 0xfe) === 0xc0) {
          return 'p2tr_scriptpath';
        }
      }
      return 'p2tr_keypath'; // fallback
    }

    case 'p2sh': {
      // Check for nested segwit: scriptSig should push a redeemScript
      if (scriptSigHex && scriptSigHex.length > 0) {
        // Extract the pushed data from scriptSig
        const redeemScript = extractSinglePush(scriptSigHex);
        if (redeemScript) {
          // P2SH-P2WPKH: redeemScript is 22 bytes starting with 0014
          if (redeemScript.length === 44 && redeemScript.startsWith('0014') && witness.length >= 2) {
            return 'p2sh-p2wpkh';
          }
          // P2SH-P2WSH: redeemScript is 34 bytes starting with 0020
          if (redeemScript.length === 68 && redeemScript.startsWith('0020') && witness.length >= 1) {
            return 'p2sh-p2wsh';
          }
        }
      }
      return 'unknown'; // plain P2SH (non-segwit) — classify as unknown for input type
    }

    default:
      return 'unknown';
  }
}

/**
 * Extract a single data push from a scriptSig hex string.
 * Returns the pushed data hex, or null if not a simple single push.
 */
function extractSinglePush(scriptSigHex) {
  const buf = Buffer.from(scriptSigHex, 'hex');
  if (buf.length === 0) return null;

  const opcode = buf[0];
  let dataStart, dataLen;

  if (opcode >= 0x01 && opcode <= 0x4b) {
    dataLen = opcode;
    dataStart = 1;
  } else if (opcode === 0x4c && buf.length >= 2) {
    dataLen = buf[1];
    dataStart = 2;
  } else if (opcode === 0x4d && buf.length >= 3) {
    dataLen = buf.readUInt16LE(1);
    dataStart = 3;
  } else if (opcode === 0x4e && buf.length >= 5) {
    dataLen = buf.readUInt32LE(1);
    dataStart = 5;
  } else {
    return null;
  }

  if (dataStart + dataLen > buf.length) return null;
  return buf.slice(dataStart, dataStart + dataLen).toString('hex');
}

// ─── OP_RETURN Decoding ──────────────────────────────────────────────────────

/**
 * Decode OP_RETURN payload from scriptPubKey hex.
 * @param {string} scriptHex - The full scriptPubKey hex (starts with '6a')
 * @returns {{ data_hex: string, data_utf8: string|null, protocol: string }}
 */
function decodeOpReturn(scriptHex) {
  const buf = Buffer.from(scriptHex, 'hex');
  // Skip the OP_RETURN byte (0x6a)
  let i = 1;
  const dataParts = [];

  while (i < buf.length) {
    const opcode = buf[i]; i++;

    let pushLen = 0;
    if (opcode >= 0x01 && opcode <= 0x4b) {
      pushLen = opcode;
    } else if (opcode === 0x4c && i < buf.length) {
      pushLen = buf[i]; i++;
    } else if (opcode === 0x4d && i + 2 <= buf.length) {
      pushLen = buf.readUInt16LE(i); i += 2;
    } else if (opcode === 0x4e && i + 4 <= buf.length) {
      pushLen = buf.readUInt32LE(i); i += 4;
    } else {
      // Not a push opcode, skip (could be OP_0 etc.)
      if (opcode === 0x00) {
        // OP_0 pushes empty bytes
        continue;
      }
      break;
    }

    const end = Math.min(i + pushLen, buf.length);
    dataParts.push(buf.slice(i, end));
    i = end;
  }

  const dataHex = Buffer.concat(dataParts).toString('hex');

  // UTF-8 decode
  let dataUtf8 = null;
  if (dataParts.length > 0) {
    try {
      const decoder = new TextDecoder('utf-8', { fatal: true });
      dataUtf8 = decoder.decode(Buffer.concat(dataParts));
    } catch (e) {
      dataUtf8 = null;
    }
  } else {
    dataUtf8 = null;
  }

  // Protocol detection
  let protocol = 'unknown';
  if (dataHex.startsWith('6f6d6e69')) {
    protocol = 'omni';
  } else if (dataHex.startsWith('0109f91102')) {
    protocol = 'opentimestamps';
  }

  return {
    data_hex: dataHex,
    data_utf8: dataUtf8,
    protocol
  };
}

module.exports = {
  disassembleScript,
  classifyOutputScript,
  classifyInputScript,
  decodeOpReturn,
  extractSinglePush,
};
