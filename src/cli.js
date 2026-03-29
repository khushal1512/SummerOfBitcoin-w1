'use strict';

/**
 * cli.js — CLI entry point for transaction and block analysis.
 * Reads fixtures, calls parsers, writes output files, and prints to stdout.
 */

const fs = require('fs');
const path = require('path');
const { parseTransaction } = require('./tx-parser');

/**
 * Output a structured error JSON to stdout and exit with code 1.
 */
function exitError(code, message) {
  const errJson = JSON.stringify({ ok: false, error: { code, message } });
  console.log(errJson);
  process.exit(1);
}

/**
 * Main CLI logic.
 */
function main() {
  const args = process.argv.slice(2);

  // ─── Block mode ───
  if (args[0] === '--block') {
    const blkFile = args[1];
    const revFile = args[2];
    const xorFile = args[3];

    if (!blkFile || !revFile || !xorFile) {
      exitError('INVALID_ARGS', 'Block mode requires: --block <blk.dat> <rev.dat> <xor.dat>');
    }

    try {
      // Lazy-load block parser to avoid loading it when not needed
      const { parseBlocks } = require('./block-parser');

      // Write each block to out/<block_hash>.json
      const outDir = path.join(process.cwd(), 'out');
      if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });

      // Use callback-based API: each block is written to disk immediately
      // to avoid accumulating hundreds of thousands of txs in memory.
      parseBlocks(blkFile, revFile, xorFile, (block) => {
        const outPath = path.join(outDir, `${block.block_header.block_hash}.json`);
        fs.writeFileSync(outPath, JSON.stringify(block, null, 2));
      });

      process.exit(0);
    } catch (err) {
      exitError(err.code || 'PARSE_ERROR', err.message || 'Block parsing failed');
    }
    return;
  }

  // ─── Transaction mode ───
  const fixturePath = args[0];
  if (!fixturePath) {
    exitError('INVALID_ARGS', 'Usage: cli.js <fixture.json> or cli.js --block <blk> <rev> <xor>');
  }

  try {
    // Read fixture
    const fixtureRaw = fs.readFileSync(fixturePath, 'utf-8');
    let fixture;
    try {
      fixture = JSON.parse(fixtureRaw);
    } catch (e) {
      exitError('INVALID_FIXTURE', `Failed to parse fixture JSON: ${e.message}`);
    }

    // Validate fixture fields
    if (!fixture.raw_tx || typeof fixture.raw_tx !== 'string') {
      exitError('INVALID_FIXTURE', 'Fixture missing or invalid raw_tx field');
    }
    if (!Array.isArray(fixture.prevouts)) {
      exitError('INVALID_FIXTURE', 'Fixture missing or invalid prevouts array');
    }

    const network = fixture.network || 'mainnet';

    // Parse transaction
    const result = parseTransaction(fixture.raw_tx, fixture.prevouts, network);

    // Write to out/<txid>.json
    const outDir = path.join(process.cwd(), 'out');
    if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });
    const outPath = path.join(outDir, `${result.txid}.json`);
    const jsonStr = JSON.stringify(result, null, 2);
    fs.writeFileSync(outPath, jsonStr);

    // Print to stdout (for single-transaction mode)
    console.log(jsonStr);

    process.exit(0);
  } catch (err) {
    exitError(err.code || 'PARSE_ERROR', err.message || 'Transaction parsing failed');
  }
}

main();
