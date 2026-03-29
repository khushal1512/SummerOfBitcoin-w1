'use strict';

/**
 * server.js — Express web server for the Chain Lens Bitcoin transaction visualizer.
 *
 * Endpoints:
 *   GET  /api/health          → { ok: true }
 *   POST /api/analyze         → Analyze a single transaction (JSON body with raw_tx + prevouts)
 *   POST /api/analyze-block   → Analyze block files (multipart: blk, rev, xor files)
 *   GET  /                    → Serve the frontend
 */

const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { parseTransaction } = require('./tx-parser');

const app = express();
const PORT = parseInt(process.env.PORT || '3000', 10);

// Middleware
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// Serve static files from public/
app.use(express.static(path.join(__dirname, '..', 'public')));

// ─── Health endpoint ───
app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

// ─── Analyze single transaction ───
app.post('/api/analyze', (req, res) => {
  try {
    const { raw_tx, prevouts, network } = req.body;

    if (!raw_tx || typeof raw_tx !== 'string') {
      return res.status(400).json({
        ok: false,
        error: { code: 'INVALID_INPUT', message: 'Missing or invalid raw_tx field' }
      });
    }
    if (!Array.isArray(prevouts)) {
      return res.status(400).json({
        ok: false,
        error: { code: 'INVALID_INPUT', message: 'Missing or invalid prevouts array' }
      });
    }

    const result = parseTransaction(raw_tx, prevouts, network || 'mainnet');
    res.json(result);
  } catch (err) {
    res.status(400).json({
      ok: false,
      error: {
        code: err.code || 'PARSE_ERROR',
        message: err.message || 'Transaction parsing failed'
      }
    });
  }
});

// ─── Analyze block files ───
const upload = multer({ dest: os.tmpdir() });

app.post('/api/analyze-block', upload.fields([
  { name: 'blk', maxCount: 1 },
  { name: 'rev', maxCount: 1 },
  { name: 'xor', maxCount: 1 }
]), (req, res) => {
  try {
    const blkFile = req.files && req.files.blk && req.files.blk[0];
    const revFile = req.files && req.files.rev && req.files.rev[0];
    const xorFile = req.files && req.files.xor && req.files.xor[0];

    if (!blkFile || !revFile || !xorFile) {
      return res.status(400).json({
        ok: false,
        error: { code: 'INVALID_INPUT', message: 'Block mode requires blk, rev, and xor files' }
      });
    }

    // Lazy-load block parser
    const { parseBlocks } = require('./block-parser');
    const results = [];
    parseBlocks(blkFile.path, revFile.path, xorFile.path, (block) => {
      results.push(block);
    });

    // Cleanup temp files
    try { fs.unlinkSync(blkFile.path); } catch (e) { /* ignore */ }
    try { fs.unlinkSync(revFile.path); } catch (e) { /* ignore */ }
    try { fs.unlinkSync(xorFile.path); } catch (e) { /* ignore */ }

    res.json({ ok: true, blocks: results });
  } catch (err) {
    // Cleanup temp files on error
    if (req.files) {
      Object.values(req.files).flat().forEach(f => {
        try { fs.unlinkSync(f.path); } catch (e) { /* ignore */ }
      });
    }
    res.status(400).json({
      ok: false,
      error: {
        code: err.code || 'PARSE_ERROR',
        message: err.message || 'Block parsing failed'
      }
    });
  }
});

// ─── Fallback: serve index.html for SPA ───
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

// ─── Start server ───
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Chain Lens server is running...`);
  console.log(`Local URL: http://127.0.0.1:${PORT}`);
});
