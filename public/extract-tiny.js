const fs = require('fs');

console.log("Extracting a single block...");

// Adjust these paths if your fixtures are named differently
const blkPath = "fixtures/blocks/blk04330.dat"; 
const revPath = "fixtures/blocks/rev04330.dat";
const xorPath = "fixtures/blocks/xor.dat";

try {
  const blk = fs.readFileSync(blkPath);
  const rev = fs.readFileSync(revPath);
  const xorKey = fs.readFileSync(xorPath);

  // 1. Un-XOR the buffers so we can read the sizes
  function xorMutate(buf, key) {
    for (let i = 0; i < buf.length; i++) {
      buf[i] ^= key[i % 8];
    }
  }
  
  xorMutate(blk, xorKey);
  xorMutate(rev, xorKey);

  // 2. Read the size of the very first block
  // Magic Bytes (4) + Size (4) = 8 bytes offset
  const blkSize = blk.readUInt32LE(4);
  const blkChunk = blk.subarray(0, 8 + blkSize);

  // 3. Read the size of the very first Undo record
  const revSize = rev.readUInt32LE(4);
  // Undo records have a 32-byte block hash at the end, so we add 32
  const revChunk = rev.subarray(0, 8 + revSize + 32);

  // 4. XOR them back so your parser can test decoding them
  xorMutate(blkChunk, xorKey);
  xorMutate(revChunk, xorKey);

  // 5. Save the tiny files
  fs.writeFileSync('blk_tiny.dat', blkChunk);
  fs.writeFileSync('rev_tiny.dat', revChunk);

  console.log(`✅ Success! Created tiny files:`);
  console.log(`- blk_tiny.dat (${(blkChunk.length / 1024).toFixed(2)} KB)`);
  console.log(`- rev_tiny.dat (${(revChunk.length / 1024).toFixed(2)} KB)`);
  
} catch (err) {
  console.error("Error extracting block:", err.message);
}