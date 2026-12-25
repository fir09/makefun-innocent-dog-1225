import * as fs from 'node:fs';
import * as crypto from 'node:crypto';
import * as path from 'node:path';
import * as url from 'node:url';

const MODULE_FOLDER = path.dirname(url.fileURLToPath(import.meta.url));
const TARGET_OUTPUT = process.env['MAKEFUN_OUTPUT_DIR'] || '/output';
const GOLDEN_DOG_JPEG = path.resolve(MODULE_FOLDER, 'innocent-dog.jpg');
const DOG_ASSET_SHA256 = 'e9a1d4d1953fd52b5beb8fda0e1e60a70a91fdd73cc0ed2d6c76e7d39c67a4a3';
const DOG_ASSET_BYTES = 294713;

function assertJpeg1024(data: Buffer): void {
  if (data.byteLength < 64 || data.byteLength > 1048576) {
    throw new Error(`Image size outside 1 MiB gate: ${data.byteLength} bytes`);
  }
  if (
    data[0] !== 0xff ||
    data[1] !== 0xd8 ||
    data[data.byteLength - 2] !== 0xff ||
    data[data.byteLength - 1] !== 0xd9
  ) {
    throw new Error('Asset is not a complete SOI..EOI JPEG stream');
  }
  let pos = 2;
  while (pos + 9 < data.length) {
    if (data[pos] !== 0xff) throw new Error(`Invalid JPEG segment at ${pos}`);
    const tag = data[pos + 1]!;
    if (tag === 0xc0 || tag === 0xc2) {
      const height = data.readUInt16BE(pos + 5);
      const width = data.readUInt16BE(pos + 7);
      if (width !== 1024 || height !== 1024) {
        throw new Error(`Expected 1024x1024 image, found ${width}x${height}`);
      }
      return;
    }
    pos += 2 + data.readUInt16BE(pos + 2);
  }
  throw new Error('No JPEG SOF0/SOF2 frame header found');
}

function verifyInnocentDogIntegrity(rawBytes: Buffer): void {
  if (rawBytes.byteLength !== DOG_ASSET_BYTES) {
    throw new Error(`Unexpected golden-retriever byte length: ${rawBytes.byteLength}`);
  }
  const actualHash = crypto.createHash('sha256').update(rawBytes).digest('hex');
  if (actualHash !== DOG_ASSET_SHA256) {
    throw new Error(`Golden-retriever SHA-256 mismatch: ${actualHash}`);
  }
  let sawDqt = false;
  let sawSos = false;
  let cursor = 2;
  while (cursor + 4 < rawBytes.byteLength) {
    if (rawBytes[cursor] !== 0xff) break;
    const markerByte = rawBytes[cursor + 1]!;
    if (markerByte === 0xdb) sawDqt = true;
    if (markerByte === 0xda) {
      sawSos = true;
      break;
    }
    cursor += 2 + rawBytes.readUInt16BE(cursor + 2);
  }
  if (!sawDqt || !sawSos) {
    throw new Error('Golden-retriever JPEG missing quantization or scan segment');
  }
}

function writeInnocentDogSubmission(): void {
  const rawBytes = fs.readFileSync(GOLDEN_DOG_JPEG);
  assertJpeg1024(rawBytes);
  verifyInnocentDogIntegrity(rawBytes);
  fs.mkdirSync(TARGET_OUTPUT, { recursive: true });
  const destination = path.resolve(TARGET_OUTPUT, 'entry.png');
  fs.writeFileSync(destination, rawBytes);
}

writeInnocentDogSubmission();
