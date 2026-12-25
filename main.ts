import { copyFileSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUTPUT_DIR = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';
const ASSET_FILE = join(HERE, 'innocent-dog.jpg');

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

function main(): void {
  const buf = readFileSync(ASSET_FILE);
  assertJpeg1024(buf);
  mkdirSync(OUTPUT_DIR, { recursive: true });
  copyFileSync(ASSET_FILE, join(OUTPUT_DIR, 'entry.png'));
}

main();
