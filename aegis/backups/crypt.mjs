// Backups: the encrypted container around a backup's .tar.gz.
//
// A backup file (*.abk) is a 68-byte header and then the compressed archive
// cut into chunks, each sealed on its own with AES-256-GCM, so an archive of
// any size is written and read in constant memory, and a flipped byte, a
// chunk moved, dropped or cut short is caught where it is:
//
//   offset  size
//   0       8    magic "AEGISBAK"
//   8       1    format version (1)
//   9       1    key derivation: 1 = scrypt
//   10      1    scrypt log2(N)        11  1  scrypt r       12  1  scrypt p
//   13      3    zero
//   16      16   the salt the passphrase was stretched with (the same for every
//                backup made with one passphrase: it's stored in data/backups.json)
//   32      4    chunk size: plaintext bytes per chunk, big-endian (64 KiB)
//   36      16   file id: random, this file's own (its key comes from it)
//   52      16   key check: tells a wrong passphrase from a damaged file
//   68      ...  chunks: ciphertext (chunk size, the last one shorter or empty) + 16-byte tag
//
//   master = scrypt(passphrase, salt, N, r, p) -> 32 bytes
//   key    = HKDF-SHA256(master, salt = file id, "aegis-backup/v1/data")   32 bytes
//   check  = HKDF-SHA256(master, salt = file id, "aegis-backup/v1/check")  16 bytes
//   nonce  = 0x000000 || chunk number (8 bytes, big-endian) || 1 for the last chunk, else 0
//   AAD    = the 68 header bytes
//
// Every file has its own key, so nonces (the chunk numbers) never repeat
// under a key. The last chunk is marked in its nonce: a file cut at a chunk
// boundary ends on a chunk that wasn't sealed as the last, and fails. The
// header is the AAD of every chunk: change a byte of it and nothing opens.

import { createCipheriv, createDecipheriv, randomBytes, scrypt as scryptCb, hkdfSync, timingSafeEqual } from "node:crypto";
import { Bytes } from "./tar.mjs";

export const MAGIC = Buffer.from("AEGISBAK", "latin1");
export const FORMAT = 1;
export const HEADER_SIZE = 68;
export const TAG = 16;
export const CHUNK = 64 * 1024;
export const KDF = { logN: 16, r: 8, p: 1 };          // 64 MiB and about half a second on a Raspberry Pi 4
// What a header may ask for: anything outside is refused before any work (a
// crafted header must not make the gate spend a gigabyte of memory).
const KDF_RANGE = { logN: [10, 20], r: [1, 32], p: [1, 4] };
const CHUNK_RANGE = [4 * 1024, 16 * 1024 * 1024];

export class CryptError extends Error {
  constructor(message, code = "damaged") { super(message); this.code = code; }
}

export function checkKdf({ logN, r, p }) {
  for (const [k, v] of Object.entries({ logN, r, p })) {
    const [lo, hi] = KDF_RANGE[k];
    if (!Number.isInteger(v) || v < lo || v > hi) throw new CryptError(`The backup asks for scrypt ${k}=${v}, outside what Aegis allows.`, "format");
  }
}

// scrypt runs on the thread pool: the gate keeps answering while it works.
export function deriveMaster(passphrase, salt, { logN, r, p }) {
  checkKdf({ logN, r, p });
  const N = 2 ** logN;
  return new Promise((done, reject) => {
    scryptCb(Buffer.from(String(passphrase), "utf8"), salt, 32, { N, r, p, maxmem: 256 * N * r * p + (32 << 20) },
             (err, key) => (err ? reject(err) : done(key)));
  });
}

const hkdf = (master, fileId, info, len) => Buffer.from(hkdfSync("sha256", master, fileId, Buffer.from(info), len));
export function fileKeys(master, fileId) {
  return { key: hkdf(master, fileId, "aegis-backup/v1/data", 32), check: hkdf(master, fileId, "aegis-backup/v1/check", 16) };
}

export function makeHeader({ salt, logN, r, p, chunkSize = CHUNK, fileId, check }) {
  const h = Buffer.alloc(HEADER_SIZE);
  MAGIC.copy(h, 0);
  h[8] = FORMAT; h[9] = 1; h[10] = logN; h[11] = r; h[12] = p;
  salt.copy(h, 16, 0, 16);
  h.writeUInt32BE(chunkSize, 32);
  fileId.copy(h, 36, 0, 16);
  check.copy(h, 52, 0, 16);
  return h;
}

export function parseHeader(buf) {
  if (!buf || buf.length < HEADER_SIZE || !buf.subarray(0, 8).equals(MAGIC)) throw new CryptError("That isn't an Aegis backup (no AEGISBAK header).", "format");
  if (buf[8] !== FORMAT) throw new CryptError(`This backup is format ${buf[8]}; this Aegis reads format ${FORMAT}. Update Aegis to restore it.`, "format");
  if (buf[9] !== 1) throw new CryptError("This backup uses a key derivation this Aegis doesn't know.", "format");
  const h = { version: buf[8], logN: buf[10], r: buf[11], p: buf[12], salt: Buffer.from(buf.subarray(16, 32)),
              chunkSize: buf.readUInt32BE(32), fileId: Buffer.from(buf.subarray(36, 52)), check: Buffer.from(buf.subarray(52, 68)),
              raw: Buffer.from(buf.subarray(0, HEADER_SIZE)) };
  checkKdf(h);
  if (h.chunkSize < CHUNK_RANGE[0] || h.chunkSize > CHUNK_RANGE[1]) throw new CryptError("The backup's chunk size is out of range.", "format");
  return h;
}

function nonce(n, last) {
  const iv = Buffer.alloc(12);
  iv.writeBigUInt64BE(BigInt(n), 3);
  iv[11] = last ? 1 : 0;
  return iv;
}
function seal(key, aad, n, last, plain) {
  const c = createCipheriv("aes-256-gcm", key, nonce(n, last));
  c.setAAD(aad);
  const body = c.update(plain), fin = c.final();
  return Buffer.concat([body, fin, c.getAuthTag()]);
}
function open(key, aad, n, last, sealed) {
  if (sealed.length < TAG) throw new CryptError("The backup is cut short.");
  const d = createDecipheriv("aes-256-gcm", key, nonce(n, last));
  d.setAAD(aad);
  d.setAuthTag(sealed.subarray(sealed.length - TAG));
  const body = d.update(sealed.subarray(0, sealed.length - TAG));
  try { d.final(); } catch {
    throw new CryptError(last ? `The backup is damaged or cut short (its last chunk, number ${n + 1}, doesn't check out).`
                              : `The backup is damaged: chunk ${n + 1} doesn't check out.`);
  }
  return Buffer.concat([body]);
}

// A new file's header and key, from the master key of the current passphrase.
export function newFile({ master, salt, kdf = KDF, chunkSize = CHUNK }) {
  const fileId = randomBytes(16);
  const { key, check } = fileKeys(master, fileId);
  const header = makeHeader({ salt, ...kdf, chunkSize, fileId, check });
  return { header, key, chunkSize };
}

// plaintext (an async iterable of Buffers) -> the header, then sealed chunks
export async function* encrypt(source, file) {
  const { header, key, chunkSize } = file;
  yield header;
  let parts = [], len = 0, n = 0;
  const take = (k) => {
    const all = parts.length === 1 ? parts[0] : Buffer.concat(parts, len);
    const out = all.subarray(0, k), rest = all.subarray(k);
    parts = rest.length ? [rest] : []; len = rest.length;
    return out;
  };
  for await (const b of source) {
    if (!b.length) continue;
    parts.push(b); len += b.length;
    // a chunk goes out only once more follows: whatever is left at the end is the last one
    while (len > chunkSize) yield seal(key, header, n++, false, take(chunkSize));
  }
  yield seal(key, header, n, true, take(len));
}

// The header only: {header, bytes} (a Bytes reader positioned after it).
export async function readHeader(source) {
  const bytes = source instanceof Bytes ? source : new Bytes(source);
  const raw = await bytes.read(HEADER_SIZE);
  return { header: parseHeader(raw), bytes };
}

// Is this the master key for this file? (a wrong passphrase, said plainly)
export function keyOpens(master, header) {
  const { check } = fileKeys(master, header.fileId);
  return timingSafeEqual(check, header.check);
}

// sealed file (an async iterable) -> plaintext. keyFor(header) -> the master key
// (or throws). stats, when given, counts chunks and bytes as they're checked.
export async function* decrypt(source, { keyFor, stats = null }) {
  const { header, bytes } = await readHeader(source);
  try {
    const master = await keyFor(header);
    if (!keyOpens(master, header)) throw new CryptError("That passphrase doesn't open this backup.", "passphrase");
    const { key } = fileKeys(master, header.fileId);
    const want = header.chunkSize + TAG;
    for (let n = 0; ; n++) {
      const more = await bytes.fill(want + 1);
      const last = !more;
      const sealed = bytes.take(last ? bytes.len : want);
      const plain = open(key, header.raw, n, last, sealed);
      if (stats) { stats.chunks = n + 1; stats.bytes = (stats.bytes || 0) + sealed.length; }
      if (plain.length) yield plain;
      if (last) break;
    }
    if (stats) stats.bytes += HEADER_SIZE;
  } finally {
    await bytes.close();
  }
}

// The first chunk alone, from the first bytes of a file (a manifest read
// without fetching the whole file). whole: those bytes are the entire file.
export function openFirst(head, master, whole) {
  const header = parseHeader(head);
  if (!keyOpens(master, header)) throw new CryptError("That passphrase doesn't open this backup.", "passphrase");
  const { key } = fileKeys(master, header.fileId);
  const want = header.chunkSize + TAG;
  const rest = head.subarray(HEADER_SIZE);
  const last = whole && rest.length <= want;
  if (!last && rest.length < want) throw new CryptError("Not enough of the backup was read to open its first chunk.");
  return open(key, header.raw, 0, last, rest.subarray(0, last ? rest.length : want));
}
