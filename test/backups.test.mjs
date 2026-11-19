// Backups (aegis/backups.mjs, aegis/backups/*.mjs). Everything runs on this
// machine: folders in the temp dir, a fake S3 on 127.0.0.1, "ssh" that is a
// local bash, Docker and the App Store faked. scrypt runs at a low cost here
// (log2 N = 10) so the tests stay quick; the format is the same.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, statSync, lstatSync, readlinkSync, symlinkSync, chmodSync, existsSync,
         rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { Readable } from "node:stream";
import { gunzipSync, gzipSync } from "node:zlib";
import { execFileSync } from "node:child_process";
import { header, entry, pad, END, readTar, Extractor, paxRecord } from "../aegis/backups/tar.mjs";
import { encrypt, decrypt, newFile, deriveMaster, parseHeader, CryptError, HEADER_SIZE, TAG } from "../aegis/backups/crypt.mjs";
import { signV4, S3, EMPTY_SHA, signingKey } from "../aegis/backups/s3.mjs";
import { scopeFor } from "../aegis/apikeys.mjs";
import { Backups, backupsRoute, spawnStream, prevSlot, nextSlot, zonedTime, pickKeep, backupName, parseName, cleanFolder, gateSkipper,
         swapGate, stageFromFile, maskSecret, MARKER } from "../aegis/backups.mjs";

const tmp = (p = "bk") => mkdtempSync(join(tmpdir(), `aegis-${p}-`));
const KDF = { logN: 10, r: 8, p: 1 };
const PASS = "correct horse battery staple";
const T0 = Date.UTC(2026, 10, 19, 12, 0, 0);
const DAY = 864e5;
const sha = (b) => createHash("sha256").update(b).digest("hex");
const drain = async (it) => { const parts = []; for await (const b of it) parts.push(b); return Buffer.concat(parts); };
const silent = () => {};

// every entry of a tar buffer: name -> {type, mode, uid, size, linkname, data}
async function untar(buf) {
  const out = new Map();
  for await (const e of readTar([buf])) out.set(e.name, { type: e.type, mode: e.mode, uid: e.uid, gid: e.gid, mtime: e.mtime, linkname: e.linkname, data: e.type === "file" ? await e.buffer() : null });
  return out;
}
// a whole .abk file opened: the tar's entries
async function openAbk(buf, passphrase = PASS) {
  const keyFor = (h) => deriveMaster(passphrase, h.salt, h);
  const tar = gunzipSync(await drain(decrypt([buf], { keyFor })));
  return untar(tar);
}

// A gate's home, as aegis/config.mjs lays it out, with things a backup keeps and things it leaves out.
function fakeHome() {
  const home = tmp("home"), data = join(home, "data");
  const w = (rel, body = rel) => { mkdirSync(join(home, rel, ".."), { recursive: true }); writeFileSync(join(home, rel), body); };
  w("config.json", '{"listen":{"port":4310}}');
  w("secret.key", randomBytes(32));
  chmodSync(join(home, "secret.key"), 0o600);
  w("data/state.json", '{"auth":{"username":"bob"}}');
  w("data/tunnels.json", "[]");
  w("data/apikeys.json", '{"keys":[]}');
  w("data/themes/midnight/theme.css", "body{}");
  w("data/fleet/id_ed25519", "KEY");
  w("data/addons/notes/index.js", "1");
  w("data/audit.log", "{}\n");
  // left out:
  w("data/audit.log.1", "old");
  w("data/favicons/8080", "ico");
  w("data/update/new.tgz", "x");
  w("data/fleet/clone-1700000000.tgz", "x");
  w("data/addons/notes/versions/1.0.0/index.js", "0");
  w("data/runtime.json", "{}");
  w("data/uptime.json.tmp", "half");
  w("data/state.json.tmp.1234", "half");
  w("data/shield/feeds/firehol.txt", "1.2.3.4");
  w("data/shield/state.json", "{}");
  w("data/apps/notes/compose.yml", "services: {}");     // an app: its own source
  mkdirSync(join(data, "empty-dir"));
  symlinkSync("state.json", join(data, "current-state"));
  return { home, data };
}

function engine(home, opts = {}) {
  const clock = { t: opts.t ?? T0 };
  const bell = { notes: [], resolved: [], notify(n) { this.notes.push(n); }, resolve(k) { this.resolved.push(k); } };
  const e = new Backups({ dataDir: join(home, "data"), home, now: () => clock.t, kdf: KDF, chunkSize: 4096, partSize: 8192, s3RetryMs: 1,
                          host: "pi-test", version: "9.9.9", bell, log: silent, userHome: "/nonexistent-home", ...opts });
  return { e, clock, bell };
}
async function finished(jobPromise) {
  const job = await jobPromise;
  await job.done;
  return job;
}

// ------------------------------------------------------------------ tar

test("tar: long names, links, modes, empty folders and big ids come back as written", async () => {
  const long = `deep/${"d".repeat(90)}/${"e".repeat(90)}/file-with-a-long-name.txt`;           // fits ustar's prefix + name
  const longer = `${"x".repeat(120)}/${"y".repeat(200)}.bin`;                                   // doesn't: a PAX path
  const linkTo = `${"t".repeat(150)}/target`;                                                    // a PAX linkpath
  const parts = [
    header({ name: "top", type: "dir", mode: 0o750, mtime: 1700000000 }),
    entry({ name: "top/a.txt", mode: 0o640, uid: 1000, gid: 1000, mtime: 1700000001 }, "hello"),
    entry({ name: "top/run.sh", mode: 0o755, mtime: 1700000002 }, "#!/bin/sh\n"),
    header({ name: "top/empty", type: "dir", mode: 0o700, mtime: 1700000003 }),
    header({ name: "top/link", type: "symlink", linkname: "a.txt", mode: 0o777, mtime: 1700000004 }),
    header({ name: "top/far", type: "symlink", linkname: linkTo, mode: 0o777 }),
    entry({ name: long, mode: 0o600 }, "long"),
    entry({ name: longer, mode: 0o600 }, Buffer.alloc(1000, 7)),
    entry({ name: "top/ünïcødé ✓.txt", mode: 0o644 }, "utf8"),
    entry({ name: "top/big-ids", mode: 0o644, uid: 3000000, gid: 4000000 }, "ids"),
    header({ name: "top/hard", type: "hardlink", linkname: "top/a.txt" }),
    END,
  ];
  const buf = Buffer.concat(parts);
  assert.equal(buf.length % 512, 0);
  const got = await untar(buf);
  assert.deepEqual([...got.keys()], ["top", "top/a.txt", "top/run.sh", "top/empty", "top/link", "top/far", long, longer, "top/ünïcødé ✓.txt", "top/big-ids", "top/hard"]);
  assert.equal(got.get("top").type, "dir");
  assert.equal(got.get("top").mode, 0o750);
  assert.equal(got.get("top/a.txt").data.toString(), "hello");
  assert.equal(got.get("top/a.txt").mode, 0o640);
  assert.equal(got.get("top/a.txt").uid, 1000);
  assert.equal(got.get("top/a.txt").mtime, 1700000001);
  assert.equal(got.get("top/run.sh").mode, 0o755);
  assert.equal(got.get("top/empty").type, "dir");
  assert.equal(got.get("top/link").type, "symlink");
  assert.equal(got.get("top/link").linkname, "a.txt");
  assert.equal(got.get("top/far").linkname, linkTo);
  assert.equal(got.get(long).data.toString(), "long");
  assert.deepEqual(got.get(longer).data, Buffer.alloc(1000, 7));
  assert.equal(got.get("top/ünïcødé ✓.txt").data.toString(), "utf8");
  assert.equal(got.get("top/big-ids").uid, 3000000);
  assert.equal(got.get("top/big-ids").gid, 4000000);
  assert.equal(got.get("top/hard").type, "hardlink");
  assert.equal(got.get("top/hard").linkname, "top/a.txt");

  // and on disk, through the extractor
  const dest = tmp("x");
  const ex = new Extractor(dest);
  for await (const e of readTar([buf])) await ex.add(e);
  const r = await ex.finish();
  assert.equal(r.files, 6);
  assert.equal(readFileSync(join(dest, "top/a.txt"), "utf8"), "hello");
  assert.equal(statSync(join(dest, "top/a.txt")).mode & 0o777, 0o640);
  assert.equal(statSync(join(dest, "top/run.sh")).mode & 0o777, 0o755);
  assert.equal(statSync(join(dest, "top")).mode & 0o777, 0o750);
  assert.equal(statSync(join(dest, "top/empty")).mode & 0o777, 0o700);
  assert.equal(statSync(join(dest, "top/a.txt")).mtimeMs, 1700000001000);
  assert.equal(readlinkSync(join(dest, "top/link")), "a.txt");
  assert.equal(readlinkSync(join(dest, "top/far")), linkTo);
  assert.equal(readFileSync(join(dest, longer)).length, 1000);
  assert.equal(statSync(join(dest, "top/hard")).ino, statSync(join(dest, "top/a.txt")).ino);
});

test("tar: GNU tar reads what we write, and we read what GNU tar writes (long names and all)", async (t) => {
  try { execFileSync("tar", ["--version"], { stdio: "ignore" }); } catch { t.skip("no tar here"); return; }
  const dir = tmp("gnu");
  const longer = `${"x".repeat(120)}/${"y".repeat(200)}.bin`;
  writeFileSync(join(dir, "ours.tar"), Buffer.concat([header({ name: "a", type: "dir", mode: 0o755 }), entry({ name: "a/f.txt", mode: 0o600 }, "hi"),
                                                       header({ name: "a/l", type: "symlink", linkname: "f.txt" }), entry({ name: longer, mode: 0o644 }, "deep"), END]));
  mkdirSync(join(dir, "out"));
  execFileSync("tar", ["-xf", join(dir, "ours.tar"), "-C", join(dir, "out")]);
  assert.equal(readFileSync(join(dir, "out/a/f.txt"), "utf8"), "hi");
  assert.equal(readlinkSync(join(dir, "out/a/l")), "f.txt");
  assert.equal(readFileSync(join(dir, "out", longer), "utf8"), "deep");

  // GNU's own format: long names as "L" entries
  const src = join(dir, "src", "n".repeat(110), "m".repeat(110));
  mkdirSync(src, { recursive: true });
  writeFileSync(join(src, "file.txt"), "from gnu");
  symlinkSync("file.txt", join(src, "lnk"));
  const gnu = execFileSync("tar", ["--format=gnu", "-cf", "-", "-C", join(dir, "src"), "."]);
  const got = await untar(gnu);
  const name = `./${"n".repeat(110)}/${"m".repeat(110)}/file.txt`;
  assert.equal(got.get(name).data.toString(), "from gnu");
  assert.equal(got.get(`./${"n".repeat(110)}/${"m".repeat(110)}/lnk`).linkname, "file.txt");
});

test("tar: damage is caught, and nothing is written outside the folder or through a link", async () => {
  const good = Buffer.concat([entry({ name: "f" }, "x"), END]);
  const bad = Buffer.from(good); bad[10] ^= 1;
  await assert.rejects(untar(bad), /checksum/);
  await assert.rejects(untar(good.subarray(0, 700)), /ends in the middle/);
  for (const evil of ["../escape", "/etc/passwd", "a/../../b"]) {
    const ex = new Extractor(tmp("evil"));
    await assert.rejects(ex.add({ name: evil, type: "file", mode: 0o644, read: async function* () {} }), /outside/);
  }
  // a link, then a file "through" it
  const dest = tmp("lnk"), outside = tmp("outside");
  const ex = new Extractor(dest);
  for await (const e of readTar([Buffer.concat([header({ name: "door", type: "symlink", linkname: outside }), entry({ name: "door/pwned" }, "x"), END])])) {
    if (e.name === "door/pwned") await assert.rejects(ex.add(e), /through a link/);
    else await ex.add(e);
  }
  assert.equal(readdirSync(outside).length, 0);
  assert.equal(paxRecord("path", "x".repeat(95)).toString().slice(0, 9), "105 path=");     // the length counts its own digits
  assert.equal(paxRecord("path", "x".repeat(95)).length, 105);
  assert.equal(paxRecord("path", "x".repeat(91)).toString().slice(0, 4), "101 ");          // 98 bytes + 2 digits would say 100: it takes 3
});

// ------------------------------------------------------------------ the encrypted container

test("encryption: round trips at every size around a chunk; header and chunks are sealed", async () => {
  const salt = randomBytes(16), master = await deriveMaster(PASS, salt, KDF);
  const keyFor = async () => master;
  for (const n of [0, 1, 4095, 4096, 4097, 3 * 4096 + 5]) {
    const plain = randomBytes(n);
    const file = newFile({ master, salt, kdf: KDF, chunkSize: 4096 });
    const sealed = await drain(encrypt([plain.subarray(0, n >> 1), plain.subarray(n >> 1)], file));
    const chunks = Math.max(1, Math.ceil(n / 4096));
    assert.equal(sealed.length, HEADER_SIZE + n + chunks * TAG + (n && n % 4096 === 0 ? 0 : 0), `size for ${n}`);
    const h = parseHeader(sealed);
    assert.equal(h.chunkSize, 4096);
    assert.equal(h.logN, 10);
    assert.deepEqual(h.salt, salt);
    const stats = {};
    assert.deepEqual(await drain(decrypt([sealed], { keyFor, stats })), plain);
    assert.equal(stats.chunks, chunks);
    assert.equal(stats.bytes, sealed.length);
  }
  const plain = randomBytes(3 * 4096 + 100);
  const sealed = await drain(encrypt([plain], newFile({ master, salt, kdf: KDF, chunkSize: 4096 })));
  const flip = (at) => { const b = Buffer.from(sealed); b[at] ^= 0x40; return b; };
  // a byte of the second chunk
  await assert.rejects(drain(decrypt([flip(HEADER_SIZE + 4096 + TAG + 10)], { keyFor })), (e) => e instanceof CryptError && /chunk 2/.test(e.message));
  // a reserved byte of the header: it's every chunk's AAD
  await assert.rejects(drain(decrypt([flip(14)], { keyFor })), /damaged/);
  // the key check (or the file id): a wrong key, said as such
  await assert.rejects(drain(decrypt([flip(40)], { keyFor })), (e) => e.code === "passphrase");
  // cut at a chunk boundary: the last chunk wasn't sealed as the last
  await assert.rejects(drain(decrypt([sealed.subarray(0, HEADER_SIZE + 2 * (4096 + TAG))], { keyFor })), /cut short/);
  // cut anywhere else, or something added
  await assert.rejects(drain(decrypt([sealed.subarray(0, sealed.length - 5)], { keyFor })), CryptError);
  await assert.rejects(drain(decrypt([Buffer.concat([sealed, Buffer.from("more")])], { keyFor })), CryptError);
  // two chunks swapped
  const c = 4096 + TAG, sw = Buffer.from(sealed);
  sealed.copy(sw, HEADER_SIZE, HEADER_SIZE + c, HEADER_SIZE + 2 * c); sealed.copy(sw, HEADER_SIZE + c, HEADER_SIZE, HEADER_SIZE + c);
  await assert.rejects(drain(decrypt([sw], { keyFor })), /chunk 1/);
  // not ours at all
  await assert.rejects(drain(decrypt([Buffer.from("PK\x03\x04 a zip file, not a backup ...................................................")], { keyFor })), /isn't an Aegis backup/);
});

test("encryption: a wrong passphrase fails cleanly, with its own code", async () => {
  const salt = randomBytes(16), master = await deriveMaster(PASS, salt, KDF);
  const sealed = await drain(encrypt([Buffer.from("secret things")], newFile({ master, salt, kdf: KDF, chunkSize: 4096 })));
  const keyFor = (h) => deriveMaster("Tr0ub4dor&3 wrong", h.salt, h);
  await assert.rejects(drain(decrypt([sealed], { keyFor })), (e) => e instanceof CryptError && e.code === "passphrase" && /doesn't open/.test(e.message));
  // a header asking for an absurd scrypt cost is refused before any work
  const big = Buffer.from(sealed); big[10] = 30;
  await assert.rejects(drain(decrypt([big], { keyFor })), /outside what Aegis allows/);
});

// ------------------------------------------------------------------ S3: the signer

test("S3: SigV4 matches AWS's published examples", () => {
  const E = EMPTY_SHA;
  // the Signature Version 4 test suite (aws-sig-v4-test-suite): service "service", 2015-08-30
  const suite = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", region: "us-east-1", service: "service", date: "20150830T123600Z" };
  const h = { Host: "example.amazonaws.com", "X-Amz-Date": "20150830T123600Z" };
  const v = (o) => signV4({ ...suite, path: "/", headers: h, payloadHash: E, ...o });
  const vanilla = v({ method: "GET" });
  assert.equal(vanilla.authorization, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31");
  assert.equal(createHash("sha256").update(vanilla.canonicalRequest).digest("hex"), "bb579772317eb040ac9ed261061d46c1f17a8133879d6129b6e1c25292927e63");
  assert.equal(v({ method: "GET", query: [["Param2", "value2"], ["Param1", "value1"]] }).signature, "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500");   // get-vanilla-query-order-key-case
  assert.equal(v({ method: "GET", query: [["Param1", "value1"]] }).signature, "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb");                       // get-vanilla-empty-query-key
  assert.equal(v({ method: "POST" }).signature, "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b");                                                     // post-vanilla
  // the S3 examples (Authenticating Requests: AWS Signature Version 4, examplebucket, 2013-05-24)
  const s3 = { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", region: "us-east-1", service: "s3", date: "20130524T000000Z" };
  const host = "examplebucket.s3.amazonaws.com";
  assert.equal(signV4({ ...s3, method: "GET", path: "/test.txt", payloadHash: E, headers: { Host: host, Range: "bytes=0-9", "x-amz-content-sha256": E, "x-amz-date": s3.date } }).authorization,
               "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
  const body = createHash("sha256").update("Welcome to Amazon S3.").digest("hex");
  assert.equal(body, "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072");
  assert.equal(signV4({ ...s3, method: "PUT", path: "/test%24file.text", payloadHash: body,
                        headers: { Host: host, Date: "Fri, 24 May 2013 00:00:00 GMT", "x-amz-date": s3.date, "x-amz-storage-class": "REDUCED_REDUNDANCY", "x-amz-content-sha256": body } }).signature,
               "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd");
  assert.equal(signV4({ ...s3, method: "GET", path: "/", query: [["lifecycle", ""]], payloadHash: E, headers: { Host: host, "x-amz-content-sha256": E, "x-amz-date": s3.date } }).signature,
               "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543");
  assert.equal(signV4({ ...s3, method: "GET", path: "/", query: [["max-keys", "2"], ["prefix", "J"]], payloadHash: E, headers: { Host: host, "x-amz-content-sha256": E, "x-amz-date": s3.date } }).signature,
               "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
  assert.equal(signingKey("k", "20130524", "us-east-1", "s3").length, 32);
});

// ------------------------------------------------------------------ S3: a fake server on 127.0.0.1

// Checks every signature (with the signer above, held to AWS's examples), keeps
// objects in memory, does multipart and ranges, and lists two keys a page.
function fakeS3({ secret = "s3cr3t-key-for-the-test-only!", failPart = null } = {}) {
  const objects = new Map(), uploads = new Map(), log = [], seen = { requests: 0 };
  const xml = (res, status, body) => { res.writeHead(status, { "content-type": "application/xml" }); res.end(`<?xml version="1.0" encoding="UTF-8"?>${body}`); };
  const server = createServer(async (req, res) => {
    seen.requests++;
    const parts = []; for await (const c of req) parts.push(c);
    const body = Buffer.concat(parts), u = new URL(req.url, "http://x");
    const m = /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$/.exec(req.headers.authorization || "");
    if (!m) return xml(res, 403, "<Error><Code>AccessDenied</Code></Error>");
    const headers = Object.fromEntries(m[4].split(";").map((h) => [h, req.headers[h]]));
    const want = signV4({ method: req.method, path: u.pathname, query: [...u.searchParams.entries()], headers, payloadHash: req.headers["x-amz-content-sha256"],
                          accessKeyId: m[1], secretAccessKey: secret, region: m[3], date: req.headers["x-amz-date"] });
    if (want.signature !== m[5] || sha(body) !== req.headers["x-amz-content-sha256"]) return xml(res, 403, "<Error><Code>SignatureDoesNotMatch</Code><Message>no</Message></Error>");
    const [, bucket, ...rest] = u.pathname.split("/");
    const key = decodeURIComponent(rest.join("/")), q = u.searchParams;
    log.push(`${req.method} ${key}${q.has("uploads") ? "?uploads" : q.has("partNumber") ? `?part=${q.get("partNumber")}` : q.has("uploadId") ? "?uploadId" : q.has("list-type") ? "?list" : ""}`);
    if (bucket !== "backups") return xml(res, 404, "<Error><Code>NoSuchBucket</Code></Error>");
    if (req.method === "GET" && q.get("list-type") === "2") {
      const all = [...objects.keys()].filter((k) => k.startsWith(q.get("prefix") || "")).sort();
      const from = Number(q.get("continuation-token") || 0), page = all.slice(from, from + 2), more = from + 2 < all.length;
      return xml(res, 200, `<ListBucketResult>${page.map((k) => `<Contents><Key>${k}</Key><LastModified>2026-11-19T12:00:00.000Z</LastModified><Size>${objects.get(k).length}</Size></Contents>`).join("")}<IsTruncated>${more}</IsTruncated>${more ? `<NextContinuationToken>${from + 2}</NextContinuationToken>` : ""}</ListBucketResult>`);
    }
    if (req.method === "POST" && q.has("uploads")) { const id = randomBytes(6).toString("hex"); uploads.set(id, { key, parts: new Map() }); return xml(res, 200, `<InitiateMultipartUploadResult><UploadId>${id}</UploadId></InitiateMultipartUploadResult>`); }
    if (req.method === "PUT" && q.has("partNumber")) {
      const up = uploads.get(q.get("uploadId"));
      if (!up) return xml(res, 404, "<Error><Code>NoSuchUpload</Code></Error>");
      if (failPart && Number(q.get("partNumber")) === failPart) return xml(res, 400, "<Error><Code>EntityTooSmall</Code><Message>nope</Message></Error>");
      const etag = `"${createHash("md5").update(body).digest("hex")}"`;
      up.parts.set(Number(q.get("partNumber")), { body, etag });
      res.writeHead(200, { etag }); return res.end();
    }
    if (req.method === "POST" && q.has("uploadId")) {
      const up = uploads.get(q.get("uploadId"));
      const nums = [...body.toString().matchAll(/<PartNumber>(\d+)<\/PartNumber><ETag>([^<]+)<\/ETag>/g)];
      if (!up || nums.some(([, n, e]) => up.parts.get(Number(n))?.etag !== e.replace(/&quot;/g, '"'))) return xml(res, 400, "<Error><Code>InvalidPart</Code></Error>");
      objects.set(up.key, Buffer.concat(nums.map(([, n]) => up.parts.get(Number(n)).body)));
      uploads.delete(q.get("uploadId"));
      return xml(res, 200, `<CompleteMultipartUploadResult><Key>${up.key}</Key></CompleteMultipartUploadResult>`);
    }
    if (req.method === "DELETE" && q.has("uploadId")) { uploads.delete(q.get("uploadId")); res.writeHead(204); return res.end(); }
    if (req.method === "PUT") { objects.set(key, body); res.writeHead(200, { etag: '"x"' }); return res.end(); }
    if (req.method === "DELETE") { objects.delete(key); res.writeHead(204); return res.end(); }
    if (req.method === "GET") {
      const o = objects.get(key);
      if (!o) return xml(res, 404, "<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>");
      const r = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range || "");
      if (r) { const part = o.subarray(Number(r[1]), Number(r[2]) + 1); res.writeHead(206, { "content-length": part.length }); return res.end(part); }
      res.writeHead(200, { "content-length": o.length }); return res.end(o);
    }
    xml(res, 405, "<Error><Code>MethodNotAllowed</Code></Error>");
  });
  return new Promise((done) => server.listen(0, "127.0.0.1", () => done({ server, objects, uploads, log, seen, secret, endpoint: `http://127.0.0.1:${server.address().port}` })));
}

test("S3: one PUT when it's small, parts when it isn't, ranges and lists; a failed upload is aborted", async (t) => {
  const s = await fakeS3();
  t.after(() => s.server.close());
  const c = new S3({ endpoint: s.endpoint, bucket: "backups", accessKeyId: "AKIDTEST", secretAccessKey: s.secret, retryMs: 1 });
  assert.equal(c.region, "us-east-1");
  assert.equal(c.style, "path");
  const small = randomBytes(1000);
  assert.deepEqual(await c.upload("a/small.abk", [small], { partSize: 8192 }), { size: 1000, parts: 1 });
  const big = randomBytes(50000);
  const up = await c.upload("a/big file.abk", [big.subarray(0, 7000), big.subarray(7000, 30000), big.subarray(30000)], { partSize: 8192 });
  assert.deepEqual(up, { size: 50000, parts: 7 });
  assert.deepEqual(s.objects.get("a/big file.abk"), big);
  assert.deepEqual(await c.get("a/big file.abk", { range: [10, 19] }), big.subarray(10, 20));
  assert.deepEqual(await drain(await c.getStream("a/small.abk")), small);
  for (const k of ["a/c", "a/d", "a/e"]) await c.put(k, Buffer.from(k));
  assert.deepEqual((await c.list("a/")).map((o) => o.key), ["a/big file.abk", "a/c", "a/d", "a/e", "a/small.abk"]);      // three pages
  await c.del("a/c");
  assert.equal(s.objects.has("a/c"), false);
  await assert.rejects(c.get("a/nope"), /404 NoSuchKey/);
  // a wrong secret: the server says no, and it isn't retried
  const n = s.seen.requests;
  const wrong = new S3({ endpoint: s.endpoint, bucket: "backups", accessKeyId: "AKIDTEST", secretAccessKey: "not-the-secret", retryMs: 1 });
  await assert.rejects(wrong.put("x", Buffer.from("x")), /403 SignatureDoesNotMatch/);
  assert.equal(s.seen.requests, n + 1);

  const f = await fakeS3({ failPart: 2 });
  t.after(() => f.server.close());
  const c2 = new S3({ endpoint: f.endpoint, bucket: "backups", accessKeyId: "AKIDTEST", secretAccessKey: f.secret, retryMs: 1 });
  await assert.rejects(c2.upload("broken.abk", [randomBytes(30000)], { partSize: 8192 }), /EntityTooSmall/);
  assert.equal(f.uploads.size, 0, "the multipart upload was aborted");
  assert.ok(f.log.includes("DELETE broken.abk?uploadId"));
  assert.equal(f.objects.size, 0);
});

// ------------------------------------------------------------------ the engine, end to end

test("local disk: back up, keep the last N, list with manifests, verify, stage the gate, swap it in", async () => {
  const { home, data } = fakeHome();
  const { e, clock, bell } = engine(home);
  const disk = tmp("disk");
  const folder = join(disk, "aegis");
  // no target before a passphrase
  await assert.rejects(e.setConfig({ targets: [{ kind: "local", path: folder }] }), /passphrase first/);
  await assert.rejects(e.setConfig({ passphrase: "short" }), /10 characters/);
  const v = await e.setConfig({ passphrase: PASS, notify: { success: true }, targets: [{ kind: "local", name: "USB disk", path: folder, keep: { last: 2 } }] });
  assert.equal(v.passphrase.set, true);
  assert.equal(JSON.stringify(v).includes(PASS), false, "the passphrase never comes back");
  assert.equal(statSync(join(data, "backups.json")).mode & 0o777, 0o600);
  assert.ok(existsSync(join(folder, MARKER)));
  const id = v.targets[0].id;
  writeFileSync(join(folder, "someone-elses.abk"), "not ours");        // never deleted

  const names = [];
  for (let i = 0; i < 3; i++) {
    clock.t = T0 + i * DAY;
    const job = await finished(e.run());
    assert.equal(job.state, "done", job.error);
    names.push(job.result.results[0].file);
  }
  const files = readdirSync(folder).filter((f) => f.endsWith(".abk")).sort();
  assert.deepEqual(files, [...names.slice(1), "someone-elses.abk"].sort());
  assert.equal(statSync(join(folder, names[2])).mode & 0o777, 0o600);
  assert.match(names[2], /^aegis-pi-test-20261121T120000Z-[0-9a-f]{8}-[0-9a-f]{4}\.abk$/);
  assert.equal(parseName(names[2]).time, T0 + 2 * DAY);
  const last = e.cfg.targets[0].last;
  assert.equal(last.ok, true);
  assert.equal(last.removed, 1);
  assert.ok(bell.notes.some((n) => n.title === "Backed up to USB disk"));

  // what's in it: the gate, without what's rebuilt by itself
  const got = await openAbk(readFileSync(join(folder, names[2])));
  const keys = [...got.keys()];
  assert.equal(keys[0], "manifest.json");
  assert.equal(keys.at(-1), "summary.json");
  for (const k of ["gate/config.json", "gate/secret.key", "gate/data/state.json", "gate/data/themes/midnight/theme.css", "gate/data/fleet/id_ed25519",
                   "gate/data/addons/notes/index.js", "gate/data/audit.log", "gate/data/empty-dir", "gate/data/shield/state.json"]) assert.ok(got.has(k), k);
  for (const k of ["gate/data/audit.log.1", "gate/data/favicons/8080", "gate/data/update/new.tgz", "gate/data/fleet/clone-1700000000.tgz",
                   "gate/data/addons/notes/versions/1.0.0/index.js", "gate/data/runtime.json", "gate/data/uptime.json.tmp", "gate/data/state.json.tmp.1234",
                   "gate/data/shield/feeds/firehol.txt", "gate/data/apps/notes/compose.yml", "gate/data/backups.json.tmp"]) assert.ok(!got.has(k), k);
  assert.ok(got.has("gate/data/backups.json"), "its own settings come along");
  assert.equal(got.get("gate/data/current-state").linkname, "state.json");
  assert.equal(got.get("gate/secret.key").mode & 0o777, 0o600);
  const manifest = JSON.parse(got.get("manifest.json").data);
  assert.equal(manifest.gate.version, "9.9.9");
  assert.equal(manifest.sources[0].kind, "gate");
  const summary = JSON.parse(got.get("summary.json").data);
  assert.equal(summary.skipped.length, 0);

  // the list, each with its manifest, read from the first chunk alone
  const list = await e.listTarget(id);
  assert.equal(list.length, 3);
  const mine = list.filter((x) => x.own);
  assert.equal(mine.length, 2);
  assert.equal(mine[0].name, names[2]);
  assert.equal(mine[0].manifest.version, "9.9.9");
  assert.equal(mine[0].manifest.host, "pi-test");
  assert.ok(list.find((x) => x.name === "someone-elses.abk").manifest.error);

  // verify: every chunk, every file
  const ver = await finished(e.verify({ target: id, name: names[2] }));
  assert.equal(ver.state, "done", ver.error);
  assert.equal(ver.result.ok, true);
  assert.equal(ver.result.files, summary.files);
  // a flipped byte in the file is found
  const broken = readFileSync(join(folder, names[1])); broken[broken.length - 30] ^= 1;
  writeFileSync(join(folder, names[1]), broken);
  const ver2 = await finished(e.verify({ target: id, name: names[1] }));
  assert.equal(ver2.state, "error");
  assert.match(ver2.error, /damaged|cut short/);

  // the gate: staged next to it, never over it
  const st = await finished(e.restore({ target: id, name: names[2], what: "gate" }));
  assert.equal(st.state, "done", st.error);
  const staged = st.result.staged;
  assert.ok(staged.startsWith(join(home, "restores")));
  assert.equal(readFileSync(join(staged, "gate/data/state.json"), "utf8"), '{"auth":{"username":"bob"}}');
  assert.deepEqual(readFileSync(join(staged, "gate/secret.key")), readFileSync(join(home, "secret.key")));
  assert.equal(statSync(join(staged, "gate/secret.key")).mode & 0o777, 0o600);
  assert.ok(existsSync(join(staged, "gate/data/empty-dir")));
  assert.match(readFileSync(join(staged, "README.txt"), "utf8"), /aegis backups restore --staged/);
  assert.equal(st.result.command, `aegis backups restore --staged ${staged}`);

  // what `aegis backups restore --staged` does once the gate is stopped
  writeFileSync(join(data, "state.json"), '{"auth":{"username":"changed since"}}');
  const sw = swapGate({ home, staged, now: T0 + 3 * DAY });
  assert.equal(readFileSync(join(home, "data/state.json"), "utf8"), '{"auth":{"username":"bob"}}');
  assert.equal(readFileSync(join(sw.kept, "data/state.json"), "utf8"), '{"auth":{"username":"changed since"}}');
  assert.ok(existsSync(join(home, "data/apps/notes/compose.yml")), "the apps stay where they are");
  assert.equal(statSync(join(home, "data")).mode & 0o777, 0o700);
  assert.throws(() => swapGate({ home, staged: tmp("empty") }), /doesn't hold a staged gate/);

  // a disk that isn't mounted: the folder is there, its marker isn't
  rmSync(join(folder, MARKER));
  const j = await finished(e.run());
  assert.equal(j.state, "error");
  assert.match(j.error, /is the disk mounted/);
  assert.ok(bell.notes.some((n) => n.key === `backups-${id}` && n.level === "warn"));
});

test("another machine, another passphrase: a backup opens only with its own, given or stored", async () => {
  const { home } = fakeHome();
  const disk = tmp("disk");
  const { e } = engine(home);
  const v = await e.setConfig({ passphrase: PASS, targets: [{ kind: "local", path: disk }] });
  const job = await finished(e.run());
  const name = job.result.results[0].file;
  // a new gate on a new machine, pointed at the same disk, with a passphrase of its own
  const other = fakeHome();
  const { e: e2 } = engine(other.home);
  const v2 = await e2.setConfig({ passphrase: "an entirely different one", targets: [{ kind: "local", path: disk }] });
  const t2 = v2.targets[0].id;
  const bad = await finished(e2.verify({ target: t2, name }));
  assert.equal(bad.state, "error");
  assert.match(bad.error, /None of the passphrases set here opens this backup/);
  const wrong = await finished(e2.verify({ target: t2, name, passphrase: "still not it at all" }));
  assert.match(wrong.error, /That passphrase doesn't open this backup/);
  const good = await finished(e2.verify({ target: t2, name, passphrase: PASS }));
  assert.equal(good.state, "done", good.error);
  // changing the passphrase here keeps the old one for the old backups
  await e.setConfig({ passphrase: "a brand new passphrase" });
  assert.equal(e.cfg.keys.length, 2);
  const again = await finished(e.verify({ target: v.targets[0].id, name }));
  assert.equal(again.state, "done", again.error);
  // and the command line opens the file with no gate at all
  const r = await stageFromFile({ file: join(disk, name), home: other.home, passphrase: PASS, now: T0 });
  assert.equal(readFileSync(join(r.staged, "gate/data/state.json"), "utf8"), '{"auth":{"username":"bob"}}');
  await assert.rejects(stageFromFile({ file: join(disk, name), home: other.home, passphrase: "nope nope nope", now: T0 + 1000 }), /doesn't open/);
});

test("S3 target: a multipart backup, listed, verified and restored through the fake server; keys never come back", async (t) => {
  const s = await fakeS3();
  t.after(() => s.server.close());
  const { home } = fakeHome();
  writeFileSync(join(home, "data", "big.bin"), randomBytes(60000));        // enough for several 8 KiB parts
  const { e, clock } = engine(home);
  const v = await e.setConfig({ passphrase: PASS, targets: [{ kind: "s3", name: "B2", endpoint: s.endpoint, bucket: "backups", prefix: "pi", accessKeyId: "AKIDEXAMPLEKEY1",
                                                             secretAccessKey: s.secret, keep: { last: 1 } }] });
  const tv = v.targets[0];
  assert.equal(tv.prefix, "pi/");
  assert.equal(tv.accessKeyId, "AKID…KEY1");
  assert.equal(tv.secretAccessKey, maskSecret(s.secret));
  assert.equal(JSON.stringify(v).includes(s.secret), false);
  // sent back as shown: unchanged
  await e.setConfig({ targets: [{ ...tv, name: "Backblaze" }] });
  assert.equal(e.cfg.targets[0].secretAccessKey, s.secret);
  assert.equal(e.cfg.targets[0].accessKeyId, "AKIDEXAMPLEKEY1");
  assert.equal(e.cfg.targets[0].name, "Backblaze");
  assert.equal((await e.testTarget(tv.id)).ok, true);

  const job = await finished(e.run({ target: tv.id }));
  assert.equal(job.state, "done", job.error);
  const name = job.result.results[0].file;
  assert.ok(s.objects.has(`pi/${name}`));
  assert.ok(s.log.filter((l) => l.startsWith(`PUT pi/${name}?part=`)).length >= 5, "uploaded in parts");
  clock.t += 3600e3;
  const job2 = await finished(e.run({ target: tv.id }));
  const name2 = job2.result.results[0].file;
  assert.deepEqual([...s.objects.keys()], [`pi/${name2}`], "keeps the last one");
  const list = await e.listTarget(tv.id);
  assert.equal(list.length, 1);
  assert.equal(list[0].manifest.host, "pi-test");
  const ver = await finished(e.verify({ target: tv.id, name: name2 }));
  assert.equal(ver.state, "done", ver.error);
  const st = await finished(e.restore({ target: tv.id, name: name2, what: "gate" }));
  assert.equal(st.state, "done", st.error);
  assert.deepEqual(readFileSync(join(st.result.staged, "gate/data/big.bin")), readFileSync(join(home, "data", "big.bin")));
  // a key that's wrong now: the run fails and says why
  await e.setConfig({ targets: [{ ...e.targetView(e.cfg.targets[0]), secretAccessKey: "a-different-secret-entirely" }] });
  const bad = await finished(e.run());
  assert.equal(bad.state, "error");
  assert.match(bad.error, /SignatureDoesNotMatch/);
});

test("SSH target: streamed through the runner (bash here, ssh in the gate), listed, pruned; a far side that fails is reported", async () => {
  const { home } = fakeHome();
  const remote = tmp("remote");
  const commands = [];
  let breakIt = false;
  const sshRun = async (machine, command, opts) => {
    commands.push({ machine, command });
    if (breakIt && /cat >/.test(command)) return spawnStream(["bash", "-c", "head -c 1000 >/dev/null; echo 'disk full' >&2; exit 3"], opts);
    return spawnStream(["bash", "-c", command], { ...opts, env: { ...process.env, HOME: remote } });
  };
  const fleet = { need() {}, enabled: () => true, list: () => [{ id: "m-0123456789", name: "nas" }],
                  get(id) { if (id !== "m-0123456789") throw new Error("No such machine."); return { id, name: "nas" }; } };
  const { e, clock } = engine(home, { fleet, sshRun });
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "ssh", machine: "m-9999999999" }] }), /No such machine/);
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "ssh", machine: "m-0123456789", path: "~/a b" }] }), /The folder there/);
  const v = await e.setConfig({ passphrase: PASS, targets: [{ kind: "ssh", machine: "m-0123456789", path: "~/aegis-backups", keep: { last: 2 } }] });
  const id = v.targets[0].id;
  assert.equal(v.targets[0].machineName, "nas");
  assert.equal((await e.testTarget(id)).ok, true);
  for (let i = 0; i < 3; i++) {
    clock.t = T0 + i * DAY;
    const job = await finished(e.run());
    assert.equal(job.state, "done", job.error);
  }
  const there = readdirSync(join(remote, "aegis-backups")).sort();
  assert.equal(there.length, 2);
  assert.equal(there.some((f) => f.endsWith(".part")), false);
  assert.equal(statSync(join(remote, "aegis-backups", there[0])).mode & 0o777, 0o600);
  assert.ok(commands.every((c) => c.machine === "m-0123456789"));
  assert.ok(commands.some((c) => c.command.includes(`"$HOME"/'aegis-backups'`)), "the folder is quoted, ~ is $HOME");
  const list = await e.listTarget(id);
  assert.equal(list[0].manifest.host, "pi-test");
  const ver = await finished(e.verify({ target: id, name: list[0].name }));
  assert.equal(ver.state, "done", ver.error);
  // the far side gives up mid-stream
  breakIt = true;
  const bad = await finished(e.run());
  assert.equal(bad.state, "error");
  assert.match(bad.error, /disk full|exit 3/);
  breakIt = false;
  assert.equal(readdirSync(join(remote, "aegis-backups")).length, 2);
  await e.removeBackup(id, list[1].name);
  assert.equal(readdirSync(join(remote, "aegis-backups")).length, 1);
});

// ------------------------------------------------------------------ the apps

// The App Store's surface that backups use, with every stop and start written down.
function fakeStore(home, ids, { hints = {}, running = new Set(ids), onOp = null } = {}) {
  const calls = [];
  const store = {
    appsDir: join(home, "data", "apps"), docker: "docker", busy: new Map(),
    entries: new Map(ids.map((id) => [id, { id, name: id[0].toUpperCase() + id.slice(1), ...(hints[id] ? { backup: hints[id] } : {}) }])),
    appDir: (id) => join(store.appsDir, id),
    records: () => ids.filter((id) => existsSync(join(store.appsDir, id, "app.json"))).map((id) => ({ id, state: "installed" })),
    status: async (id) => ({ state: running.has(id) ? "running" : "stopped" }),
    detect: async () => ({ ok: true }),
    exec: async (argv) => { calls.push(`exec:${argv.slice(0, 3).join(" ")}`); return { code: 0, stdout: "", stderr: "" }; },
    stop: async (id) => op("stop", id),
    start: async (id) => op("start", id),
  };
  function op(kind, id) {
    calls.push(`${kind}:${id}`);
    if (kind === "stop") running.delete(id); else running.add(id);
    onOp?.(kind, id);
    const job = { state: "done" };
    job.done = Promise.resolve(job);
    return job;
  }
  return { store, calls, running };
}
function app(home, id, files = {}) {
  const dir = join(home, "data", "apps", id);
  mkdirSync(join(dir, "data"), { recursive: true });
  writeFileSync(join(dir, "app.json"), JSON.stringify({ id, state: "installed" }));
  writeFileSync(join(dir, "compose.yml"), `services:\n  ${id}: {}\n`);
  writeFileSync(join(dir, ".env"), "SECRET_DB=abc\n", { mode: 0o600 });
  for (const [rel, body] of Object.entries(files)) { mkdirSync(join(dir, rel, ".."), { recursive: true }); writeFileSync(join(dir, rel), body); }
  return dir;
}

test("apps: stopped while copied and started straight after; a hinted one stays up; restored in place", async () => {
  const { home } = fakeHome();
  app(home, "notes", { "data/db.sqlite": "rows v1" });
  app(home, "tools", { "data/x": "stateless" });
  const { store, calls, running } = fakeStore(home, ["notes", "tools"], { hints: { tools: { stop: false } } });
  const disk = tmp("disk");
  const { e } = engine(home, { appstore: store });
  const v = await e.setConfig({ passphrase: PASS, targets: [{ kind: "local", path: disk }] });
  assert.deepEqual(v.sources.apps.map((a) => [a.id, a.include, a.stop]), [["notes", true, true], ["tools", true, false]]);
  const job = await finished(e.run());
  assert.equal(job.state, "done", job.error);
  assert.deepEqual(calls, ["stop:notes", "start:notes"]);
  assert.deepEqual(e.cfg.stopped, []);
  const name = job.result.results[0].file;
  const got = await openAbk(readFileSync(join(disk, name)));
  assert.equal(got.get("apps/notes/data/db.sqlite").data.toString(), "rows v1");
  assert.equal(got.get("apps/notes/.env").mode & 0o777, 0o600);
  assert.ok(got.has("apps/tools/compose.yml"));
  const manifest = JSON.parse(got.get("manifest.json").data);
  assert.deepEqual(manifest.apps, ["notes", "tools"]);
  assert.equal(manifest.sources.find((x) => x.app === "notes").stopped, true);
  assert.equal(manifest.sources.find((x) => x.app === "tools").stopped, false);
  // the user's word beats the hint, and an app can be left out
  await e.setConfig({ sources: { apps: { tools: { stop: true }, notes: { include: false } } } });
  calls.length = 0;
  await finished(e.run());
  assert.deepEqual(calls, ["stop:tools", "start:tools"]);
  await e.setConfig({ sources: { apps: { tools: { stop: false }, notes: { include: true } } } });

  // restore one app: unpacked beside it, stopped, swapped, started
  writeFileSync(join(home, "data/apps/notes/data/db.sqlite"), "rows v2, broken");
  writeFileSync(join(home, "data/apps/notes/data/new-file"), "made after the backup");
  calls.length = 0;
  const r = await finished(e.restore({ target: v.targets[0].id, name, what: "app:notes" }));
  assert.equal(r.state, "done", r.error);
  assert.deepEqual(calls, ["stop:notes", "start:notes"]);
  assert.equal(readFileSync(join(home, "data/apps/notes/data/db.sqlite"), "utf8"), "rows v1");
  assert.equal(existsSync(join(home, "data/apps/notes/data/new-file")), false);
  assert.deepEqual(readdirSync(join(home, "data/apps")).sort(), ["notes", "tools"], "nothing left beside it");
  assert.ok(running.has("notes"));
  const none = await finished(e.restore({ target: v.targets[0].id, name, what: "app:ghost" }));
  assert.match(none.error, /has no Ghost in it|has no ghost in it/);
});

test("apps: started again even when the copy fails half way (and after a crash, on the next start)", async () => {
  const { home } = fakeHome();
  app(home, "notes", { "data/big": randomBytes(300000) });
  let job = null;
  // the job is cancelled the moment the app has stopped: the copy fails with it stopped
  const { store, calls, running } = fakeStore(home, ["notes"], { onOp: (kind) => { if (kind === "stop") setImmediate(() => job.cancel()); } });
  const { e } = engine(home, { appstore: store });
  await e.setConfig({ passphrase: PASS, sources: { gate: false }, targets: [{ kind: "local", path: tmp("disk") }] });
  job = await e.run();
  await job.done;
  assert.equal(job.state, "cancelled");
  assert.deepEqual(calls, ["stop:notes", "start:notes"]);
  assert.ok(running.has("notes"));
  assert.deepEqual(e.cfg.stopped, []);
  assert.deepEqual(readdirSync(e.cfg.targets[0].path), [MARKER], "no half backup left");
  assert.equal(e.cfg.targets[0].last.error, "Cancelled.");

  // the gate died with an app stopped: written down, started by the next start's first ticks
  // (and tried again while Docker isn't up yet)
  e.markStopped("notes", true);
  running.delete("notes");
  const start = store.start;
  let dockerUp = false;
  store.start = async (id) => { if (!dockerUp) throw new Error("Docker isn't running yet."); return start(id); };
  const { e: again, bell } = engine(home, { appstore: store });
  assert.deepEqual(again.cfg.stopped.map((s) => s.id), ["notes"]);
  calls.length = 0;
  assert.equal(await again.tick(), null);
  assert.equal(again.cfg.stopped[0].tries, 1);
  assert.ok(bell.notes.some((n) => n.key === "backups-app-notes" && n.level === "critical"));
  dockerUp = true;
  await again.tick();
  assert.deepEqual(calls, ["start:notes"]);
  assert.deepEqual(again.cfg.stopped, []);
  assert.ok(bell.resolved.includes("backups-app-notes"));
});

test("apps: root's files are read and put back through Docker (faked: busybox's tar in and out)", async () => {
  const { home } = fakeHome();
  const dir = app(home, "vault", { "data/db/pg.conf": "conf" });
  writeFileSync(join(dir, "data/db/PG_VERSION"), "16");
  chmodSync(join(dir, "data/db/PG_VERSION"), 0o000);          // what a database container's own user leaves
  // what busybox's `tar -cf - .` gives for that folder: "./" names, a root-owned file
  const fixture = Buffer.concat([
    header({ name: "./", type: "dir", mode: 0o700 }),
    entry({ name: "./app.json", mode: 0o600 }, JSON.stringify({ id: "vault", state: "installed" })),
    entry({ name: "./compose.yml", mode: 0o600 }, "services: {}\n"),
    header({ name: "./data", type: "dir", mode: 0o755 }),
    header({ name: "./data/db", type: "dir", mode: 0o700, uid: 999, gid: 999 }),
    entry({ name: "./data/db/PG_VERSION", mode: 0o600, uid: 999, gid: 999 }, "16"),
    entry({ name: "./data/db/pg.conf", mode: 0o600, uid: 999, gid: 999 }, "conf"),
    header({ name: "./data/db/pg.link", type: "hardlink", linkname: "./data/db/pg.conf" }),
    END,
  ]);
  const argvs = [];
  let unpacked = null;
  const spawn = (argv, { stdin } = {}) => {
    argvs.push(argv);
    if (argv.includes("-cf")) return { stdout: Readable.from([fixture]), done: Promise.resolve({ code: 0, stderr: "" }), kill() {} };
    const to = argv.find((a) => a.endsWith(":/dst")).slice(0, -":/dst".length);
    const done = (async () => {
      const ex = new Extractor(to);
      unpacked = [];
      for await (const x of readTar(stdin)) { unpacked.push([x.name, x.uid]); await ex.add(x); }
      await ex.finish();
      return { code: 0, stderr: "" };
    })();
    return { stdout: Readable.from([]), done, kill() {} };
  };
  const { store, calls } = fakeStore(home, ["vault"]);
  const disk = tmp("disk");
  const { e } = engine(home, { appstore: store, spawn });
  const v = await e.setConfig({ passphrase: PASS, sources: { gate: false }, targets: [{ kind: "local", path: disk }] });
  const job = await finished(e.run());
  assert.equal(job.state, "done", job.error);
  assert.deepEqual(argvs[0], ["docker", "run", "--rm", "--network", "none", "-v", `${dir}:/src:ro`, "busybox:stable", "tar", "-C", "/src", "-cf", "-", "."]);
  const name = job.result.results[0].file;
  const got = await openAbk(readFileSync(join(disk, name)));
  assert.equal(got.get("apps/vault/data/db/PG_VERSION").data.toString(), "16");
  assert.equal(got.get("apps/vault/data/db/PG_VERSION").uid, 999);
  assert.equal(got.get("apps/vault/data/db/pg.link").linkname, "apps/vault/data/db/pg.conf");
  assert.equal(JSON.parse(got.get("manifest.json").data).sources[0].via, "docker");
  assert.deepEqual(calls, ["stop:vault", "start:vault"]);

  calls.length = 0;
  const r = await finished(e.restore({ target: v.targets[0].id, name, what: "app:vault" }));
  assert.equal(r.state, "done", r.error);
  const last = argvs.at(-1);
  assert.deepEqual(last.slice(0, 6), ["docker", "run", "-i", "--rm", "--network", "none"]);
  assert.deepEqual(last.slice(-6), ["busybox:stable", "tar", "-xpf", "-", "-C", "/dst"]);
  assert.ok(unpacked.some(([n, uid]) => n === "data/db/PG_VERSION" && uid === 999), "owners go to Docker's tar as they were");
  assert.equal(readFileSync(join(dir, "data/db/PG_VERSION"), "utf8"), "16");
  assert.deepEqual(calls, ["stop:vault", "start:vault"]);
});

// ------------------------------------------------------------------ the schedule

test("schedule: daily and weekly slots in UTC and across a DST change; due, retried, caught up", async () => {
  const daily = { every: "daily", at: "03:30", day: 0 };
  const now = Date.UTC(2026, 10, 19, 12, 0);                 // Thursday 19 Nov 2026, 12:00 UTC
  assert.equal(prevSlot(daily, now, "UTC"), Date.UTC(2026, 10, 19, 3, 30));
  assert.equal(nextSlot(daily, now, "UTC"), Date.UTC(2026, 10, 20, 3, 30));
  assert.equal(prevSlot(daily, Date.UTC(2026, 10, 19, 3, 29), "UTC"), Date.UTC(2026, 10, 18, 3, 30));
  assert.equal(prevSlot(daily, Date.UTC(2026, 10, 19, 3, 30), "UTC"), Date.UTC(2026, 10, 19, 3, 30));
  const weekly = { every: "weekly", at: "02:15", day: 0 };   // Sundays
  assert.equal(prevSlot(weekly, now, "UTC"), Date.UTC(2026, 10, 15, 2, 15));
  assert.equal(nextSlot(weekly, now, "UTC"), Date.UTC(2026, 10, 22, 2, 15));
  assert.equal(prevSlot({ every: "manual" }, now, "UTC"), null);
  // New York: 03:30 is 08:30 UTC in winter, 07:30 in summer; 8 March 2026 springs forward
  assert.equal(nextSlot(daily, Date.UTC(2026, 2, 7, 12), "America/New_York"), Date.UTC(2026, 2, 8, 7, 30));
  assert.equal(nextSlot(daily, Date.UTC(2026, 2, 6, 12), "America/New_York"), Date.UTC(2026, 2, 7, 8, 30));
  assert.equal(zonedTime(2026, 11, 1, 1, 30, "America/New_York"), Date.UTC(2026, 10, 1, 5, 30));   // the first 1:30 of the fall-back night
  assert.equal(zonedTime(2026, 7, 1, 12, 0, "Europe/Berlin"), Date.UTC(2026, 6, 1, 10, 0));

  const { home } = fakeHome();
  const { e, clock } = engine(home, { t: now });
  await e.setConfig({ passphrase: PASS, tz: "UTC", targets: [{ kind: "local", path: tmp("disk"), schedule: { every: "daily", at: "03:30" } }] });
  const t = () => e.cfg.targets[0];
  assert.equal(e.isDue(t(), now + 3600e3), false, "made after today's slot");
  assert.equal(await e.tick(), null);
  clock.t = Date.UTC(2026, 10, 20, 3, 31);
  assert.equal(e.isDue(t(), clock.t), true);
  const job = await e.tick();
  await job.done;
  assert.equal(job.state, "done", job.error);
  assert.equal(t().last.reason, "schedule");
  assert.equal(t().last.slot, Date.UTC(2026, 10, 20, 3, 30));
  assert.equal(await e.tick(), null, "once per slot");
  // failures: tried again after half an hour, three times in all
  t().last = { at: clock.t, ok: false, error: "x", slot: Date.UTC(2026, 10, 20, 3, 30), tries: 1 };
  assert.equal(e.isDue(t(), clock.t + 10 * 60e3), false);
  assert.equal(e.isDue(t(), clock.t + 31 * 60e3), true);
  t().last.tries = 3;
  assert.equal(e.isDue(t(), clock.t + 31 * 60e3), false);
  // the gate was down for three days: one run when it's back, not three
  assert.equal(e.isDue(t(), Date.UTC(2026, 10, 23, 9, 0)), true);
  // weekly, off, manual
  await e.setConfig({ targets: [{ ...e.targetView(t()), schedule: { every: "manual" } }] });
  assert.equal(e.isDue(t(), Date.UTC(2026, 11, 30)), false);
  assert.equal(e.targetView(t()).next, null);
});

test("retention: the newest N, the newest of each of the last days and weeks", () => {
  const list = [];
  for (let d = 0; d < 30; d++) for (const h of [3, 15]) list.push({ name: `b-${d}-${h}`, time: Date.UTC(2026, 9, 1 + d, h) });
  const keep = pickKeep(list, { last: 3, daily: 4, weekly: 2 }, "UTC");
  // b-<d>-<h> is 1+d October at h:00. The newest three: 30 Oct 15:00 and 03:00, 29 Oct 15:00; the days:
  // 30, 29, 28, 27 Oct (15:00 each); the weeks: Mon 26 Oct's (30 Oct) and Mon 19 Oct's (Sunday 25 Oct, b-24)
  assert.deepEqual([...keep].sort(), ["b-24-15", "b-26-15", "b-27-15", "b-28-15", "b-29-15", "b-29-3"]);
  assert.deepEqual([...pickKeep(list, { last: 1 }, "UTC")], ["b-29-15"]);
  assert.equal(pickKeep([], { last: 5 }).size, 0);
  const n = backupName({ host: "My Pi.local", gateId: "0a1b2c3d", t: Date.UTC(2026, 10, 19, 3, 30, 5) });
  assert.match(n, /^aegis-my-pi-local-20261119T033005Z-0a1b2c3d-[0-9a-f]{4}\.abk$/);
  assert.deepEqual(parseName(n), { host: "my-pi-local", gateId: "0a1b2c3d", time: Date.UTC(2026, 10, 19, 3, 30, 5) });
  assert.equal(parseName("whatever.abk").time, null);
});

test("command line, no gate running: a backup file unpacked with its passphrase, then swapped in", async () => {
  const { home } = fakeHome();
  const disk = tmp("disk");
  const { e } = engine(home);
  await e.setConfig({ passphrase: PASS, targets: [{ kind: "local", path: disk }] });
  const name = (await finished(e.run())).result.results[0].file;
  // a new machine: an empty gate of its own (no control socket: nothing is running)
  const fresh = tmp("fresh");
  mkdirSync(join(fresh, "data"));
  writeFileSync(join(fresh, "data", "state.json"), '{"fresh":true}');
  const cli = (args, input) => execFileSync(process.execPath, [join(import.meta.dirname, "..", "bin", "cli.mjs"), ...args],
                                            { input, env: { ...process.env, AEGIS_HOME: fresh }, encoding: "utf8" });
  assert.throws(() => cli(["backups-extract", join(disk, name)], "the wrong passphrase"), (err) => err.status === 1 && /doesn't open/.test(err.stdout));
  const staged = cli(["backups-extract", join(disk, name)], PASS + "\n").trim();
  assert.ok(staged.startsWith(join(fresh, "restores")), staged);
  assert.match(cli(["backups-swap", staged]), /in place; what was there is in .*before-restore-/);
  assert.equal(readFileSync(join(fresh, "data", "state.json"), "utf8"), '{"auth":{"username":"bob"}}');
  assert.deepEqual(readFileSync(join(fresh, "secret.key")), readFileSync(join(home, "secret.key")));
  const kept = readdirSync(fresh).find((f) => f.startsWith("before-restore-"));
  assert.equal(readFileSync(join(fresh, kept, "data", "state.json"), "utf8"), '{"fresh":true}');
});

// ------------------------------------------------------------------ settings and the API

test("settings: folders are checked, sources and targets validated, secrets stay in data/backups.json", async () => {
  const { home } = fakeHome();
  const ok = tmp("photos");
  for (const bad of ["/", "/etc", "/etc/ssh", "/home", "/usr/lib", "relative/path", "/mnt", "/proc/1", "/var/lib/docker/x", "/tmp/../etc", `${home}/data`]) {
    assert.throws(() => cleanFolder(bad, { home, userHome: "/home/bob" }), Error, bad);
  }
  assert.throws(() => cleanFolder("/home/bob", { home, userHome: "/home/bob" }), /whole home/);
  assert.equal(cleanFolder("~/Photos", { home, userHome: "/home/bob" }), "/home/bob/Photos");
  assert.equal(cleanFolder("/run/media/bob/disk", { home }), "/run/media/bob/disk");
  assert.equal(cleanFolder(ok, { home }), ok);
  const skip = gateSkipper();
  assert.equal(skip("apps"), true);
  assert.equal(skip("fleet/clone-123"), true);
  assert.equal(skip("fleet/id_ed25519"), false);
  assert.equal(skip("addons/x/versions"), true);
  assert.equal(skip("addons/x/data/versions.json"), false);
  assert.equal(skip("deep/in/there/file.tmp.99"), true);

  const { e } = engine(home);
  await assert.rejects(e.setConfig({ bogus: 1 }), /isn't a backup setting/);
  await assert.rejects(e.setConfig({ passphrase: PASS, compression: 12 }), /compression/);
  await assert.rejects(e.setConfig({ passphrase: PASS, tz: "Mars/Olympus" }), /isn't a time zone/);
  await assert.rejects(e.setConfig({ passphrase: PASS, sources: { folders: ["/etc"] } }), /system folder/);
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "ftp" }] }), /kind is one of/);
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "local", path: join(tmp("x"), "no", "parent") }] }), /isn't there/);
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "local", path: tmp("d"), schedule: { every: "hourly" } }] }), /every is one of/);
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "local", path: tmp("d"), keep: { last: 0 } }] }), /keep.last/);
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "s3", endpoint: "ftp://x", bucket: "b", accessKeyId: "a", secretAccessKey: "s" }] }), /endpoint/);
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "s3", endpoint: "https://s3.example.com/path", bucket: "b", accessKeyId: "a", secretAccessKey: "s" }] }), /no path/);
  await assert.rejects(e.setConfig({ passphrase: PASS, targets: [{ kind: "s3", endpoint: "https://s3.example.com", bucket: "bkt", accessKeyId: "a" }] }), /secret key/);
  const v = await e.setConfig({ passphrase: PASS, tz: "Europe/Berlin", sources: { folders: [ok] },
                                targets: [{ kind: "s3", endpoint: "https://s3.us-west-004.backblazeb2.com", bucket: "my-bucket", accessKeyId: "0041234567890abc", secretAccessKey: "K004superSecretValueHere" }] });
  assert.equal(v.targets[0].region, "us-west-004");
  assert.equal(v.targets[0].style, "path");
  assert.equal(v.sources.folders[0], ok);
  const stored = readFileSync(join(home, "data/backups.json"), "utf8");
  assert.ok(stored.includes("K004superSecretValueHere") && stored.includes(PASS));
  const shown = JSON.stringify(await e.overview());
  assert.equal(shown.includes("K004superSecretValueHere"), false);
  assert.equal(shown.includes(PASS), false);
  // the whole view sent back changes nothing
  const again = await e.setConfig(JSON.parse(shown));
  assert.equal(e.cfg.targets[0].secretAccessKey, "K004superSecretValueHere");
  assert.equal(e.cfg.keys.length, 1);
  assert.equal(again.tz, "Europe/Berlin");
});

test("routes: the calls, their errors, and the audit trail", async () => {
  const { home } = fakeHome();
  const { e } = engine(home);
  const audits = [];
  const call = (method, path, body, q = "") => backupsRoute(e, { method, path, query: new URLSearchParams(q), readJson: async () => body, audit: (ev, x) => audits.push([ev, x]) });
  assert.equal((await call("GET", "/")).status, 200);
  assert.equal((await call("DELETE", "/")).status, 405);
  assert.equal((await call("GET", "/nope")).status, 404);
  assert.equal((await call("POST", "/run", {})).status, 409);                    // no passphrase yet
  const disk = tmp("disk");
  const put = await call("PUT", "/", { passphrase: PASS, targets: [{ kind: "local", path: disk }] });
  assert.equal(put.status, 200);
  assert.deepEqual(audits.at(-1), ["backups: settings changed", { changed: "passphrase,targets" }]);
  const id = put.json.targets[0].id;
  const run = await call("POST", "/run", { target: id });
  assert.equal(run.status, 200);
  assert.equal((await call("POST", "/run", {})).status, 409, "one job at a time");
  await e.job(run.json.job.id).done;
  const j = await call("GET", `/jobs/${run.json.job.id}`, null, "since=0");
  assert.equal(j.json.state, "done");
  assert.ok(j.json.lines.length > 2);
  const listed = await call("GET", `/targets/${id}/backups`);
  assert.equal(listed.status, 200);
  const name = listed.json.backups[0].name;
  assert.equal((await call("POST", "/restore", { target: id, name, what: "everything" })).status, 400);
  assert.equal((await call("POST", "/restore", { target: id, name: "../../etc/passwd", what: "gate" })).status, 400);
  assert.equal((await call("POST", "/verify", { target: "t-00000000", name })).status, 404);
  const ver = await call("POST", "/verify", { target: id, name, passphrase: "" });
  assert.equal(ver.status, 200);
  await e.job(ver.json.job.id).done;
  assert.equal((await call("POST", `/targets/${id}/test`, {})).json.ok, true);
  assert.equal((await call("DELETE", `/targets/${id}/backups/${encodeURIComponent(name)}`)).status, 200);
  assert.equal(readdirSync(disk).filter((f) => f.endsWith(".abk")).length, 0);
  assert.equal((await call("GET", "/jobs/0123456789ab")).status, 404);
  assert.ok(audits.some(([ev]) => ev === "backups: run"));
  assert.ok(audits.some(([ev, x]) => ev === "backups: backup removed" && x.name === name));
  assert.equal(JSON.stringify(audits).includes(PASS), false);
  // with an API key: reading needs "read", every change "system" (docs/API.md)
  assert.equal(scopeFor("GET", "/backups"), "read");
  assert.equal(scopeFor("GET", `/backups/targets/${id}/backups`), "read");
  for (const [m, p] of [["PUT", "/backups"], ["POST", "/backups/run"], ["POST", "/backups/restore"], ["POST", "/backups/verify"], ["DELETE", `/backups/targets/${id}/backups/x.abk`]]) {
    assert.equal(scopeFor(m, p), "system", `${m} ${p}`);
  }
});
