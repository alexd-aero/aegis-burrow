// Backups: S3-compatible storage (AWS S3, Backblaze B2, Wasabi, MinIO, Cloudflare
// R2…) without an SDK: AWS Signature Version 4 by hand, and the handful of
// calls a backup needs (put, multipart upload, ranged get, list, delete).
//
// Every request is signed with the payload's SHA-256 (x-amz-content-sha256):
// a part is hashed before it goes, so nothing is sent "unsigned". An archive
// of unknown length is uploaded in parts as it's made: 16 MiB at first,
// doubling every 1000 parts (S3 allows 10000), so memory stays one part and a
// backup of a terabyte still fits. A small one is a single PUT.
//
// Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
// The tests check the signer against AWS's own published examples.

import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { createHash, createHmac } from "node:crypto";

export const MIN_PART = 5 * 1024 * 1024;
export const PART = 16 * 1024 * 1024;
const MAX_PART = 128 * 1024 * 1024;
const MAX_PARTS = 10000;
const MAX_BODY = 8 << 20;                     // an answer we read whole (XML) is never bigger than this

export class S3Error extends Error {
  constructor(message, status = 0, code = "") { super(message); this.status = status; this.code = code; }
}

const sha256 = (d) => createHash("sha256").update(d).digest("hex");
export const EMPTY_SHA = sha256("");
const hmac = (k, s) => createHmac("sha256", k).update(s).digest();
// RFC 3986: everything but A-Z a-z 0-9 - _ . ~ is percent-encoded, as SigV4 wants
export const rfc3986 = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
export const encodePath = (p) => p.split("/").map(rfc3986).join("/");
// 2013-05-24T00:00:00.000Z -> 20130524T000000Z
export const amzDate = (t) => new Date(t).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");

export function signingKey(secret, date, region, service) {
  return hmac(hmac(hmac(hmac(`AWS4${secret}`, date), region), service), "aws4_request");
}
export function canonicalQuery(query = []) {
  return query.map(([k, v]) => [rfc3986(String(k)), rfc3986(String(v ?? ""))])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`).join("&");
}

// One request's Authorization header. path: as it is sent (already encoded);
// query: [[key, value]] as they are (encoded here); headers: every one given
// is signed (host and x-amz-date among them); date: "20130524T000000Z".
export function signV4({ method, path, query = [], headers, payloadHash, accessKeyId, secretAccessKey, region, service = "s3", date }) {
  const day = date.slice(0, 8);
  const hs = Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v).trim().replace(/\s+/g, " ")])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const signedHeaders = hs.map(([k]) => k).join(";");
  const canonicalRequest = [method, path || "/", canonicalQuery(query), hs.map(([k, v]) => `${k}:${v}\n`).join(""), signedHeaders, payloadHash].join("\n");
  const scope = `${day}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", date, scope, sha256(canonicalRequest)].join("\n");
  const signature = createHmac("sha256", signingKey(secretAccessKey, day, region, service)).update(stringToSign).digest("hex");
  return { authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
           canonicalRequest, stringToSign, signature, signedHeaders, scope };
}

// The region a well-known endpoint names (s3.us-west-004.backblazeb2.com -> us-west-004).
export function regionOf(host) {
  const m = /^s3[.-]([a-z0-9-]+)\.(?:amazonaws\.com|backblazeb2\.com|wasabisys\.com)$/.exec(String(host || "").toLowerCase());
  return m ? m[1] : null;
}

const unxml = (s) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n))).replace(/&amp;/g, "&");
const exml = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const tag = (text, name) => { const m = new RegExp(`<${name}>([\\s\\S]*?)</${name}>`).exec(text); return m ? unxml(m[1]) : null; };
const tags = (text, name) => [...text.matchAll(new RegExp(`<${name}>([\\s\\S]*?)</${name}>`, "g"))].map((m) => m[1]);

export class S3 {
  // endpoint: https://s3.eu-central-1.wasabisys.com (http:// for a MinIO on the LAN)
  // style: "path" (https://endpoint/bucket/key) or "virtual" (https://bucket.endpoint/key)
  constructor({ endpoint, region, bucket, accessKeyId, secretAccessKey, style, now = Date.now, lookup, timeoutMs = 120e3, retryMs = 500 }) {
    const u = new URL(endpoint);
    if (!["http:", "https:"].includes(u.protocol)) throw new S3Error("The endpoint is an http(s):// address.");
    Object.assign(this, { bucket, accessKeyId, secretAccessKey, now, lookup, timeoutMs, retryMs });
    this.https = u.protocol === "https:";
    this.hostname = u.hostname.replace(/^\[|\]$/g, "");
    this.port = Number(u.port) || (this.https ? 443 : 80);
    this.hostHeader = u.host;
    this.region = region || regionOf(this.hostname) || "us-east-1";
    this.style = style || (/\.amazonaws\.com$/i.test(this.hostname) ? "virtual" : "path");
  }

  where(key = "") {
    const k = key ? `/${encodePath(key)}` : "";
    if (this.style === "virtual") return { hostname: `${this.bucket}.${this.hostname}`, host: `${this.bucket}.${this.hostHeader}`, path: k || "/" };
    return { hostname: this.hostname, host: this.hostHeader, path: `/${rfc3986(this.bucket)}${k}` };
  }

  // One signed request. body: a Buffer (or nothing). stream: hand back the
  // response itself (a GET's body) instead of reading it. Retried (3 tries)
  // when the network or the server failed, never when it said no.
  async call({ method, key = "", query = [], headers = {}, body = null, stream = false, signal, ok = [200, 204, 206] }) {
    const payload = body || Buffer.alloc(0);
    const payloadHash = sha256(payload);
    let last;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt) await new Promise((r) => setTimeout(r, this.retryMs * 2 ** (attempt - 1)));
      if (signal?.aborted) throw new S3Error("Cancelled.");
      const w = this.where(key);
      const date = amzDate(this.now());
      const h = { host: w.host, "x-amz-date": date, "x-amz-content-sha256": payloadHash, ...headers };
      if (body) h["content-length"] = String(payload.length);
      const { authorization } = signV4({ method, path: w.path, query, headers: h, payloadHash, accessKeyId: this.accessKeyId,
                                         secretAccessKey: this.secretAccessKey, region: this.region, date });
      const qs = canonicalQuery(query);
      try {
        const r = await this.send({ method, hostname: w.hostname, path: w.path + (qs ? `?${qs}` : ""), headers: { ...h, authorization }, body, stream, signal });
        if (ok.includes(r.status)) return r;
        const text = r.body ? r.body.toString("utf8") : "";
        const code = tag(text, "Code") || "", msg = tag(text, "Message") || "";
        last = new S3Error(`${method} ${key || this.bucket}: ${r.status}${code ? ` ${code}` : ""}${msg ? `: ${msg}` : ""}`, r.status, code);
        if (r.status < 500 && r.status !== 429) throw last;
      } catch (e) {
        if (e instanceof S3Error && e.status && e.status < 500 && e.status !== 429) throw e;
        if (signal?.aborted) throw new S3Error("Cancelled.");
        last = e instanceof S3Error ? e : new S3Error(`${method} ${key || this.bucket}: ${e.code || e.message}`);
      }
    }
    throw last;
  }

  send({ method, hostname, path, headers, body, stream, signal }) {
    return new Promise((done, reject) => {
      const req = (this.https ? httpsRequest : httpRequest)({ hostname, port: this.port, path, method, headers, signal,
                                                              ...(this.lookup ? { lookup: this.lookup } : {}), timeout: this.timeoutMs });
      req.on("timeout", () => req.destroy(Object.assign(new Error("timed out"), { code: "ETIMEDOUT" })));
      req.on("error", reject);
      req.on("response", (res) => {
        if (stream && res.statusCode >= 200 && res.statusCode < 300) { done({ status: res.statusCode, headers: res.headers, stream: res }); return; }
        const parts = []; let n = 0;
        res.on("data", (c) => { n += c.length; if (n <= MAX_BODY) parts.push(c); else res.destroy(new Error("The answer is too big.")); });
        res.on("end", () => done({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts) }));
        res.on("error", reject);
      });
      req.end(body || undefined);
    });
  }

  async put(key, buf, { signal } = {}) { await this.call({ method: "PUT", key, body: buf, signal }); }
  async del(key) { await this.call({ method: "DELETE", key, ok: [200, 204, 404] }); }
  async get(key, { range = null, signal } = {}) {
    const r = await this.call({ method: "GET", key, headers: range ? { range: `bytes=${range[0]}-${range[1]}` } : {}, signal });
    return r.body;
  }
  async getStream(key, { signal } = {}) { return (await this.call({ method: "GET", key, stream: true, signal })).stream; }

  // Every object under a prefix: [{key, size, modified}]
  async list(prefix = "") {
    const out = [];
    let token = null;
    for (let page = 0; page < 1000; page++) {
      const query = [["list-type", "2"], ["prefix", prefix], ...(token ? [["continuation-token", token]] : [])];
      const text = (await this.call({ method: "GET", query })).body.toString("utf8");
      for (const c of tags(text, "Contents")) {
        const key = tag(c, "Key");
        if (key != null) out.push({ key, size: Number(tag(c, "Size")) || 0, modified: Date.parse(tag(c, "LastModified") || "") || null });
      }
      if (tag(text, "IsTruncated") !== "true") break;
      token = tag(text, "NextContinuationToken");
      if (!token) break;
    }
    return out;
  }

  // An archive of any length, as it is made (an async iterable of Buffers).
  // -> {size, parts}. A failed multipart upload is aborted, so nothing half
  // made is left to be billed for.
  async upload(key, source, { partSize = PART, signal, onPart = () => {} } = {}) {
    let parts = [], len = 0, uploadId = null, size = 0;
    const done = [];
    const target = () => Math.min(MAX_PART, partSize * 2 ** Math.floor(done.length / 1000));
    const take = (k) => {
      const all = parts.length === 1 ? parts[0] : Buffer.concat(parts, len);
      const out = Buffer.from(all.subarray(0, k)), rest = all.subarray(k);
      parts = rest.length ? [rest] : []; len = rest.length;
      return out;
    };
    const send = async (buf) => {
      if (done.length >= MAX_PARTS) throw new S3Error("The archive is too big for one S3 object (10000 parts).");
      const n = done.length + 1;
      const r = await this.call({ method: "PUT", key, query: [["partNumber", String(n)], ["uploadId", uploadId]], body: buf, signal });
      const etag = r.headers.etag;
      if (!etag) throw new S3Error(`Part ${n}: the server gave no ETag.`);
      done.push({ n, etag }); size += buf.length;
      onPart(n, size);
    };
    try {
      for await (const b of source) {
        if (!b.length) continue;
        parts.push(b); len += b.length;
        while (len >= target()) {
          const buf = take(target());
          if (!uploadId) uploadId = await this.startMultipart(key, signal);
          await send(buf);
        }
      }
      const rest = take(len);
      if (!uploadId) {
        await this.put(key, rest, { signal });
        onPart(1, rest.length);
        return { size: rest.length, parts: 1 };
      }
      if (rest.length) await send(rest);
      const xml = `<CompleteMultipartUpload>${done.map((p) => `<Part><PartNumber>${p.n}</PartNumber><ETag>${exml(p.etag)}</ETag></Part>`).join("")}</CompleteMultipartUpload>`;
      const r = await this.call({ method: "POST", key, query: [["uploadId", uploadId]], body: Buffer.from(xml), headers: { "content-type": "application/xml" }, signal });
      // S3 can answer 200 and still fail the completion: the error is in the body
      const text = r.body ? r.body.toString("utf8") : "";
      if (/<Error>/.test(text)) throw new S3Error(`Completing the upload failed: ${tag(text, "Code") || ""} ${tag(text, "Message") || ""}`.trim());
      return { size, parts: done.length };
    } catch (e) {
      if (uploadId) { try { await this.call({ method: "DELETE", key, query: [["uploadId", uploadId]], ok: [200, 204, 404] }); } catch { /* it expires by itself */ } }
      throw e;
    }
  }
  async startMultipart(key, signal) {
    const r = await this.call({ method: "POST", key, query: [["uploads", ""]], signal });
    const id = tag(r.body.toString("utf8"), "UploadId");
    if (!id) throw new S3Error("The server didn't start the multipart upload (no UploadId).");
    return id;
  }
}
