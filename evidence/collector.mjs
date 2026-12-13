// Disposable qualification collector for #6187. Not product code.
// Tokens: v1.<nonce>.<expUnixSeconds>.<hmacHex> where hmac = HMAC-SHA256(key, "v1.<nonce>.<exp>").
// A callback is ACCEPTED only when the token verifies, is unexpired, is bound to a nonce we fired,
// and any claimed session id equals the session id from the fire receipt (known out of band).
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const dir = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
const keyFile = path.join(dir, ".hmac-key");
const fires = path.join(dir, "fires.json"); // {nonce: sessionId}
const log = path.join(dir, "receipts.jsonl");
const MAX_BODY = 16 * 1024;

const key = fs.existsSync(keyFile) ? fs.readFileSync(keyFile) : (() => {
  const k = crypto.randomBytes(32); fs.writeFileSync(keyFile, k); return k;
})();

export function mint(nonce, exp) {
  const msg = `v1.${nonce}.${exp}`;
  return `${msg}.${crypto.createHmac("sha256", key).update(msg).digest("hex")}`;
}

function verify(token, nowSec) {
  const m = /^v1\.([A-Za-z0-9]+)\.(\d+)\.([0-9a-f]{64})$/.exec(token ?? "");
  if (!m) return { ok: false, reason: "missing_or_malformed_token" };
  const [, nonce, exp, mac] = m;
  const want = crypto.createHmac("sha256", key).update(`v1.${nonce}.${exp}`).digest();
  if (!crypto.timingSafeEqual(want, Buffer.from(mac, "hex"))) return { ok: false, reason: "bad_signature" };
  if (Number(exp) <= nowSec) return { ok: false, reason: "expired_token", nonce };
  return { ok: true, nonce };
}

function classify(req, raw) {
  const now = Math.floor(Date.now() / 1000);
  let body = null;
  try { body = JSON.parse(raw); } catch { /* prose */ }
  const auth = (req.headers.authorization ?? "").replace(/^Bearer\s+/i, "");
  const v = verify(auth, now);
  if (!v.ok) return { verdict: "untrusted", reason: v.reason, body };
  const known = JSON.parse(fs.existsSync(fires) ? fs.readFileSync(fires, "utf8") : "{}");
  const receiptSession = known[v.nonce];
  if (!receiptSession) return { verdict: "untrusted", reason: "nonce_not_fired", body };
  if (!body || typeof body !== "object") return { verdict: "untrusted", reason: "not_json", body: raw.slice(0, 200) };
  if (body.session_id && body.session_id !== receiptSession)
    return { verdict: "untrusted", reason: "session_mismatch", claimed: body.session_id, receiptSession, body };
  return { verdict: "accepted_pending_artifact_check", nonce: v.nonce, receiptSession, body };
}

if (process.argv[2] === "mint") {
  // node collector.mjs mint <nonce> <secondsFromNow>
  const exp = Math.floor(Date.now() / 1000) + Number(process.argv[4]);
  process.stdout.write(mint(process.argv[3], exp));
} else {
  http.createServer((req, res) => {
    let raw = ""; let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY) { res.writeHead(413).end(); req.destroy(); return; }
      raw += c;
    });
    req.on("end", () => {
      if (res.writableEnded) return;
      const r = req.method === "POST" && req.url === "/callback"
        ? classify(req, raw) : { verdict: "untrusted", reason: "wrong_method_or_path" };
      const entry = { received_utc: new Date().toISOString(), method: req.method, url: req.url,
        size, label: req.headers["x-qual-label"] ?? null, ...r };
      fs.appendFileSync(log, JSON.stringify(entry) + "\n");
      res.writeHead(r.verdict === "untrusted" ? 401 : 202, { "content-type": "application/json" })
        .end(JSON.stringify({ verdict: r.verdict, reason: r.reason ?? null }));
    });
  }).listen(8787, "127.0.0.1", () => console.log("collector on 127.0.0.1:8787"));
}
