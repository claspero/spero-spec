// A second implementation of SPEC.md, written with node:crypto only. It must agree with every test vector.
import assert from "node:assert/strict";
import { createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, verify } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const load = async (n) => JSON.parse(await readFile(new URL(`vectors/${n}.json`, import.meta.url), "utf8"));
const sha = (v) => createHash("sha256").update(v).digest(), hex = (v) => sha(v).toString("hex"), un = (s) => Buffer.from(s, "base64url");
const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const base58 = (b) => { let n = BigInt(`0x${b.toString("hex")}`), s = ""; for (; n; n /= 58n) s = A[Number(n % 58n)] + s; for (const x of b) { if (x) break; s = `1${s}`; } return s; };
const unbase58 = (s) => { let n = 0n; for (const c of s) n = n * 58n + BigInt(A.indexOf(c)); return Buffer.from(n.toString(16).padStart(64, "0"), "hex"); };
const gcm = (key, data) => { const d = createDecipheriv("aes-256-gcm", key, Buffer.alloc(12)); d.setAuthTag(data.subarray(-16)); return Buffer.concat([d.update(data.subarray(0, -16)), d.final()]); };
/** Splits a batch file. It throws when a byte is missing or extra. */
const split = (f) => {
  assert.equal(f.subarray(0, 6).toString(), "CLSP1\n"); const n = f.readUInt32LE(6); assert.ok(n <= 4 * 1024 * 1024 && 10 + n <= f.length);
  const m = JSON.parse(f.subarray(10, 10 + n).toString()); let at = 10 + n; const data = m.files.map((e) => f.subarray(at, at += e.size)); assert.equal(at, f.length); return { m, data };
};

const unseal = (operator, sealed) => {
  const jwk = (pub) => ({ kty: "OKP", crv: "X25519", x: pub.slice(6) }); assert.equal(sealed.to, operator.pub);
  const secret = diffieHellman({ privateKey: createPrivateKey({ key: { ...jwk(operator.pub), d: operator.priv }, format: "jwk" }), publicKey: createPublicKey({ key: jwk(sealed.from), format: "jwk" }) });
  const key = Buffer.from(hkdfSync("sha256", secret, sealed.from + sealed.to, "claspero sealed v1", 32));
  return JSON.parse(gcm(key, un(sealed.data)).toString());
};
test("sealed file", async () => { const { operator, sealed, opens } = await load("sealed"); assert.deepEqual(unseal(operator, sealed), opens); });
test("changed sealed files are refused", async () => { const { operator, cases } = await load("sealed-refuse"); for (const v of cases) assert.throws(() => unseal(operator, v.sealed), undefined, v.why); });
test("batch file, keys, batch hash and references", async () => {
  const v = await load("batch"), { m, data: parts } = split(un(v.file)); assert.deepEqual(m, v.manifest);
  m.files.forEach((e, i) => {
    const data = parts[i], key = un(v.keys.keys[i]), plain = gcm(key, data);
    assert.equal(plain.toString(), v.plain[i]); assert.deepEqual([hex(plain), hex(data), hex(key)], [e.plain, e.cipher, e.key]);
  });
  const root = hex(["claspero batch v1", m.cluster, m.copy, m.batch, ...m.files.map((e, i) => `${i} ${e.size} ${e.plain} ${e.cipher} ${e.key} ${JSON.stringify(e.name)}`)].join("\n"));
  assert.equal(root, v.root); assert.equal(v.keys.root, root); assert.equal(v.lockMemo, `claspero:1:${root}`); assert.equal(v.payMemo, `claspero:pay:1:${root}`);
  assert.equal(base58(sha(`claspero ref v1 ${m.cluster} ${m.copy} ${m.batch}`)), v.ref); assert.equal(base58(sha(`claspero pay ref v1 ${v.ref}`)), v.payRef);
});
test("random sample", async () => {
  for (const d of [...await load("draw"), ...await load("draw-edges")]) {
    const all = Array.from({ length: d.files }, (_, i) => i), k = Math.min(d.sample, d.files);
    for (let i = 0; i < k; i++) { const j = i + sha(`claspero draw v1 ${d.blockhash} ${d.root} ${i}`).readUIntBE(0, 6) % (d.files - i); [all[i], all[j]] = [all[j], all[i]]; }
    assert.deepEqual(all.slice(0, k).sort((a, b) => a - b), d.positions);
  }
});
for (const name of ["receipt", "receipt-rejected"]) test(`${name}: text and signatures`, async () => {
  const { receipt: r, text } = await load(name), yes = (b) => b ? "yes" : "no", list = (a) => a.map((i) => i + 1).join(", ") || "none";
  assert.equal(["Claspero receipt v1", "This signature does not move money.", "", `Network: Solana ${r.cluster}`, `Order copy: ${r.copy}`, `Batch: ${r.batch}`, `Batch hash: ${r.root}`, `Lock transaction: ${r.lock}`, `Date: ${r.date}`, `Decision: ${r.decision}`, `Files: ${r.files.length}`, `File list hash: ${hex(r.files.map((f) => `${f.hash} ${JSON.stringify(f.name)}`).join("\n"))}`, `Sample: ${list(r.sample)}`, `Failed: ${list(r.failed)}`, `Consent of people recorded: ${yes(r.terms.consent)}`, `Exclusive to the buyer: ${yes(r.terms.exclusive)}`, `Buyer can resell: ${yes(r.terms.resale)}`].join("\n"), text);
  for (const s of [r.buyer, r.operator]) {
    const k = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: unbase58(s.address).toString("base64url") }, format: "jwk" });
    assert.ok(verify(null, Buffer.from(text), k, un(s.sig))); assert.ok(!verify(null, Buffer.from(`${text} `), k, un(s.sig)));
  }
});
test("damaged batch files are refused", async () => { for (const v of await load("batch-refuse")) assert.throws(() => split(un(v.file)), undefined, v.why); });
test("only a correct payment counts", async () => {
  const { operator, usdc, root, cases } = await load("payment"), MEMO = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
  for (const { why, transaction: { transaction: t, meta }, amount } of cases) {
    const memos = t.message.instructions.filter((i) => i.programId === MEMO), sum = (l) => l.filter((b) => b.mint === usdc && b.owner === operator).reduce((n, b) => n + BigInt(b.uiTokenAmount.amount), 0n), up = sum(meta.postTokenBalances) - sum(meta.preTokenBalances);
    assert.equal(String(!meta.err && memos.length === 1 && memos[0].parsed === `claspero:pay:1:${root}` && up > 0n ? up : 0n), amount, why);
  }
});
test("the first correct memo is the lock", async () => {
  for (const { why, transactions, lock, root } of await load("lock")) {
    const memo = (t) => t.err ? null : /(?:^|\s)claspero:1:([0-9a-f]{64})$/.exec(t.memo ?? ""), first = transactions.toReversed().find(memo);
    assert.deepEqual([first?.signature ?? null, first ? memo(first)[1] : null], [lock, root], why);
  }
});
test("the Python reader agrees with the vectors", () => {
  const dir = new URL(".", import.meta.url), r = spawnSync("python3", ["-I", "read.py", "vectors"], { cwd: dir, encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr); assert.ok(r.stdout.trim().split("\n").length > 10);
});
test("a key file must be for this batch", async () => {
  const { root, manifest, keys } = await load("batch"), accept = (k) => k.root === root && Object.entries(k.keys).every(([i, s]) => un(s).length === 32 && hex(un(s)) === manifest.files[i]?.key);
  assert.ok(accept(keys)); for (const v of await load("keys-refuse")) assert.ok(!accept(v.keys), v.why);
});
test("the USDC account of a wallet", async () => {
  const { usdc, accounts } = await load("usdc-account"), TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
  // A program address is the first hash, from 255 down, that is not a point on the ed25519 curve.
  const P = 2n ** 255n - 19n, mod = (n) => ((n % P) + P) % P, pow = (b, e) => { let r = 1n; for (b = mod(b); e; e >>= 1n) { if (e & 1n) r = r * b % P; b = b * b % P; } return r; }, D = mod(-121665n * pow(121666n, P - 2n));
  const onCurve = (h) => { const y = BigInt(`0x${Buffer.from(h).reverse().toString("hex")}`) & (2n ** 255n - 1n), x2 = mod((y * y - 1n) * pow(D * y * y + 1n, P - 2n)); return x2 === 0n || pow(x2, (P - 1n) / 2n) === 1n; };
  for (const { wallet, account } of accounts) {
    let bump = 256, h; do h = sha(Buffer.concat([...[wallet, TOKEN, usdc].map(unbase58), Buffer.from([--bump]), unbase58(PROGRAM), Buffer.from("ProgramDerivedAddress")])); while (onCurve(h));
    assert.equal(base58(h), account);
  }
});
