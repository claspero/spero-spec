"""A third implementation of a part of SPEC.md. It needs only the Python standard library.

python3 read.py vectors
"""
import hashlib
import json
import sys
from pathlib import Path

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def sha(text):
    return hashlib.sha256(text.encode()).digest()


def base58(raw):
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = ALPHABET[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def name_json(name):
    return json.dumps(name, ensure_ascii=False)


def batch_hash(m):
    lines = ["claspero batch v1", m["cluster"], m["copy"], str(m["batch"])]
    lines += [f"{i} {f['size']} {f['plain']} {f['cipher']} {f['key']} {name_json(f['name'])}" for i, f in enumerate(m["files"])]
    return sha("\n".join(lines)).hex()


def references(m):
    ref = base58(sha(f"claspero ref v1 {m['cluster']} {m['copy']} {m['batch']}"))
    return ref, base58(sha(f"claspero pay ref v1 {ref}"))


def draw(blockhash, root, files, sample):
    order, sample = list(range(files)), min(files, sample)
    for i in range(sample):
        j = i + int.from_bytes(sha(f"claspero draw v1 {blockhash} {root} {i}")[:6], "big") % (files - i)
        order[i], order[j] = order[j], order[i]
    return sorted(order[:sample])


def receipt_text(r):
    def yes(value):
        return "yes" if value else "no"

    def positions(items):
        return ", ".join(str(i + 1) for i in items) or "none"

    file_list = sha("\n".join(f"{f['hash']} {name_json(f['name'])}" for f in r["files"])).hex()
    return "\n".join([
        "Claspero receipt v1",
        "This signature does not move money.",
        "",
        f"Network: Solana {r['cluster']}",
        f"Order copy: {r['copy']}",
        f"Batch: {r['batch']}",
        f"Batch hash: {r['root']}",
        f"Lock transaction: {r['lock']}",
        f"Date: {r['date']}",
        f"Decision: {r['decision']}",
        f"Files: {len(r['files'])}",
        f"File list hash: {file_list}",
        f"Sample: {positions(r['sample'])}",
        f"Failed: {positions(r['failed'])}",
        f"Consent of people recorded: {yes(r['terms']['consent'])}",
        f"Exclusive to the buyer: {yes(r['terms']['exclusive'])}",
        f"Buyer can resell: {yes(r['terms']['resale'])}",
    ])


def same(name, a, b):
    if a != b:
        sys.exit(f"FAIL {name}")
    print(f"ok {name}")


if __name__ == "__main__":
    load = lambda name: json.loads((Path(sys.argv[1]) / f"{name}.json").read_text("utf-8"))
    batch = load("batch")
    same("batch hash", batch_hash(batch["manifest"]), batch["root"])
    same("references", references(batch["manifest"]), (batch["ref"], batch["payRef"]))
    for d in load("draw") + load("draw-edges"):
        same(f"sample of {d['sample']} from {d['files']}", draw(d["blockhash"], d["root"], d["files"], d["sample"]), d["positions"])
    for name in ("receipt", "receipt-rejected"):
        v = load(name)
        same(f"{name} text", receipt_text(v["receipt"]), v["text"])
