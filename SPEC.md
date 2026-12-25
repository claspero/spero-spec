# Claspero file formats, version 1

This document tells you how to read and write Claspero files without the Claspero code. `vectors/` has correct examples of each format, and examples that a reader must refuse.

## Basics

- Text is UTF-8. A hash is SHA-256.
- `hex` is lower case. `b64` is base64url without padding. `base58` uses the Bitcoin alphabet.
- `json(x)` is the output of `JSON.stringify(x)` in JavaScript, for a file name.
- AES is AES-256-GCM with a 12-byte IV of zeros and a 16-byte tag at the end. **Use each AES key for one encryption only.**
- `cluster` is `mainnet` or `devnet`. The app uses `devnet`. Mainnet is in progress.
- File positions start at 0 in JSON and at 1 in the receipt text.

## Claspero key

An X25519 key pair. The public key is `clasp1` and the `b64` of the 32 key bytes. The private key is `b64` of 32 bytes. This is not a Solana wallet key.

## Sealed file

```json
{ "claspero": "sealed", "v": 1, "to": "clasp1…", "from": "clasp1…", "data": "…" }
```

1. The sender makes a new key pair for this file. `from` is its public key. `to` is the key of the receiver.
2. The shared secret is X25519 of the two keys.
3. The AES key is HKDF-SHA256 of the shared secret, 32 bytes. The salt is the text `from` followed by the text `to`. The info is `claspero sealed v1`.
4. `data` is `b64` of the encrypted JSON.

Refuse a file when the tag is wrong, or when `to` is not your key. `vectors/sealed-refuse.json` has files to refuse.

A sealed file does not prove who sent it.

## Brief

The JSON inside a sealed file that a buyer sends to one operator.

| Field | Value |
|---|---|
| `claspero`, `v` | `"brief"`, `1` |
| `copy` | `b64` of 16 random bytes. Each operator gets a different value |
| `cluster` | The Solana network |
| `buyer` | The Claspero key of the buyer |
| `part` | The part of the task for this operator |
| `task`, `taskRules` | Text, and a list of texts |
| `rules` | `min` and `max` in seconds, `gap` in milliseconds, and `joints`, `frames`, `copies` as true or false |
| `batchSize`, `sampleSize` | 1 to 500 files, and 1 to `batchSize` files |
| `price` | USDC for one accepted file, as text |
| `days`, `reviewer` | 1 to 365, and a name |
| `terms` | `consent`, `exclusive` and `resale` as true or false |

## Batch file

| Bytes | Value |
|---|---|
| 6 | `CLSP1` and a line feed |
| 4 | Length of the manifest, unsigned, little endian. The maximum is 4 MiB |
| length | The manifest as JSON |
| rest | The encrypted files in order, with no space between them |

```json
{ "claspero": "batch", "v": 1, "copy": "…", "batch": 1, "cluster": "devnet",
  "files": [{ "name": "one.csv", "size": 19, "plain": "…", "cipher": "…", "key": "…" }] }
```

`size` is the length of the encrypted file with its tag. `plain`, `cipher` and `key` are the `hex` hashes of the recording, the encrypted file, and the 32-byte AES key. `batch` starts at 1. Refuse a file with missing bytes or extra bytes. `vectors/batch-refuse.json` has files to refuse.

**File names and sizes are not encrypted.**

## Key file

```json
{ "claspero": "keys", "v": 1, "root": "…", "keys": { "0": "…" } }
```

`keys` maps a file position to the `b64` of its AES key. It can have some of the keys. Compare the hash of each key with the manifest before you use it. Refuse a key file when `root` is not the hash of your batch. `vectors/keys-refuse.json` has key files to refuse.

## Batch hash

`root` is the `hex` hash of these lines, with a line feed between them:

```text
claspero batch v1
<cluster>
<copy>
<batch>
<position> <size> <plain> <cipher> <key> <json(name)>
```

There is one last line for each file.

## Lock

`ref` is the `base58` hash of `claspero ref v1 <cluster> <copy> <batch>`. It is a Solana address that nobody can sign for.

The operator sends one transaction with a transfer of 0 SOL to the same wallet, with `ref` as an extra account, and this memo:

```text
claspero:1:<root>
```

The first finalized transaction on `ref` with a correct memo and no error is the lock. Ignore each later lock. The memo must end with the 64 characters of `root` in lower case. `vectors/lock.json` has lists of transactions, newest first, and the lock in each one. The first signer is the operator wallet.

## Random sample

Take the first block at or after the lock slot plus 32. `blockhash` is the hash of that block.

1. Make the list 0 to `files` minus 1.
2. For each `i` from 0 to the sample size minus 1, hash `claspero draw v1 <blockhash> <root> <i>`.
3. Read the first 6 bytes as a big endian number `v`. Set `j = i + (v mod (files - i))`. Exchange the values at `i` and `j`.
4. The sample is the first values of the list, in increasing order.

If the sample size is above the number of files, the sample is all files. `vectors/draw-edges.json` has the smallest and the largest batches.

## Payment

The buyer sends USDC to the operator wallet with a `TransferChecked` instruction. Both token accounts are the associated token accounts of the wallets. `vectors/usdc-account.json` has examples for devnet USDC. The extra account is `payRef`, the `base58` hash of `claspero pay ref v1 <ref>`. The memo is:

```text
claspero:pay:1:<root>
```

Count a payment only if the transaction has no error, has exactly one memo, has this memo, and increases the USDC balance of the operator wallet. The amount is that increase, in units of 0.000001 USDC. `vectors/payment.json` has transactions that count and transactions that do not.

## Receipt

```json
{ "claspero": "receipt", "v": 1, "cluster": "devnet", "copy": "…", "batch": 1, "root": "…",
  "lock": "<transaction>", "date": "2026-12-25", "decision": "accepted", "sample": [0, 2], "failed": [],
  "terms": { "consent": true, "exclusive": true, "resale": false },
  "files": [{ "name": "one.csv", "hash": "<plain>" }],
  "buyer": { "address": "…", "sig": "…" }, "operator": { "address": "…", "sig": "…" } }
```

`decision` is `accepted` or `rejected`. Each `sig` is the `b64` Ed25519 signature of the wallet at `address` on this text:

```text
Claspero receipt v1
This signature does not move money.

Network: Solana <cluster>
Order copy: <copy>
Batch: <batch>
Batch hash: <root>
Lock transaction: <lock>
Date: <date>
Decision: <decision>
Files: <number of files>
File list hash: <hash>
Sample: <positions>
Failed: <positions>
Consent of people recorded: <yes or no>
Exclusive to the buyer: <yes or no>
Buyer can resell: <yes or no>
```

The file list hash is the `hex` hash of one `<hash> <json(name)>` line for each file, with a line feed between them. Positions start at 1, with a comma and a space between them. An empty list is `none`. `vectors/receipt-rejected.json` has a receipt with a failed file. The text has no line feed at the end.

To accept a receipt, check both signatures, the first lock, the operator wallet and the sample. The date is a claim of the two sides.

## Changes

A change that breaks these rules gets a new version number in the file and in the hashed text. Version 1 does not change.
