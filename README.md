# xmss-py

XMSS — the eXtended Merkle Signature Scheme from
[RFC 8391](https://www.rfc-editor.org/rfc/rfc8391) — implemented from
scratch in pure Python (standard library only), using SHA-256 and WOTS+.

XMSS is a *hash-based* signature scheme: its security rests only on the
properties of a hash function, not on factoring or discrete logarithms.
That makes it resistant to quantum attacks (Grover's algorithm only
halves the effective security of a hash, which a 256-bit hash absorbs),
and it is one of the two hash-based schemes standardized for
post-quantum signatures (see also SPHINCS+/SLH-DSA).

## How it works

**WOTS+ (Winternitz One-Time Signature Plus).** A one-time key pair is
67 chains of 32-byte values. Each secret element is hashed forward
through its chain (up to 15 steps, with each step randomized by a
PRF-derived key and mask from the address scheme, ADRS). Signing a
message reveals, for each of the 67 base-16 digits of the message digest
plus its checksum, the chain element at that digit's position; verifying
hashes each revealed element the rest of the way to the chain end.
The 67 chain ends are compressed into a single 32-byte leaf by an
**L-tree** (pairwise randomized hashing). A WOTS+ key can sign exactly
one message — see the warning below.

**XMSS.** 32 WOTS+ key pairs (one per leaf) sit under a Merkle tree.
The tree root is the public key (together with the public seed). A
signature is the leaf index, a randomizer `r`, the WOTS+ signature, and
the 5-node authentication path from the leaf to the root. The message
digest is `H_msg(r || root || index || msg)`, with `r` derived per
index via `PRF_msg`, so identical messages at different indices produce
unrelated WOTS+ signatures.

This implementation follows the RFC 8391 structure: 32-byte ADRS
addresses, the Section 5 domain-separation prefixes encoded as
`toByte(t, 32)` (`F=0`, `H=1`, `H_msg=2`, `PRF=3`, `PRF_msg=4`),
PRF-based `keyAndMask` generation, WOTS+ chains, L-trees, and randomized
tree hashing. One documented simplification: per-leaf WOTS+ seeds are
derived with an internal ADRS type (3) instead of the RFC's exact
seed-derivation address layout.

## ⚠️ State reuse warning

**XMSS is stateful. Signing two different messages with the same
one-time index destroys the security of that key — an attacker who
collects two WOTS+ signatures at one index can forge signatures.
Never copy, back up-and-restore, clone, or roll back the state file,
and never sign on two machines sharing one state file. If the state
is lost or its counter is in doubt, the key is burned: generate a new
one.** This implementation defends the counter as far as an API can:
the only signing path reserves the next index and persists it to disk
(flush + `os.fsync`, atomic rename) *before* the signature is computed,
so a crash can waste an index but never reuse one.

## Parameters

| Parameter | Value | Meaning |
|---|---|---|
| `n` | 32 | SHA-256 output size (bytes) |
| `w` | 16 | Winternitz parameter |
| `len1` / `len2` / `len` | 64 / 3 / 67 | message digits / checksum digits / chains per WOTS+ key |
| `h` | 5 | Merkle tree height → **32 signatures per key** |

`h = 5` is an *educational* choice: RFC deployments use `h = 10`–`20`,
but a pure-Python key generation builds every leaf, and `h = 5` keeps
key generation at roughly half a second (measured on this machine)
while still exercising the full tree, authentication paths, and
exhaustion behaviour. Raising `H` in `xmss.py` is a one-line change
(`h = 8` ≈ 256 leaves also runs in seconds; `h = 10` takes longer).

## Usage

```bash
# Generate a stateful key (state file = private state, keep it secret
# and never copy it) and a public key file.
python3 xmss.py keygen --state key.json --pub pub.json

# Sign (writes sig.json by default; --sig chooses another path).
# Each call consumes one of the 32 one-time indices.
python3 xmss.py sign --state key.json --msg "hello world"
python3 xmss.py sign --state key.json --msg-file document.bin --sig doc.sig.json

# Verify (exit code 0 and "VALID", or 1 and "INVALID").
python3 xmss.py verify --pub pub.json --msg "hello world"
python3 xmss.py verify --pub pub.json --msg-file document.bin --sig doc.sig.json
```

As a library:

```python
import xmss

key = xmss.XMSSPrivateKey.generate("key.json")   # or .load("key.json")
sig = key.sign(b"hello world")
assert xmss.verify(key.public_key, b"hello world", sig)
```

## Tests

```bash
python3 test_xmss.py   # plain asserts, no pytest needed
```

Covers sign/verify roundtrips (including empty and 10 KiB messages),
wrong-message rejection, tampered WOTS+ element / authentication path /
index rejection, cross-key rejection, state reload resuming at the next
index, and exhaustion — exactly 32 signatures, then refusal, including
after a reload.

## Honest limits

- **Educational parameters** (`h = 5`, 32 signatures) — not a
  deployment configuration.
- **Not byte-interoperable** with RFC 8391 test vectors or other XMSS
  implementations (see the seed-derivation simplification above).
- **Not constant-time** and not hardened against side channels or
  fault attacks; pure Python, so it is also slow compared to C
  implementations (key generation ≈ 0.5 s, sign/verify ≈ 5 ms here).
- The state file contains the raw secret seeds in JSON (hex). Protect
  it like any private key file; this tool adds no encryption at rest.
- Do not use this to protect anything real. For production post-quantum
  signatures, use a vetted library (e.g. liboqs) with SLH-DSA or XMSS
  as standardized in NIST SP 800-208.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
