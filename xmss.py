"""XMSS (RFC 8391) with SHA-256 and WOTS+ -- educational, stdlib only.

Parameters (educational, chosen so pure-Python key generation is fast):
    n = 32 (SHA-256 output), w = 16, len1 = 64, len2 = 3, len = 67, h = 5
    => 2**5 = 32 one-time signatures per key.  See README.md.

Structurally faithful to RFC 8391: 32-byte ADRS addresses, the domain
separation prefixes of Section 5 (F=0, H=1, H_msg=2, PRF=3, PRF_msg=4,
each encoded as toByte(t, 32)), PRF-based keyAndMask generation, WOTS+
hash chains, L-trees, and randomized tree hashing.  It is *not*
byte-interoperable with the RFC test vectors (see README.md).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys

N = 32                      # hash output / element size in bytes
W = 16                      # Winternitz parameter
LEN1 = (8 * N + 3) // 4     # ceil(8n / log2(w)) = 64
LEN2 = 3                    # floor(log2(len1*(w-1))/log2(w)) + 1
LEN = LEN1 + LEN2           # 67 chain elements per WOTS+ key
H = 5                       # Merkle tree height -> 32 leaves
LEAVES = 1 << H

# ADRS address types (RFC 8391 Section 2.5, plus one internal type used
# only for deriving per-leaf WOTS+ seeds -- the documented simplification).
ADDR_OTS, ADDR_LTREE, ADDR_HASHTREE, ADDR_WOTS_PRF = 0, 1, 2, 3


def _to_byte(x: int, length: int = N) -> bytes:
    return x.to_bytes(length, "big")


def _sha(prefix: int, data: bytes) -> bytes:
    return hashlib.sha256(_to_byte(prefix) + data).digest()


def F(key: bytes, msg: bytes) -> bytes:                    # RFC 8391 Sec. 5
    return _sha(0, key + msg)


def H_hash(key: bytes, msg: bytes) -> bytes:               # 64-byte input
    return _sha(1, key + msg)


def H_msg(key: bytes, msg: bytes) -> bytes:
    return _sha(2, key + msg)


def PRF(key: bytes, msg: bytes) -> bytes:                  # 32-byte input
    return _sha(3, key + msg)


def PRF_msg(key: bytes, msg: bytes) -> bytes:
    return _sha(4, key + msg)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class ADRS:
    """A 32-byte hash address: eight big-endian 32-bit words.

    word 0: layer (0) | word 1-2: tree address (0) | word 3: type
    word 4: keypair address | word 5: chain / tree height
    word 6: hash address / tree index | word 7: keyAndMask
    """
    __slots__ = ("w",)

    def __init__(self, words=None):
        self.w = list(words) if words else [0] * 8

    def copy(self) -> "ADRS":
        return ADRS(self.w)

    def __bytes__(self) -> bytes:
        return struct.pack(">8I", *self.w)

    def set_type(self, t: int) -> "ADRS":
        self.w[3] = t
        self.w[4] = self.w[5] = self.w[6] = self.w[7] = 0
        return self

    def set_keypair(self, i: int) -> "ADRS":
        self.w[4] = i
        return self

    def set_chain(self, i: int) -> "ADRS":
        self.w[5] = i
        return self

    def set_hash(self, i: int) -> "ADRS":
        self.w[6] = i
        return self

    def set_tree_height(self, i: int) -> "ADRS":
        self.w[5] = i
        return self

    def set_tree_index(self, i: int) -> "ADRS":
        self.w[6] = i
        return self

    def set_key_and_mask(self, i: int) -> "ADRS":
        self.w[7] = i
        return self


def _key_and_mask(pub_seed: bytes, adrs: ADRS, count: int) -> list[bytes]:
    """PRF-based key/mask generation: PRF(PUB_SEED, ADRS with keyAndMask=i)."""
    out = []
    a = adrs.copy()
    for i in range(count):
        a.set_key_and_mask(i)
        out.append(PRF(pub_seed, bytes(a)))
    return out


def _chain(x: bytes, start: int, steps: int, pub_seed: bytes, adrs: ADRS) -> bytes:
    """WOTS+ chaining function (RFC 8391 Section 3.1.2)."""
    a = adrs.copy().set_type(ADDR_OTS)
    for i in range(start, start + steps):
        a.set_hash(i)
        key, mask = _key_and_mask(pub_seed, a, 2)
        x = F(key, _xor(x, mask))
    return x


def _rand_hash(left: bytes, right: bytes, pub_seed: bytes, adrs: ADRS) -> bytes:
    """Randomized tree hashing (RFC 8391 Section 4.1.4)."""
    key, mask0, mask1 = _key_and_mask(pub_seed, adrs, 3)
    return H_hash(key, _xor(left, mask0) + _xor(right, mask1))


def _base_w(data: bytes, out_len: int) -> list[int]:
    """Split bytes into base-w (w=16, i.e. nibble) digits."""
    out, total, bits, consumed = [], 0, 0, 0
    for byte in data:
        total = (total << 8) | byte
        bits += 8
        consumed += 1
        while bits >= 4 and len(out) < out_len:
            bits -= 4
            out.append((total >> bits) & 0xF)
        if len(out) == out_len:
            break
    return out


def _wots_digits(digest: bytes) -> list[int]:
    digits = _base_w(digest, LEN1)
    checksum = sum(W - 1 - d for d in digits)
    # RFC 8391 Sec. 3.1.5: shift the checksum so its base-w digits align.
    shift = (8 - (LEN2 * 4 % 8)) % 8
    nbytes = (LEN2 * 4 + 7) // 8
    digits += _base_w((checksum << shift).to_bytes(nbytes, "big"), LEN2)
    return digits


def _wots_secret(seed: bytes, leaf: int, pub_seed: bytes) -> list[bytes]:
    """Derive the LEN WOTS+ secret elements for one leaf via PRF + ADRS."""
    adrs = ADRS().set_type(ADDR_WOTS_PRF).set_keypair(leaf)
    leaf_seed = PRF(seed, bytes(adrs))
    return [PRF(leaf_seed, _to_byte(i)) for i in range(LEN)]


def _wots_public_from_secret(sk: list[bytes], pub_seed: bytes, leaf: int) -> list[bytes]:
    adrs = ADRS().set_keypair(leaf)
    return [_chain(sk[i], 0, W - 1, pub_seed, adrs.copy().set_chain(i))
            for i in range(LEN)]


def _ltree(pk: list[bytes], pub_seed: bytes, leaf: int) -> bytes:
    """Compress a WOTS+ public key to one n-byte leaf (RFC 8391 Sec. 4.1.5)."""
    adrs = ADRS().set_type(ADDR_LTREE).set_keypair(leaf)
    nodes, height = list(pk), 0
    while len(nodes) > 1:
        nxt = []
        for i in range(0, len(nodes) - 1, 2):
            adrs.set_tree_height(height).set_tree_index(i // 2)
            nxt.append(_rand_hash(nodes[i], nodes[i + 1], pub_seed, adrs))
        if len(nodes) % 2:                       # odd node is carried up
            nxt.append(nodes[-1])
        nodes, height = nxt, height + 1
    return nodes[0]


def _build_tree(leaves: list[bytes], pub_seed: bytes) -> list[list[bytes]]:
    """Bottom-up Merkle tree; levels[0] = leaves, levels[-1] = [root]."""
    levels, level, height = [leaves], leaves, 0
    adrs = ADRS().set_type(ADDR_HASHTREE)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            adrs.set_tree_height(height).set_tree_index(i // 2)
            nxt.append(_rand_hash(level[i], level[i + 1], pub_seed, adrs))
        levels.append(nxt)
        level, height = nxt, height + 1
    return levels


class ExhaustedError(RuntimeError):
    """Raised when all 2**h one-time indices have been used."""


class XMSSPublicKey:
    def __init__(self, root: bytes, pub_seed: bytes):
        self.root, self.pub_seed = root, pub_seed

    def to_dict(self) -> dict:
        return {"root": self.root.hex(), "pub_seed": self.pub_seed.hex(),
                "n": N, "w": W, "h": H}

    @classmethod
    def from_dict(cls, d: dict) -> "XMSSPublicKey":
        if (d.get("n"), d.get("w"), d.get("h")) != (N, W, H):
            raise ValueError("public key parameters do not match this implementation")
        return cls(bytes.fromhex(d["root"]), bytes.fromhex(d["pub_seed"]))


class Signature:
    def __init__(self, index: int, r: bytes, wots: list[bytes], auth: list[bytes]):
        self.index, self.r, self.wots, self.auth = index, r, wots, auth

    def to_dict(self) -> dict:
        return {"index": self.index, "r": self.r.hex(),
                "wots": [x.hex() for x in self.wots],
                "auth": [x.hex() for x in self.auth]}

    @classmethod
    def from_dict(cls, d: dict) -> "Signature":
        return cls(int(d["index"]), bytes.fromhex(d["r"]),
                   [bytes.fromhex(x) for x in d["wots"]],
                   [bytes.fromhex(x) for x in d["auth"]])


def _msg_digest(r: bytes, root: bytes, index: int, msg: bytes) -> bytes:
    """H_msg over (r || root || toByte(index, n) || msg) -- RFC 8391 Sec. 4.1.8."""
    return H_msg(r + root + _to_byte(index), msg)


class XMSSPrivateKey:
    """Stateful XMSS key.  The *only* signing path is :meth:`sign`, which
    reserves an index and persists it (flush + fsync) before returning,
    so an index can never be reused through this API."""

    def __init__(self, sk_seed: bytes, sk_prf: bytes, pub_seed: bytes,
                 root: bytes, next_idx: int, state_path: str | None,
                 levels: list[list[bytes]]):
        self.sk_seed, self.sk_prf, self.pub_seed = sk_seed, sk_prf, pub_seed
        self.root, self.next_idx = root, next_idx
        self.state_path, self._levels = state_path, levels

    # -- construction ----------------------------------------------------
    @classmethod
    def generate(cls, state_path: str | None = None) -> "XMSSPrivateKey":
        sk_seed, sk_prf, pub_seed = (secrets.token_bytes(N) for _ in range(3))
        key = cls._from_seeds(sk_seed, sk_prf, pub_seed, 0, state_path)
        if state_path:
            key._save()
        return key

    @classmethod
    def _from_seeds(cls, sk_seed, sk_prf, pub_seed, next_idx, state_path):
        leaves = []
        for leaf in range(LEAVES):
            sk = _wots_secret(sk_seed, leaf, pub_seed)
            leaves.append(_ltree(_wots_public_from_secret(sk, pub_seed, leaf),
                                 pub_seed, leaf))
        levels = _build_tree(leaves, pub_seed)
        return cls(sk_seed, sk_prf, pub_seed, levels[-1][0], next_idx,
                   state_path, levels)

    @classmethod
    def load(cls, state_path: str) -> "XMSSPrivateKey":
        with open(state_path, encoding="utf-8") as fh:
            d = json.load(fh)
        key = cls._from_seeds(bytes.fromhex(d["sk_seed"]),
                              bytes.fromhex(d["sk_prf"]),
                              bytes.fromhex(d["pub_seed"]),
                              int(d["next_idx"]), state_path)
        if not hmac.compare_digest(key.root, bytes.fromhex(d["root"])):
            raise ValueError("state file root does not match its seeds (corrupt?)")
        return key

    # -- state ------------------------------------------------------------
    def _save(self) -> None:
        if not self.state_path:
            return
        data = {"sk_seed": self.sk_seed.hex(), "sk_prf": self.sk_prf.hex(),
                "pub_seed": self.pub_seed.hex(), "root": self.root.hex(),
                "next_idx": self.next_idx, "n": N, "w": W, "h": H}
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.state_path)

    @property
    def public_key(self) -> XMSSPublicKey:
        return XMSSPublicKey(self.root, self.pub_seed)

    @property
    def signatures_remaining(self) -> int:
        return LEAVES - self.next_idx

    # -- signing ------------------------------------------------------------
    def sign(self, msg: bytes) -> Signature:
        if self.next_idx >= LEAVES:
            raise ExhaustedError(
                f"XMSS key exhausted: all {LEAVES} one-time indices used; "
                "generate a new key")
        idx = self.next_idx
        self.next_idx += 1
        self._save()          # persisted (fsync) BEFORE the signature exists

        r = PRF_msg(self.sk_prf, _to_byte(idx) + msg)
        digits = _wots_digits(_msg_digest(r, self.root, idx, msg))
        sk = _wots_secret(self.sk_seed, idx, self.pub_seed)
        adrs = ADRS().set_keypair(idx)
        wots = [_chain(sk[i], 0, digits[i], self.pub_seed,
                       adrs.copy().set_chain(i)) for i in range(LEN)]
        auth, pos = [], idx
        for level in self._levels[:-1]:
            auth.append(level[pos ^ 1])
            pos //= 2
        return Signature(idx, r, wots, auth)


def verify(pub: XMSSPublicKey, msg: bytes, sig: Signature) -> bool:
    """Return True iff ``sig`` is a valid XMSS signature of ``msg``."""
    if sig.index >= LEAVES or len(sig.wots) != LEN or len(sig.auth) != H:
        return False
    if len(sig.r) != N or any(len(x) != N for x in sig.wots + sig.auth):
        return False
    digits = _wots_digits(_msg_digest(sig.r, pub.root, sig.index, msg))
    adrs = ADRS().set_keypair(sig.index)
    pk = [_chain(sig.wots[i], digits[i], W - 1 - digits[i], pub.pub_seed,
                 adrs.copy().set_chain(i)) for i in range(LEN)]
    node = _ltree(pk, pub.pub_seed, sig.index)
    tree_adrs = ADRS().set_type(ADDR_HASHTREE)
    pos = sig.index
    for height, sibling in enumerate(sig.auth):
        tree_adrs.set_tree_height(height).set_tree_index(pos // 2)
        left, right = (node, sibling) if pos % 2 == 0 else (sibling, node)
        node = _rand_hash(left, right, pub.pub_seed, tree_adrs)
        pos //= 2
    return hmac.compare_digest(node, pub.root)


# -- CLI ----------------------------------------------------------------------
def _read_msg(args) -> bytes:
    if args.msg_file:
        with open(args.msg_file, "rb") as fh:
            return fh.read()
    return (args.msg or "").encode()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="xmss", description="XMSS (RFC 8391), educational")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen"); k.add_argument("--state", required=True)
    k.add_argument("--pub", required=True)

    s = sub.add_parser("sign"); s.add_argument("--state", required=True)
    s.add_argument("--msg"); s.add_argument("--msg-file")
    s.add_argument("--sig", default="sig.json")

    v = sub.add_parser("verify"); v.add_argument("--pub", required=True)
    v.add_argument("--msg"); v.add_argument("--msg-file")
    v.add_argument("--sig", default="sig.json")

    args = p.parse_args(argv)
    if args.cmd == "keygen":
        key = XMSSPrivateKey.generate(args.state)
        with open(args.pub, "w", encoding="utf-8") as fh:
            json.dump(key.public_key.to_dict(), fh, indent=2)
        print(f"key generated: {LEAVES} signatures, root={key.root.hex()}")
    elif args.cmd == "sign":
        key = XMSSPrivateKey.load(args.state)
        try:
            sig = key.sign(_read_msg(args))
        except ExhaustedError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        with open(args.sig, "w", encoding="utf-8") as fh:
            json.dump(sig.to_dict(), fh, indent=2)
        print(f"signed with index {sig.index}; {key.signatures_remaining} remaining")
    else:
        with open(args.pub, encoding="utf-8") as fh:
            pub = XMSSPublicKey.from_dict(json.load(fh))
        with open(args.sig, encoding="utf-8") as fh:
            sig = Signature.from_dict(json.load(fh))
        ok = verify(pub, _read_msg(args), sig)
        print("VALID" if ok else "INVALID")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
