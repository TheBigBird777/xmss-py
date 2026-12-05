"""Tests for xmss.py -- plain asserts, run:  python3 test_xmss.py"""
import copy
import json
import os
import tempfile

import xmss
from xmss import (ExhaustedError, Signature, XMSSPrivateKey, verify)

PASS = 0


def check(name, cond):
    global PASS
    assert cond, name
    PASS += 1
    print(f"ok - {name}")


def clone(sig):
    return Signature.from_dict(copy.deepcopy(sig.to_dict()))


def flip(data: bytes) -> bytes:
    return bytes([data[0] ^ 1]) + data[1:]


def main():
    check("parameters: n=32 w=16 len1=64 len2=3 len=67 h=5",
          (xmss.N, xmss.W, xmss.LEN1, xmss.LEN2, xmss.LEN, xmss.H)
          == (32, 16, 64, 3, 67, 5))

    with tempfile.TemporaryDirectory() as d:
        state = os.path.join(d, "key.json")
        key = XMSSPrivateKey.generate(state)
        pub = key.public_key

        # Sign/verify roundtrip for multiple messages.
        sigs = {}
        for msg in (b"hello world", b"XMSS is stateful", b"\x00\x01\x02"):
            sig = key.sign(msg)
            sigs[msg] = sig
            check(f"roundtrip verifies: {msg!r}", verify(pub, msg, sig))
        check("indices increase monotonically",
              [s.index for s in sigs.values()] == [0, 1, 2])

        # Wrong message fails.
        sig = sigs[b"hello world"]
        check("wrong message fails", not verify(pub, b"hello worle", sig))

        # Tampered WOTS+ signature element fails.
        bad = clone(sig)
        bad.wots[10] = flip(bad.wots[10])
        check("tampered WOTS+ element fails", not verify(pub, b"hello world", bad))

        # Tampered authentication path fails.
        bad = clone(sig)
        bad.auth[0] = flip(bad.auth[0])
        check("tampered auth path fails", not verify(pub, b"hello world", bad))

        # Tampered index fails.
        bad = clone(sig)
        bad.index = sig.index + 1
        check("tampered index fails", not verify(pub, b"hello world", bad))

        # Empty message and 10 KiB message roundtrips.
        for msg in (b"", b"A" * 10240):
            s = key.sign(msg)
            check(f"roundtrip verifies ({len(msg)}-byte message)",
                  verify(pub, msg, s))

        # Signature JSON roundtrip (the CLI file format).
        s = key.sign(b"json")
        s2 = Signature.from_dict(json.loads(json.dumps(s.to_dict())))
        check("signature survives JSON roundtrip", verify(pub, b"json", s2))

        # Reload from state: index continues, both signatures verify.
        state2 = os.path.join(d, "key2.json")
        k1 = XMSSPrivateKey.generate(state2)
        first = k1.sign(b"first")
        reloaded = XMSSPrivateKey.load(state2)
        second = reloaded.sign(b"second")
        check("reload resumes at first index + 1", second.index == first.index + 1)
        check("both signatures verify after reload",
              verify(k1.public_key, b"first", first)
              and verify(k1.public_key, b"second", second))
        with open(state2, encoding="utf-8") as fh:
            check("state file persisted next_idx=2",
                  json.load(fh)["next_idx"] == 2)

        # Two different keys: cross-verification fails.
        other = XMSSPrivateKey.generate(os.path.join(d, "other.json"))
        s_other = other.sign(b"hello world")
        check("cross-key verification fails", not verify(pub, b"hello world", s_other))
        check("roots of different keys differ", other.root != key.root)

        # Exhaustion: exactly 2**h signatures, then refusal -- also after reload.
        state3 = os.path.join(d, "key3.json")
        kx = XMSSPrivateKey.generate(state3)
        for i in range(xmss.LEAVES):
            assert kx.sign(b"msg %d" % i).index == i
        check(f"exactly {xmss.LEAVES} signatures issued", True)
        for candidate in (kx, XMSSPrivateKey.load(state3)):
            try:
                candidate.sign(b"one too many")
                raised = False
            except ExhaustedError:
                raised = True
            check("exhausted key refuses to sign", raised)

    print(f"\n{PASS} checks passed")


if __name__ == "__main__":
    main()
