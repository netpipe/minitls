#!/usr/bin/env python3
"""check_sign.py ./test_sign : signs random messages with random keys in C and compares with Python cryptography."""
import os, subprocess, sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
N = int(os.environ.get("N", "150"))
cases = []
# RFC 6979 A.2.5: P-256, SHA-256, message "sample"
rfc_d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
cases.append((256, rfc_d, b"sample"))
for curve in (256, 384):
    for i in range(N):
        k = ec.generate_private_key(ec.SECP256R1() if curve == 256 else ec.SECP384R1())
        cases.append((curve, k.private_numbers().private_value, os.urandom(i % 300)))
inp = "".join("%d %s %s\n" % (c, format(d, "0%dx" % (64 if c == 256 else 96)), m.hex() or "") for c, d, m in cases)
inp = inp.replace("  \n", " \n")
out = subprocess.run([sys.argv[1]], input=inp.encode(), capture_output=True, check=True).stdout.decode().split()
ok_same = ok_verify = 0
for (c, d, m), sig in zip(cases, out):
    curve = ec.SECP256R1() if c == 256 else ec.SECP384R1()
    h = hashes.SHA256() if c == 256 else hashes.SHA384()
    key = ec.derive_private_key(d, curve)
    ref = key.sign(m, ec.ECDSA(h, deterministic_signing=True)).hex()
    if ref == sig: ok_same += 1
    try:
        key.public_key().verify(bytes.fromhex(sig), m, ec.ECDSA(h)); ok_verify += 1
    except Exception:
        pass
total = len(cases)
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
r, s = decode_dss_signature(bytes.fromhex(out[0]))
rfc_ok = (r == 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716 and
          s == 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)
print("%s RFC 6979 A.2.5 P-256/SHA-256 'sample' vector" % ("PASS" if rfc_ok else "FAIL"))
print("%s signatures verify with Python cryptography: %d/%d" % ("PASS" if ok_verify == total else "FAIL", ok_verify, total))
print("%s byte-identical to Python's RFC 6979 signatures: %d/%d" % ("PASS" if ok_same == total else "FAIL", ok_same, total))
sys.exit(0 if (rfc_ok and ok_same == total and ok_verify == total) else 1)
