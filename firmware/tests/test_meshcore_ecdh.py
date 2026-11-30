"""Host-side check: badge x25519 matches orlp ed25519_key_exchange (MeshCore)."""

import hashlib
import importlib.util
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

FW = Path(__file__).resolve().parents[1] / "badge" / "net" / "meshcore"


def load_x25519():
    spec = importlib.util.spec_from_file_location("x25519", FW / "x25519.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Vectors from MeshCore Identity::validatePrivateKey (test client keypair).
TEST_CLIENT_PRV = bytes([
    0x70, 0x65, 0xe1, 0x8f, 0xd9, 0xfa, 0xbb, 0x70,
    0xc1, 0xed, 0x90, 0xdc, 0xa1, 0x99, 0x07, 0xde,
    0x69, 0x8c, 0x88, 0xb7, 0x09, 0xea, 0x14, 0x6e,
    0xaf, 0xd9, 0x3d, 0x9b, 0x83, 0x0c, 0x7b, 0x60,
    0xc4, 0x68, 0x11, 0x93, 0xc7, 0x9b, 0xbc, 0x39,
    0x94, 0x5b, 0xa8, 0x06, 0x41, 0x04, 0xbb, 0x61,
    0x8f, 0x8f, 0xd7, 0xa8, 0x4a, 0x0a, 0xf6, 0xf5,
    0x70, 0x33, 0xd6, 0xe8, 0xdd, 0xcd, 0x64, 0x71,
])
TEST_CLIENT_PUB = bytes([
    0x1e, 0xc7, 0x71, 0x75, 0xb0, 0x91, 0x8e, 0xd2,
    0x06, 0xf9, 0xae, 0x04, 0xec, 0x13, 0x6d, 0x6d,
    0x5d, 0x43, 0x15, 0xbb, 0x26, 0x30, 0x54, 0x27,
    0xf6, 0x45, 0xb4, 0x92, 0xe9, 0x35, 0x0c, 0x10,
])
REF_SECRET = bytes.fromhex(
    "cc53d979824e5ea28edde3a29e8053835dd143a3f6f4b9b6be57a63881943742"
)


def orlp_scalar_from_seed(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    sk = bytearray(h[:32])
    sk[0] &= 248
    sk[31] &= 63
    sk[31] |= 64
    return bytes(sk)


class TestMeshCoreEcdh(unittest.TestCase):
    def test_validate_private_key_vector(self):
        x = load_x25519()
        seed = bytes(range(1, 33))
        our_pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
        scalar = orlp_scalar_from_seed(seed)
        ss = x.key_exchange(scalar, TEST_CLIENT_PUB)
        ss_rev = x.key_exchange(TEST_CLIENT_PRV[:32], our_pub)
        self.assertEqual(ss, REF_SECRET)
        self.assertEqual(ss_rev, REF_SECRET)


if __name__ == "__main__":
    unittest.main()