"""Minimal HMAC for the badge MicroPython build, which has hashlib but not hmac.

Only the ``hmac.new(key, msg, hashlib.sha256).digest()`` path used by MeshCore
is required. SHA-256's block size is 64 bytes.
"""

import hashlib

_BLOCK_SIZE = 64


class HMAC:
    def __init__(self, key, msg=None, digestmod=None):
        if digestmod is None:
            digestmod = hashlib.sha256
        if len(key) > _BLOCK_SIZE:
            key = digestmod(key).digest()
        key = key + b"\x00" * (_BLOCK_SIZE - len(key))
        self._inner = digestmod(bytes((b ^ 0x36) for b in key))
        self._outer_key = bytes((b ^ 0x5C) for b in key)
        self._digestmod = digestmod
        if msg is not None:
            self.update(msg)

    def update(self, msg):
        self._inner.update(msg)

    def digest(self):
        outer = self._digestmod(self._outer_key)
        outer.update(self._inner.digest())
        return outer.digest()


def new(key, msg=None, digestmod=None):
    return HMAC(key, msg, digestmod)
