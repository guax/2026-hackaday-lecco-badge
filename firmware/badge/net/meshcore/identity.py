"""Node identity: an Ed25519 keypair plus a display name.

Used to sign adverts and to label outgoing group messages.
"""

from cryptography import ed25519, hashes, serialization

from net.meshcore.x25519 import key_exchange

DEFAULT_NAME = "Hackbadge"


class Identity:
    def __init__(self, private_key, name=DEFAULT_NAME):
        self.private_key = private_key
        self.name = name
        self.public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        # Orlp/MeshCore 64-byte private key (scalar + suffix); calcSharedSecret
        # uses the first 32 bytes in ed25519_key_exchange.
        self._orlp_private = None
        # X25519 shared secrets are deterministic per peer; cache them since the
        # pure-Python scalar multiplication is relatively expensive.
        self._secret_cache = {}

    @classmethod
    def generate(cls, name=DEFAULT_NAME):
        """Create a fresh identity with a new Ed25519 keypair."""
        return cls(ed25519.Ed25519PrivateKey.generate(), name)

    @classmethod
    def load(cls, raw, name=DEFAULT_NAME):
        """Load an identity from its 32-byte raw private seed."""
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(bytes(raw)), name)

    def private_raw(self) -> bytes:
        """Return the 32-byte raw private seed for persistence."""
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def sign(self, message) -> bytes:
        """Ed25519-sign a message, returning 64 bytes."""
        return self.private_key.sign(message)

    def _orlp_private_key(self) -> bytes:
        """64-byte private key as orlp `ed25519_create_keypair` builds it."""
        if self._orlp_private is None:
            seed = self.private_raw()
            # The badge hashlib build has SHA-256 only. cryptography provides SHA-512.
            digest_ctx = hashes.Hash(hashes.SHA512())
            digest_ctx.update(seed)
            digest = digest_ctx.finalize()
            scalar = bytearray(digest[:32])
            scalar[0] &= 248
            scalar[31] &= 63
            scalar[31] |= 64
            self._orlp_private = bytes(scalar) + digest[32:64]
        return self._orlp_private

    def shared_secret(self, peer_public_key) -> bytes:
        """Return the 32-byte MeshCore shared secret with a peer.

        Matches MeshCore `LocalIdentity::calcSharedSecret` → orlp
        `ed25519_key_exchange` (first 32 bytes of the expanded private key).
        """
        peer = bytes(peer_public_key)
        secret = self._secret_cache.get(peer)
        if secret is None:
            secret = key_exchange(self._orlp_private_key()[:32], peer)
            self._secret_cache[peer] = secret
        return secret
