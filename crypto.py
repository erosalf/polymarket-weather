"""
crypto.py — Pure Python cryptographic primitives for Polymarket
================================================================
Zero external dependencies.

Implements:
  • Keccak-256  (Ethereum variant — 0x01 padding, NOT SHA3-256)
  • secp256k1 point arithmetic
  • RFC 6979 deterministic nonce generation
  • ECDSA sign / public-key recovery helpers
  • EIP-712 encode helpers

Quick self-test:
  python3 crypto.py
"""

import struct
import hmac
import hashlib

# ── Keccak-256 ───────────────────────────────────────────────────────────────

# 24 round constants (ι step)
_KRC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

# ρ rotation offsets [x][y]
_RHO = [
    [ 0, 36,  3, 41, 18],
    [ 1, 44, 10, 45,  2],
    [62,  6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39,  8, 14],
]

_M64 = 0xFFFFFFFFFFFFFFFF  # 64-bit mask


def _rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64


def _keccak_f1600(state: list) -> list:
    """Keccak-f[1600] permutation. state = list of 25 uint64 (row-major: idx = x + 5*y)."""
    for rc in _KRC:
        # θ
        C = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20]
             for x in range(5)]
        D = [C[(x+4) % 5] ^ _rotl64(C[(x+1) % 5], 1) for x in range(5)]
        state = [state[i] ^ D[i % 5] for i in range(25)]

        # ρ + π  (combined into B)
        B = [0] * 25
        for x in range(5):
            for y in range(5):
                nx = y
                ny = (2*x + 3*y) % 5
                B[nx + 5*ny] = _rotl64(state[x + 5*y], _RHO[x][y])

        # χ
        new = [0] * 25
        for y in range(5):
            for x in range(5):
                new[x + 5*y] = (B[x + 5*y]
                                ^ ((B[(x+1) % 5 + 5*y] ^ _M64) & B[(x+2) % 5 + 5*y]))
        state = new

        # ι
        state[0] ^= rc

    return state


def keccak256(data: bytes) -> bytes:
    """
    Return the Keccak-256 digest of *data*.
    This is the hash used by Ethereum (NOT the NIST SHA3-256 standard).
    """
    rate = 136  # bytes (1088 bits)

    # Multi-rate padding: append 0x01, zero-pad, set high bit of last byte
    msg = bytearray(data)
    msg.append(0x01)
    pad_len = (-len(msg)) % rate
    msg += b'\x00' * pad_len
    msg[-1] |= 0x80

    state = [0] * 25

    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            lane = struct.unpack_from('<Q', block, i * 8)[0]
            state[i] ^= lane
        state = _keccak_f1600(state)

    # Squeeze first 32 bytes
    return struct.pack('<4Q', state[0], state[1], state[2], state[3])


# ── secp256k1 ────────────────────────────────────────────────────────────────

_P  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G  = (_Gx, _Gy)


def _modinv(a: int, m: int) -> int:
    """Modular inverse via extended Euclidean algorithm."""
    a = a % m
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("No modular inverse")
    return x % m


def _egcd(a: int, b: int):
    if a == 0:
        return b, 0, 1
    g, x, y = _egcd(b % a, a)
    return g, y - (b // a) * x, x


def _ec_add(P, Q):
    """Add two affine points on secp256k1. None = point at infinity."""
    if P is None:
        return Q
    if Q is None:
        return P
    px, py = P
    qx, qy = Q
    if px == qx:
        if py != qy:
            return None  # P + (-P) = ∞
        # Point doubling
        lam = (3 * px * px * _modinv(2 * py, _P)) % _P
    else:
        lam = ((qy - py) * _modinv(qx - px, _P)) % _P
    rx = (lam * lam - px - qx) % _P
    ry = (lam * (px - rx) - py) % _P
    return (rx, ry)


def _ec_mul(k: int, P) -> tuple:
    """Scalar multiplication using double-and-add (left-to-right)."""
    result = None
    addend = P
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def pubkey_from_privkey(private_key: bytes) -> tuple:
    """Return (x, y) public key for a 32-byte private key."""
    k = int.from_bytes(private_key, 'big')
    return _ec_mul(k, _G)


def pubkey_to_address(pub: tuple) -> str:
    """Derive Ethereum address (checksummed) from (x, y) public key."""
    x, y = pub
    pub_bytes = x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    addr_bytes = keccak256(pub_bytes)[12:]  # last 20 bytes
    return _checksum_address(addr_bytes.hex())


def _checksum_address(addr_hex: str) -> str:
    """EIP-55 checksum encoding."""
    addr_hex = addr_hex.lower().lstrip('0x')
    h = keccak256(addr_hex.encode('ascii')).hex()
    result = '0x' + ''.join(
        c.upper() if int(h[i], 16) >= 8 else c
        for i, c in enumerate(addr_hex)
    )
    return result


# ── RFC 6979 deterministic nonce ─────────────────────────────────────────────

def _hmac_sha256(key: bytes, *data: bytes) -> bytes:
    msg = b''.join(data)
    return hmac.new(key, msg, hashlib.sha256).digest()


def _rfc6979_k(private_key: bytes, msg_hash: bytes) -> int:
    """
    Generate deterministic k per RFC 6979 §3.2 for secp256k1 / SHA-256.
    """
    V = b'\x01' * 32
    K = b'\x00' * 32
    K = _hmac_sha256(K, V, b'\x00', private_key, msg_hash)
    V = _hmac_sha256(K, V)
    K = _hmac_sha256(K, V, b'\x01', private_key, msg_hash)
    V = _hmac_sha256(K, V)

    while True:
        V = _hmac_sha256(K, V)
        k = int.from_bytes(V, 'big')
        if 1 <= k < _N:
            return k
        K = _hmac_sha256(K, V, b'\x00')
        V = _hmac_sha256(K, V)


# ── ECDSA sign ───────────────────────────────────────────────────────────────

def sign_hash(private_key: bytes, msg_hash: bytes) -> bytes:
    """
    Sign a 32-byte hash with secp256k1 + RFC 6979.

    Returns 65 bytes: r (32) || s (32) || v (1)
    v is 0 or 1 (Ethereum EIP-712 convention; add 27 for legacy eth_sign).
    s is normalised to the lower half of the curve order.
    """
    pk_int = int.from_bytes(private_key, 'big')
    z      = int.from_bytes(msg_hash,    'big')

    k = _rfc6979_k(private_key, msg_hash)
    R = _ec_mul(k, _G)
    r = R[0] % _N
    if r == 0:
        raise ValueError("r == 0, bad k")  # astronomically unlikely

    s = (_modinv(k, _N) * (z + r * pk_int)) % _N
    if s == 0:
        raise ValueError("s == 0, bad k")

    # Normalise s to lower half (EIP-2)
    v = R[1] % 2
    if s > _N // 2:
        s = _N - s
        v ^= 1

    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big') + bytes([v])


# ── EIP-712 helpers ──────────────────────────────────────────────────────────

def eip712_encode_type(type_name: str, fields: list[tuple[str, str]]) -> bytes:
    """Encode a type string, e.g. 'Order(uint256 salt,address maker,...)'."""
    inner = ','.join(f"{t} {n}" for t, n in fields)
    return f"{type_name}({inner})".encode()


def eip712_hash_struct(type_hash: bytes, encoded_values: bytes) -> bytes:
    return keccak256(type_hash + encoded_values)


def abi_encode_value(solidity_type: str, value) -> bytes:
    """
    ABI-encode a single value for EIP-712 hashStruct.
    Supports: address, uint*, int*, bool, bytes32, string, bytes.
    """
    t = solidity_type
    if t == 'address':
        if isinstance(value, str):
            value = bytes.fromhex(value.removeprefix('0x'))
        return value.rjust(32, b'\x00')
    elif t in ('string', 'bytes'):
        if isinstance(value, str):
            value = value.encode()
        return keccak256(value)
    elif t == 'bytes32':
        if isinstance(value, str):
            value = bytes.fromhex(value.removeprefix('0x'))
        return value.ljust(32, b'\x00')
    elif t == 'bool':
        return (1 if value else 0).to_bytes(32, 'big')
    else:
        # uint*, int* — encode as 32-byte big-endian int
        if isinstance(value, str):
            value = int(value)
        if value < 0:
            # two's complement for int types
            value = value & ((1 << 256) - 1)
        return value.to_bytes(32, 'big')


# ── Self-test ────────────────────────────────────────────────────────────────

def _self_test():
    """Verify against known Ethereum test vectors."""
    # keccak256("") == c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
    h_empty = keccak256(b'').hex()
    assert h_empty == 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470', \
        f"keccak256('') failed: {h_empty}"

    # keccak256("hello") == 1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8
    h_hello = keccak256(b'hello').hex()
    assert h_hello == '1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8', \
        f"keccak256('hello') failed: {h_hello}"

    # secp256k1: well-known test key
    # private key = 1 → public key = G
    pk1 = (1).to_bytes(32, 'big')
    pub1 = pubkey_from_privkey(pk1)
    assert pub1 == (_Gx, _Gy), "pubkey(1) != G"

    # Address for private key = 1 (Vitalik's "test" key, widely published)
    addr = pubkey_to_address(pub1)
    assert addr.lower() == '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf', \
        f"address(1) wrong: {addr}"

    print("✓ keccak256 vectors OK")
    print("✓ secp256k1 pubkey OK")
    print("✓ address derivation OK")

    # Sign a known hash and verify r determinism (RFC 6979)
    msg = keccak256(b'test message')
    sig = sign_hash(pk1, msg)
    assert len(sig) == 65
    # Re-sign must be identical (deterministic)
    sig2 = sign_hash(pk1, msg)
    assert sig == sig2, "RFC 6979 not deterministic"
    print("✓ ECDSA sign deterministic OK")

    print("\nAll crypto self-tests passed.")


if __name__ == '__main__':
    _self_test()
