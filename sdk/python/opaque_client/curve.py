import hashlib
import os

P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

def mod_inverse(val: int, mod: int) -> int:
    return pow(val, mod - 2, mod)

def double_point(x: int, y: int, z: int) -> tuple[int, int, int]:
    if z == 0:
        return (0, 0, 0)
    s = (4 * x * y * y) % P
    m = (3 * (x - z * z) * (x + z * z)) % P
    nx = (m * m - 2 * s) % P
    y4 = pow(y, 4, P)
    ny = (m * (s - nx) - 8 * y4) % P
    nz = (2 * y * z) % P
    return (nx, ny, nz)

def add_point(x1: int, y1: int, z1: int, x2: int, y2: int, z2: int) -> tuple[int, int, int]:
    if z1 == 0:
        return (x2, y2, z2)
    if z2 == 0:
        return (x1, y1, z1)
    u1 = (x1 * pow(z2, 2, P)) % P
    u2 = (x2 * pow(z1, 2, P)) % P
    s1 = (y1 * pow(z2, 3, P)) % P
    s2 = (y2 * pow(z1, 3, P)) % P
    if u1 == u2:
        if s1 != s2:
            return (0, 0, 0)
        return double_point(x1, y1, z1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h2 = (h * h) % P
    h3 = (h * h2) % P
    nx = (r * r - h3 - 2 * u1 * h2) % P
    ny = (r * (u1 * h2 - nx) - s1 * h3) % P
    nz = (h * z1 * z2) % P
    return (nx, ny, nz)

def scalar_mult(x: int, y: int, k: int) -> tuple[int, int]:
    rx, ry, rz = 0, 0, 0
    bx, by, bz = x, y, 1
    scalar = k % N
    while scalar > 0:
        if scalar & 1:
            rx, ry, rz = add_point(rx, ry, rz, bx, by, bz)
        bx, by, bz = double_point(bx, by, bz)
        scalar >>= 1
    if rz == 0:
        return (0, 0)
    inv_z = mod_inverse(rz, P)
    inv_z2 = (inv_z * inv_z) % P
    inv_z3 = (inv_z2 * inv_z) % P
    return ((rx * inv_z2) % P, (ry * inv_z3) % P)

def hash_to_group(data: bytes) -> tuple[int, int]:
    counter = 0
    while True:
        h = hashlib.sha256()
        h.update(b"OPAQUE-P256-HASH-TO-GROUP-v1")
        h.update(data)
        h.update(counter.to_bytes(4, "big"))
        digest = h.digest()
        x = int.from_bytes(digest, "big") % P

        rhs = (pow(x, 3, P) - 3 * x + B) % P
        y = pow(rhs, (P + 1) // 4, P)
        if pow(y, 2, P) == rhs:
            return (x, y)
        counter += 1

def marshal_point(x: int, y: int) -> bytes:
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")

def unmarshal_point(data: bytes) -> tuple[int, int]:
    if len(data) != 65 or data[0] != 0x04:
        raise ValueError("invalid uncompressed EC point")
    x = int.from_bytes(data[1:33], "big")
    y = int.from_bytes(data[33:65], "big")
    return (x, y)

def random_scalar() -> int:
    while True:
        r = int.from_bytes(os.urandom(32), "big") % N
        if r > 0:
            return r

