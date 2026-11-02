<?php

namespace SecureToken\Opaque;

use GMP;

class Curve
{
    public static function p(): GMP
    {
        return gmp_init('0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff', 16);
    }

    public static function b(): GMP
    {
        return gmp_init('0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b', 16);
    }

    public static function n(): GMP
    {
        return gmp_init('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551', 16);
    }

    public static function modPow(GMP $base, GMP $exp, GMP $mod): GMP
    {
        return gmp_powm($base, $exp, $mod);
    }

    public static function modInverse(GMP $val, GMP $mod): GMP
    {
        return gmp_powm($val, gmp_sub($mod, gmp_init(2)), $mod);
    }

    private static function double(GMP $x, GMP $y, GMP $z, GMP $p): array
    {
        if (gmp_cmp($z, gmp_init(0)) === 0) {
            return [gmp_init(0), gmp_init(0), gmp_init(0)];
        }
        $s = gmp_mod(gmp_mul(gmp_init(4), gmp_mul($x, gmp_mul($y, $y))), $p);
        $z2 = gmp_mul($z, $z);
        $m = gmp_mod(gmp_mul(gmp_init(3), gmp_mul(gmp_sub($x, $z2), gmp_add($x, $z2))), $p);
        $nx = gmp_mod(gmp_sub(gmp_mul($m, $m), gmp_mul(gmp_init(2), $s)), $p);
        if (gmp_sign($nx) < 0) $nx = gmp_add($nx, $p);

        $y4 = gmp_powm($y, gmp_init(4), $p);
        $ny = gmp_mod(gmp_sub(gmp_mul($m, gmp_sub($s, $nx)), gmp_mul(gmp_init(8), $y4)), $p);
        if (gmp_sign($ny) < 0) $ny = gmp_add($ny, $p);

        $nz = gmp_mod(gmp_mul(gmp_init(2), gmp_mul($y, $z)), $p);
        return [$nx, $ny, $nz];
    }

    private static function add(GMP $x1, GMP $y1, GMP $z1, GMP $x2, GMP $y2, GMP $z2, GMP $p): array
    {
        if (gmp_cmp($z1, gmp_init(0)) === 0) return [$x2, $y2, $z2];
        if (gmp_cmp($z2, gmp_init(0)) === 0) return [$x1, $y1, $z1];

        $u1 = gmp_mod(gmp_mul($x1, gmp_mul($z2, $z2)), $p);
        $u2 = gmp_mod(gmp_mul($x2, gmp_mul($z1, $z1)), $p);
        $s1 = gmp_mod(gmp_mul($y1, gmp_powm($z2, gmp_init(3), $p)), $p);
        $s2 = gmp_mod(gmp_mul($y2, gmp_powm($z1, gmp_init(3), $p)), $p);

        if (gmp_cmp($u1, $u2) === 0) {
            if (gmp_cmp($s1, $s2) !== 0) {
                return [gmp_init(0), gmp_init(0), gmp_init(0)];
            }
            return self::double($x1, $y1, $z1, $p);
        }

        $h = gmp_mod(gmp_sub($u2, $u1), $p);
        if (gmp_sign($h) < 0) $h = gmp_add($h, $p);

        $r = gmp_mod(gmp_sub($s2, $s1), $p);
        if (gmp_sign($r) < 0) $r = gmp_add($r, $p);

        $h2 = gmp_mod(gmp_mul($h, $h), $p);
        $h3 = gmp_mod(gmp_mul($h, $h2), $p);

        $nx = gmp_mod(gmp_sub(gmp_sub(gmp_mul($r, $r), $h3), gmp_mul(gmp_init(2), gmp_mul($u1, $h2))), $p);
        if (gmp_sign($nx) < 0) $nx = gmp_add($nx, $p);

        $ny = gmp_mod(gmp_sub(gmp_mul($r, gmp_sub(gmp_mul($u1, $h2), $nx)), gmp_mul($s1, $h3)), $p);
        if (gmp_sign($ny) < 0) $ny = gmp_add($ny, $p);

        $nz = gmp_mod(gmp_mul($h, gmp_mul($z1, $z2)), $p);
        return [$nx, $ny, $nz];
    }

    public static function scalarMult(GMP $x, GMP $y, GMP $k): array
    {
        $p = self::p();
        $n = self::n();

        $rx = gmp_init(0);
        $ry = gmp_init(0);
        $rz = gmp_init(0);

        $bx = $x;
        $by = $y;
        $bz = gmp_init(1);

        $scalar = gmp_mod($k, $n);
        while (gmp_cmp($scalar, gmp_init(0)) > 0) {
            if (gmp_testbit($scalar, 0)) {
                list($rx, $ry, $rz) = self::add($rx, $ry, $rz, $bx, $by, $bz, $p);
            }
            list($bx, $by, $bz) = self::double($bx, $by, $bz, $p);
            $scalar = gmp_div_q($scalar, gmp_init(2));
        }

        if (gmp_cmp($rz, gmp_init(0)) === 0) {
            return [gmp_init(0), gmp_init(0)];
        }

        $invZ = self::modInverse($rz, $p);
        $invZ2 = gmp_mod(gmp_mul($invZ, $invZ), $p);
        $invZ3 = gmp_mod(gmp_mul($invZ2, $invZ), $p);

        return [
            gmp_mod(gmp_mul($rx, $invZ2), $p),
            gmp_mod(gmp_mul($ry, $invZ3), $p)
        ];
    }

    public static function hashToGroup(string $password): array
    {
        $p = self::p();
        $b = self::b();
        $counter = 0;

        while (true) {
            $buf = pack('N', $counter);
            $digest = hash('sha256', 'OPAQUE-P256-HASH-TO-GROUP-v1' . $password . $buf, true);
            $x = gmp_mod(gmp_import($digest), $p);

            $x3 = gmp_powm($x, gmp_init(3), $p);
            $threeX = gmp_mod(gmp_mul(gmp_init(3), $x), $p);
            $rhs = gmp_mod(gmp_add(gmp_sub($x3, $threeX), $b), $p);
            if (gmp_sign($rhs) < 0) $rhs = gmp_add($rhs, $p);

            $exp = gmp_div_q(gmp_add($p, gmp_init(1)), gmp_init(4));
            $y = gmp_powm($rhs, $exp, $p);

            if (gmp_cmp(gmp_powm($y, gmp_init(2), $p), $rhs) === 0) {
                return [$x, $y];
            }
            $counter++;
        }
    }

    public static function marshalPoint(GMP $x, GMP $y): string
    {
        $xHex = str_pad(gmp_strval($x, 16), 64, '0', STR_PAD_LEFT);
        $yHex = str_pad(gmp_strval($y, 16), 64, '0', STR_PAD_LEFT);
        return "\x04" . hex2bin($xHex) . hex2bin($yHex);
    }

    public static function unmarshalPoint(string $bytes): array
    {
        if (strlen($bytes) !== 65 || ord($bytes[0]) !== 0x04) {
            throw new \InvalidArgumentException('invalid uncompressed EC point');
        }
        $xHex = bin2hex(substr($bytes, 1, 32));
        $yHex = bin2hex(substr($bytes, 33, 32));
        return [gmp_init($xHex, 16), gmp_init($yHex, 16)];
    }

    public static function randomScalar(): GMP
    {
        $n = self::n();
        while (true) {
            $bytes = random_bytes(32);
            $r = gmp_mod(gmp_import($bytes), $n);
            if (gmp_cmp($r, gmp_init(0)) > 0) {
                return $r;
            }
        }
    }
}

