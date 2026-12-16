// Test-only Ed25519 signature verifier used by NreaVerifierSelfTest.
//
// NreaVerifier.cs intentionally does not implement Ed25519 (the library takes an
// ed25519Verifier callback because .NET has no built-in Ed25519 API). This file
// supplies a real RFC 8032 Ed25519 verification implementation for the self-test so
// the callback path is exercised end-to-end without external packages. It is NOT
// constant-time and is NOT intended for production use.

using System;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

namespace NreaVerifierSelfTest
{
    internal static class TestEd25519
    {
        private static readonly BigInteger P = (BigInteger.One << 255) - 19;
        private static readonly BigInteger L =
            (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
        private static readonly BigInteger D = Mod(-121665 * Inv(121666));
        private static readonly BigInteger I = BigInteger.ModPow(2, (P - 1) / 4, P);
        private static readonly Point BasePoint = DecodeBasePoint();

        private readonly struct Point
        {
            public readonly BigInteger X;
            public readonly BigInteger Y;
            public readonly BigInteger Z;
            public readonly BigInteger T;

            public Point(BigInteger x, BigInteger y, BigInteger z, BigInteger t)
            {
                X = x;
                Y = y;
                Z = z;
                T = t;
            }
        }

        private static BigInteger Mod(BigInteger x)
        {
            BigInteger r = x % P;
            return r.Sign < 0 ? r + P : r;
        }

        private static BigInteger Inv(BigInteger x)
        {
            return BigInteger.ModPow(Mod(x), P - 2, P);
        }

        private static Point Identity()
        {
            return new Point(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
        }

        private static Point Add(Point p, Point q)
        {
            BigInteger a = Mod((p.Y - p.X) * (q.Y - q.X));
            BigInteger b = Mod((p.Y + p.X) * (q.Y + q.X));
            BigInteger c = Mod(p.T * 2 * D * q.T);
            BigInteger d = Mod(p.Z * 2 * q.Z);
            BigInteger e = Mod(b - a);
            BigInteger f = Mod(d - c);
            BigInteger g = Mod(d + c);
            BigInteger h = Mod(b + a);
            return new Point(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
        }

        private static Point ScalarMult(BigInteger scalar, Point point)
        {
            Point result = Identity();
            Point addend = point;
            BigInteger k = scalar;
            while (k > 0)
            {
                if ((k & 1) == 1)
                    result = Add(result, addend);
                addend = Add(addend, addend);
                k >>= 1;
            }
            return result;
        }

        private static bool TryDecodePoint(byte[] bytes, out Point point)
        {
            point = default;
            if (bytes.Length != 32)
                return false;
            byte[] yBytes = new byte[32];
            Array.Copy(bytes, yBytes, 32);
            int sign = (yBytes[31] >> 7) & 1;
            yBytes[31] &= 0x7f;
            BigInteger y = new BigInteger(yBytes, isUnsigned: true, isBigEndian: false);
            if (y >= P)
                return false;
            BigInteger y2 = Mod(y * y);
            BigInteger u = Mod(y2 - 1);
            BigInteger v = Mod(D * y2 + 1);
            BigInteger x2 = Mod(u * Inv(v));
            BigInteger x = BigInteger.ModPow(x2, (P + 3) / 8, P);
            if (Mod(x * x) != x2)
                x = Mod(x * I);
            if (Mod(x * x) != x2)
                return false;
            if (x.IsZero && sign == 1)
                return false;
            int xSign = x.IsEven ? 0 : 1;
            if (xSign != sign)
                x = Mod(-x);
            point = new Point(x, y, BigInteger.One, Mod(x * y));
            return true;
        }

        private static Point DecodeBasePoint()
        {
            // Standard compressed Ed25519 base point: 0x58 followed by 31 0x66 bytes.
            byte[] encoded = new byte[32];
            encoded[0] = 0x58;
            for (int i = 1; i < 32; i++)
                encoded[i] = 0x66;
            if (!TryDecodePoint(encoded, out var point))
                throw new InvalidOperationException("failed to decode Ed25519 base point");
            return point;
        }

        private static bool PointsEqual(Point p, Point q)
        {
            return Mod(p.X * q.Z - q.X * p.Z).IsZero && Mod(p.Y * q.Z - q.Y * p.Z).IsZero;
        }

        public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
        {
            if (publicKey == null || message == null || signature == null)
                return false;
            if (publicKey.Length != 32 || signature.Length != 64)
                return false;
            BigInteger s = new BigInteger(signature.AsSpan(32, 32), isUnsigned: true, isBigEndian: false);
            if (s >= L)
                return false;
            if (!TryDecodePoint(publicKey, out var a))
                return false;
            byte[] rBytes = new byte[32];
            Array.Copy(signature, rBytes, 32);
            if (!TryDecodePoint(rBytes, out var r))
                return false;

            byte[] hashInput = new byte[64 + message.Length];
            Buffer.BlockCopy(rBytes, 0, hashInput, 0, 32);
            Buffer.BlockCopy(publicKey, 0, hashInput, 32, 32);
            Buffer.BlockCopy(message, 0, hashInput, 64, message.Length);
            byte[] hBytes = SHA512.HashData(hashInput);
            BigInteger h = new BigInteger(hBytes, isUnsigned: true, isBigEndian: false) % L;

            Point lhs = ScalarMult(s, BasePoint);
            Point rhs = Add(r, ScalarMult(h, a));
            return PointsEqual(lhs, rhs);
        }
    }
}
