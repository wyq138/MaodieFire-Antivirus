// sklearn FeatureHasher 的哈希基础设施：MurmurHash3 x86 32-bit (seed=0)，signed int32 输出。
// 精确复现 sklearn.utils.murmurhash.murmurhash3_bytes_s32，用于对齐 thrember 的 FeatureHasher。
using System;
using System.Text;

namespace FireAntivirus.Engine.Analyzers
{
    public static class SklearnHash
    {
        // MurmurHash3 x86 32-bit, seed = 0
        public static int MurmurHash3S32(byte[] data, int len)
        {
            const uint c1 = 0xcc9e2d51;
            const uint c2 = 0x1b873593;
            const uint seed = 0;

            uint h1 = seed;
            int nblocks = len / 4;

            for (int i = 0; i < nblocks; i++)
            {
                uint k1 = (uint)(data[i * 4] | (data[i * 4 + 1] << 8) | (data[i * 4 + 2] << 16) | (data[i * 4 + 3] << 24));
                k1 *= c1;
                k1 = Rotl32(k1, 15);
                k1 *= c2;
                h1 ^= k1;
                h1 = Rotl32(h1, 13);
                h1 = h1 * 5 + 0xe6546b64;
            }

            // tail
            uint k1Tail = 0;
            int tailStart = nblocks * 4;
            switch (len & 3)
            {
                case 3: k1Tail ^= (uint)data[tailStart + 2] << 16; goto case 2;
                case 2: k1Tail ^= (uint)data[tailStart + 1] << 8; goto case 1;
                case 1: k1Tail ^= data[tailStart];
                    k1Tail *= c1;
                    k1Tail = Rotl32(k1Tail, 15);
                    k1Tail *= c2;
                    h1 ^= k1Tail;
                    break;
            }

            // finalization
            h1 ^= (uint)len;
            h1 ^= h1 >> 16;
            h1 *= 0x85ebca6b;
            h1 ^= h1 >> 13;
            h1 *= 0xc2b2ae35;
            h1 ^= h1 >> 16;

            return unchecked((int)h1);
        }

        private static uint Rotl32(uint x, int r) => (x << r) | (x >> (32 - r));

        public static int HashString(string s) => MurmurHash3S32(Encoding.UTF8.GetBytes(s), Encoding.UTF8.GetByteCount(s));

        // sklearn _hashing_fast.pyx: index = abs(h) % n_features
        // 特例 h == int.MinValue: (2147483647 - (n-1)) % n
        public static int FeatureIndex(string s, int n)
        {
            int h = HashString(s);
            return FeatureIndexFromHash(h, n);
        }

        public static int FeatureIndexFromHash(int h, int n)
        {
            if (h == int.MinValue) return (int)(((long)int.MaxValue - (n - 1)) % n);
            return Math.Abs(h) % n;
        }

        // sklearn: value *= (h >= 0) ? 1 : -1
        public static int FeatureSign(int h) => h >= 0 ? 1 : -1;

        // pair 输入的 value 类型处理与 string 一致（hash key 名）。
        public static int FeatureIndexPair(string key, int n) => FeatureIndex(key, n);
    }
}
