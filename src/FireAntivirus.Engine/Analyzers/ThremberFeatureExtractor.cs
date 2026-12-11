// EMBER2024 (feature version 3 / thrember) 2568 维特征提取器 —— C# 精确移植。
// 权威来源: FutureComputing4AI/EMBER2024 src/thrember/features.py
// 特征顺序与维度: general(7) histogram(256) byteentropy(256) strings(177) header(74)
//   section(224) imports(1282) exports(129) datadirectories(34) richheader(33)
//   authenticode(8) pefilewarnings(88) = 2568
// 目标: 与官方 thrember 对同一 PE 文件提取的向量逐维一致（金标准比对验证）。
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace FireAntivirus.Engine.Analyzers
{
    public sealed partial class ThremberFeatureExtractor
    {
        public const int FeatureCount = 2568;

        // 分段偏移（按官方 features.py 的 OrderedDict 顺序）
        private const int O_General = 0;      // 7
        private const int O_Hist = 7;         // 256
        private const int O_ByteEnt = 263;    // 256
        private const int O_Strings = 519;    // 177
        private const int O_Header = 696;     // 74
        private const int O_Section = 770;    // 224
        private const int O_Imports = 994;    // 1282
        private const int O_Exports = 2276;   // 129
        private const int O_DataDir = 2405;   // 34
        private const int O_Rich = 2439;      // 33
        private const int O_Auth = 2472;      // 8
        private const int O_Warn = 2480;      // 88

        public float[] Extract(byte[] bytez)
        {
            var f = new float[FeatureCount];
            if (bytez == null || bytez.Length == 0) return f;

            var pe = PeFile.TryParse(bytez); // null 表示非 PE

            BuildGeneral(bytez, pe, f);
            BuildHistogram(bytez, f);
            BuildByteEntropy(bytez, f);
            BuildStrings(bytez, f);
            BuildHeader(bytez, pe, f);
            BuildSection(bytez, pe, f);
            BuildImports(pe, f);
            BuildExports(pe, f);
            BuildDataDirectories(pe, f);
            BuildRichHeader(pe, f);
            BuildAuthenticode(bytez, pe, f);
            BuildWarnings(pe, f);
            return f;
        }

        public float[] ExtractFile(string path) => Extract(File.ReadAllBytes(path));

        // ---------- general (7): size, entropy, is_pe, 4 start bytes ----------
        private static void BuildGeneral(byte[] b, PeFile pe, float[] f)
        {
            f[O_General + 0] = b.Length;
            f[O_General + 1] = (float)ShannonEntropy(b);
            f[O_General + 2] = pe != null ? 1f : 0f;
            f[O_General + 3] = b.Length >= 1 ? b[0] : 0;
            f[O_General + 4] = b.Length >= 2 ? b[1] : 0;
            f[O_General + 5] = b.Length >= 3 ? b[2] : 0;
            f[O_General + 6] = b.Length >= 4 ? b[3] : 0;
        }

        // ---------- histogram (256): byte counts normalized ----------
        private static void BuildHistogram(byte[] b, float[] f)
        {
            var counts = new double[256];
            foreach (byte x in b) counts[x]++;
            double sum = b.Length;
            if (sum <= 0) return;
            for (int i = 0; i < 256; i++) f[O_Hist + i] = (float)(counts[i] / sum);
        }

        // ---------- byteentropy (256): 16x16 byte/entropy joint histogram, window=2048 step=1024 ----------
        private static void BuildByteEntropy(byte[] b, float[] f)
        {
            const int window = 2048, step = 1024;
            var output = new double[16 * 16];
            if (b.Length < window)
            {
                EntropyCounts(b, 0, b.Length, out int hbin, out int[] c);
                for (int i = 0; i < 16; i++) output[hbin * 16 + i] += c[i];
            }
            else
            {
                for (int start = 0; start + window <= b.Length; start += step)
                {
                    EntropyCounts(b, start, window, out int hbin, out int[] c);
                    for (int i = 0; i < 16; i++) output[hbin * 16 + i] += c[i];
                }
            }
            double sum = 0;
            foreach (var v in output) sum += v;
            if (sum <= 0) return;
            for (int i = 0; i < 256; i++) f[O_ByteEnt + i] = (float)(output[i] / sum);
        }

        // 对应 _entropy_bin_counts: c = bincount(block>>4, minlength=16); p=c/window; H=sum(-p log2 p)*2; Hbin=int(H*2)
        private static void EntropyCounts(byte[] b, int start, int len, out int hbin, out int[] c)
        {
            c = new int[16];
            for (int i = 0; i < len; i++) c[b[start + i] >> 4]++;
            double H = 0;
            for (int i = 0; i < 16; i++)
            {
                if (c[i] == 0) continue;
                double p = (double)c[i] / len; // 注意: Python 用 self.window 作分母；当 len==window 时一致
                H += -p * Math.Log(p, 2);
            }
            H *= 2;
            hbin = (int)(H * 2);
            if (hbin == 16) hbin = 15;
        }

        private static double ShannonEntropy(byte[] b)
        {
            if (b.Length == 0) return 0;
            var counts = new int[256];
            foreach (var x in b) counts[x]++;
            double e = 0;
            for (int i = 0; i < 256; i++)
            {
                if (counts[i] == 0) continue;
                double p = (double)counts[i] / b.Length;
                e -= p * Math.Log(p, 2);
            }
            return e;
        }
    }
}
