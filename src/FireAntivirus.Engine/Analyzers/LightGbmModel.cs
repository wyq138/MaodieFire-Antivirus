// 纯 C# LightGBM v4 明文模型加载与推理（不依赖 ONNX / 原生 DLL）。
// 逐位复现 Microsoft LightGBM include/LightGBM/tree.h 的决策语义：
//   decision_type bit0 = categorical, bit1 = default_left, bit2~3 = missing_type
//   数值分裂: fval <= threshold 走左，否则走右
//   类别分裂: 转 int 后在 cat_threshold 位图中查找，命中走左，否则走右；NaN/负整数走右
//   叶子用 ~leaf（负数）编码，~node 还原
//   多棵树输出求和后经 sigmoid 得到概率（objective=binary sigmoid, shrinkage 已固化在 leaf_value）
// 官方 EMBER2024_PE.model: 500 树 × 64 叶, num_class=1, max_feature_idx=2567(2568 维)。
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;

namespace FireAntivirus.Engine.Analyzers
{
    public sealed class LightGbmModel
    {
        private const int KCategoricalMask = 1;
        private const int KDefaultLeftMask = 2;
        private const double KZeroThreshold = 1e-35; // LightGBM kZeroThreshold
        // LightGBM 官方 enum MissingType { None = 0, Zero = 1, NaN = 2 }（见 include/LightGBM/bin.h）。
        // 此前误按 { Zero=0, NaN=1 } 解释，导致 dt=2(None) 的 0 值被当缺失走默认分支，
        // 全零/含零样本大规模误判（score 0.46→1.0），是多棵树叶号与官方不符的根因。
        private const int MissingNone = 0;
        private const int MissingZero = 1;
        private const int MissingNaN = 2;

        public int FeatureCount { get; private set; }
        public int TreeCount => _trees.Count;
        public string Objective { get; private set; } = "binary sigmoid";

        private readonly List<DecisionTree> _trees = new List<DecisionTree>();

        private sealed class DecisionTree
        {
            public int NumLeaves;
            public int NumCat;
            public int[] SplitFeature = Array.Empty<int>();
            public double[] Threshold = Array.Empty<double>();
            public int[] DecisionType = Array.Empty<int>();
            public int[] LeftChild = Array.Empty<int>();
            public int[] RightChild = Array.Empty<int>();
            public double[] LeafValue = Array.Empty<double>();

            // 类别分裂位图: cat_boundaries (长度 num_cat+1) + cat_threshold (bitset 数组)
            public int[] CatBoundaries = Array.Empty<int>();
            public uint[] CatThreshold = Array.Empty<uint>();

            public double Predict(double[] f)
            {
                if (NumLeaves <= 1) return LeafValue.Length > 0 ? LeafValue[0] : 0.0;
                int node = 0;
                // LightGBM GetLeaf: num_cat>0 时用 Decision（区分数值/类别），否则纯数值
                if (NumCat > 0)
                {
                    while (node >= 0)
                    {
                        double fval = f[SplitFeature[node]];
                        node = Decision(fval, node);
                    }
                }
                else
                {
                    while (node >= 0)
                    {
                        double fval = f[SplitFeature[node]];
                        node = NumericalDecision(fval, node);
                    }
                }
                return LeafValue[~node];
            }

            private int Decision(double fval, int node)
            {
                if ((DecisionType[node] & KCategoricalMask) != 0)
                    return CategoricalDecision(fval, node);
                return NumericalDecision(fval, node);
            }

            private int NumericalDecision(double fval, int node)
            {
                int dt = DecisionType[node];
                int missingType = (dt >> 2) & 3;
                // 官方 tree.h: if isnan(fval) && missing_type != NaN, fval = 0.0f
                if (double.IsNaN(fval) && missingType != MissingNaN)
                    fval = 0.0;

                bool isMissing =
                    (missingType == MissingZero && fval >= -KZeroThreshold && fval <= KZeroThreshold) ||
                    (missingType == MissingNaN && double.IsNaN(fval));

                if (isMissing)
                    return (dt & KDefaultLeftMask) != 0 ? LeftChild[node] : RightChild[node];

                return fval <= Threshold[node] ? LeftChild[node] : RightChild[node];
            }

            private int CategoricalDecision(double fval, int node)
            {
                if (double.IsNaN(fval)) return RightChild[node];
                int intFval = (int)fval; // C++ static_cast<int>: 截断
                if (intFval < 0) return RightChild[node];

                int catIdx = (int)Threshold[node]; // threshold 作为类别集合索引
                if (catIdx < 0 || catIdx + 1 >= CatBoundaries.Length) return RightChild[node];

                int begin = CatBoundaries[catIdx];
                int end = CatBoundaries[catIdx + 1];
                return FindInBitset(CatThreshold, begin, end - begin, intFval)
                    ? LeftChild[node] : RightChild[node];
            }

            private static bool FindInBitset(uint[] bits, int start, int nBits, int pos)
            {
                if (pos < 0 || pos >= nBits) return false;
                int i = start + (pos >> 5);
                if (i < 0 || i >= bits.Length) return false;
                return (bits[i] & (1u << (pos & 31))) != 0;
            }
        }

        public static LightGbmModel Load(string modelPath)
        {
            if (!File.Exists(modelPath)) throw new FileNotFoundException("LightGBM 模型不存在", modelPath);
            using var stream = File.OpenRead(modelPath);
            return Load(stream);
        }

        /// <summary>从流加载（支持嵌入资源，无需落盘）。</summary>
        public static LightGbmModel Load(Stream stream)
        {
            var model = new LightGbmModel();
            DecisionTree? cur = null;
            using var reader = new StreamReader(stream);
            string? raw;
            while ((raw = reader.ReadLine()) != null)
            {
                var line = raw.Trim();
                if (line.Length == 0) continue;
                int eq = line.IndexOf('=');
                if (eq < 0) continue;
                string key = line.Substring(0, eq);
                string val = line.Substring(eq + 1);

                // 头元信息
                if (key == "max_feature_idx") { model.FeatureCount = int.Parse(val, CultureInfo.InvariantCulture) + 1; continue; }
                if (key == "objective") { model.Objective = val; continue; }

                if (key == "Tree")
                {
                    cur = new DecisionTree();
                    model._trees.Add(cur);
                    continue;
                }
                if (cur == null) continue;

                switch (key)
                {
                    case "num_leaves": cur.NumLeaves = int.Parse(val, CultureInfo.InvariantCulture); break;
                    case "num_cat": cur.NumCat = int.Parse(val, CultureInfo.InvariantCulture); break;
                    case "split_feature": cur.SplitFeature = ParseInts(val); break;
                    case "threshold": cur.Threshold = ParseDoubles(val); break;
                    case "decision_type": cur.DecisionType = ParseInts(val); break;
                    case "left_child": cur.LeftChild = ParseInts(val); break;
                    case "right_child": cur.RightChild = ParseInts(val); break;
                    case "leaf_value": cur.LeafValue = ParseDoubles(val); break;
                    case "cat_boundaries": cur.CatBoundaries = ParseInts(val); break;
                    case "cat_threshold": cur.CatThreshold = ParseUInts(val); break;
                }
            }
            return model;
        }

        /// <summary>返回 sigmoid 后的恶意概率 [0,1]。</summary>
        public double PredictProbability(double[] features)
        {
            if (features == null || features.Length < FeatureCount)
                throw new ArgumentException($"特征维度不足：需要 {FeatureCount}，实际 {features?.Length ?? 0}");
            double raw = 0.0;
            for (int i = 0; i < _trees.Count; i++) raw += _trees[i].Predict(features);
            // binary sigmoid: 1/(1+exp(-raw))，用稳定形式避免溢出
            if (raw >= 0)
            {
                double e = Math.Exp(-raw);
                return 1.0 / (1.0 + e);
            }
            else
            {
                double e = Math.Exp(raw);
                return e / (1.0 + e);
            }
        }

        /// <summary>返回 sigmoid 前的原始累加分（raw score）。</summary>
        public double PredictRaw(double[] features)
        {
            double raw = 0.0;
            for (int i = 0; i < _trees.Count; i++) raw += _trees[i].Predict(features);
            return raw;
        }

        private static int[] ParseInts(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return Array.Empty<int>();
            var parts = s.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            var arr = new int[parts.Length];
            for (int i = 0; i < parts.Length; i++)
                arr[i] = int.Parse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture);
            return arr;
        }

        private static uint[] ParseUInts(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return Array.Empty<uint>();
            var parts = s.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            var arr = new uint[parts.Length];
            for (int i = 0; i < parts.Length; i++)
                arr[i] = uint.Parse(parts[i], NumberStyles.Integer, CultureInfo.InvariantCulture);
            return arr;
        }

        private static double[] ParseDoubles(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return Array.Empty<double>();
            var parts = s.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            var arr = new double[parts.Length];
            for (int i = 0; i < parts.Length; i++)
                arr[i] = double.Parse(parts[i], NumberStyles.Float, CultureInfo.InvariantCulture);
            return arr;
        }
    }
}
