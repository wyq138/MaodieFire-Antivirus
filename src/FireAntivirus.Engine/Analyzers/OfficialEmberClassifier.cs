// 官方 EMBER2024_PE 模型分类器（真正接进扫描链的 EMBER V3 判定）：
//   模型 = 官方 EMBER2024_PE.model（500 树 × 2568 维，明文 LightGBM v4），作为嵌入资源编译进 DLL，
//          随程序分发、零外部依赖、离线可用（不再依赖 ml_models/ 或 ProgramData 的外部文件）。
//   特征 = ThremberFeatureExtractor（逐位对齐官方 thrember features.py，12/12 段误差 0）。
//   推理 = LightGbmModel（纯 C# 逐位复现 LightGBM 决策语义，score 与官方 Python 一致）。
//   阈值 = 官方 decision_threshold 0.689297（FPR=1% 下 TPR 最高点，KDD'25 benchmark）。
//   设计：进程内单例惰性加载；模型缺失/损坏时 IsAvailable=false，如实降级，不伪造判定。
using System;
using System.IO;
using System.Reflection;

namespace FireAntivirus.Engine.Analyzers
{
    public static class OfficialEmberClassifier
    {
        /// <summary>官方 EMBER2024 判定阈值（FPR=1% 校准点）。</summary>
        public const double OfficialThreshold = 0.689297;

        private const string ResourceName = "FireAntivirus.EMBER2024_PE.model";
        private static readonly object _lock = new object();
        private static LightGbmModel? _model;
        private static bool _tried;
        private static string _source = "未加载";

        /// <summary>模型是否已成功加载（缺失/损坏返回 false）。</summary>
        public static bool IsAvailable
        {
            get { EnsureLoaded(); return _model != null; }
        }

        public static string ModelSource
        {
            get { EnsureLoaded(); return _source; }
        }

        public static int TreeCount => IsAvailable ? _model!.TreeCount : 0;
        public static int FeatureCount => IsAvailable ? _model!.FeatureCount : 0;
        public static double Threshold => OfficialThreshold;

        private static void EnsureLoaded()
        {
            if (_tried) return;
            lock (_lock)
            {
                if (_tried) return;
                _tried = true;
                try
                {
                    var asm = typeof(OfficialEmberClassifier).Assembly;
                    using var stream = asm.GetManifestResourceStream(ResourceName);
                    if (stream == null)
                    {
                        _source = "官方 EMBER 模型未嵌入（资源缺失）";
                        return;
                    }
                    _model = LightGbmModel.Load(stream);
                    if (_model.FeatureCount != ThremberFeatureExtractor.FeatureCount || _model.TreeCount <= 0)
                    {
                        _model = null;
                        _source = "官方 EMBER 模型结构无效";
                        return;
                    }
                    _source = $"官方 EMBER2024_PE（{_model.TreeCount} 棵树 / {_model.FeatureCount} 维，阈值 {OfficialThreshold}）";
                }
                catch (Exception ex)
                {
                    _model = null;
                    _source = "官方 EMBER 模型加载失败: " + ex.Message;
                }
            }
        }

        /// <summary>
        /// 对文件提取 2568 维官方特征并推理，返回 sigmoid 恶意概率 [0,1]。
        /// 模型不可用或非 PE 时抛异常/返回 false，由调用方跳过该票（不伪造判定）。
        /// </summary>
        public static bool TryPredictProbability(string filePath, out double probability)
        {
            probability = 0;
            EnsureLoaded();
            if (_model == null) return false;
            try
            {
                var extractor = new ThremberFeatureExtractor();
                float[] feats = extractor.ExtractFile(filePath);
                var d = new double[feats.Length];
                for (int i = 0; i < feats.Length; i++) d[i] = feats[i];
                probability = _model.PredictProbability(d);
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>概率是否达到官方判定阈值。</summary>
        public static bool IsMalicious(double probability) => probability >= OfficialThreshold;
    }
}
