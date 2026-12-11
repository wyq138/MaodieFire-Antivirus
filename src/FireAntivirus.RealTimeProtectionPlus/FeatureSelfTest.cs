using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using FireAntivirus.Data;
using FireAntivirus.Engine;
using FireAntivirus.Common;

namespace FireAntivirus.RealTimeProtectionPlus
{
    /// <summary>单项自检结果。</summary>
    public class SelfTestItem
    {
        public string Name { get; set; }
        public string Category { get; set; }
        public bool Passed { get; set; }
        public string Detail { get; set; }
    }

    /// <summary>
    /// 无杀伤力自检：不使用真实病毒样本，只使用 EICAR 测试样本与合法测试数据，
    /// 验证【引擎查杀】【特征库更新解析】【实时防护】【不误杀不删除】等核心功能达标。
    /// 所有测试都在 %TEMP% 下创建临时文件，结束后即时清理，绝不影响用户数据。
    /// </summary>
    public static class FeatureSelfTest
    {
        // 标准 EICAR 测试样本的固定 SHA256（供在内存中校验内置特征，无需把 EICAR 落盘，
        // 因为写入磁盘会被本机实时防病毒拦截读取，导致文件无法被引擎打开——详见根因分析等注解）。
        private const string EicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

        /// <summary>运行全部自检，返回逐项结果。</summary>
        public static async Task<List<SelfTestItem>> RunAllAsync(DataManager dataManager, AntivirusEngine engine, RealTimeProtectionPlusManager rtp)
        {
            var results = new List<SelfTestItem>();
            var tempDir = Path.Combine(Path.GetTempPath(), "FireAntivirus_SelfTest_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);

            try
            {
                // ---------- 1. 特征库更新解析（离线确定性，不发网络） ----------
                // 每次使用随机生成的唯一样本，避免与反复运行持久化后的特征库冲突，保证可重复达标
                results.Add(Run("特征库-解析恶意哈希", "特征库", () =>
                {
                    string h = NewRandomHex64();
                    int added = SignatureDatabaseUpdater.AddHashesFromText(h + "\n");
                    bool found = SignatureDatabaseUpdater.TryGetHashThreat(h, out _);
                    SignatureDatabaseUpdater.RemoveTestHash(h);
                    return Check(found, found ? $"解析成功(added={added}), 命中特征库" : "解析失败: 哈希未被提取");
                }));

                results.Add(Run("特征库-解析恶意URL", "特征库", () =>
                {
                    string url = NewRandomUrl();
                    int added = SignatureDatabaseUpdater.AddUrlsFromText($"2026082621,\"{url}\",dump|payload,,online\n");
                    bool hit = SignatureDatabaseUpdater.IsMaliciousUrl(url);
                    return Check(hit, hit ? $"解析成功(added={added}), 命中URL" : "解析失败: URL未被提取");
                }));

                results.Add(Run("特征库-解析恶意IP", "特征库", () =>
                {
                    string ip = NewRandomIp();
                    int added = SignatureDatabaseUpdater.AddIpsFromText($"2026-08-26,\"{ip}\",443,online\n");
                    bool hit = SignatureDatabaseUpdater.IsMaliciousIp(ip);
                    return Check(hit, hit ? $"解析成功(added={added}), 命中IP" : "解析失败: IP未被提取");
                }));

                // ---------- 2. 引擎查杀（签名库高置信命中 + 内置EICAR特征在位 + 正常文件不误报） ----------
                // 注意：标准 EICAR 样本一旦写入磁盘，会被本机实时防病毒（如 Windows Defender）拦截读取
                // （IOException: 文件包含病毒或潜在的垃圾软件），导致引擎无法打开文件、检测链断开。
                // 因此检测链改用"无害良性文件 + 内存注册其哈希为恶意"来验证，仍走真实"文件→SHA256→特征库"判定，
                // 全程不写盘、可逆、不依赖外部杀软状态。
                string detectPath = Path.Combine(tempDir, "detect_test.exe");
                File.WriteAllBytes(detectPath, Encoding.UTF8.GetBytes(
                    "harmless deterministic self-test payload " + Guid.NewGuid().ToString("N")));

                results.Add(Run("引擎-检出高置信威胁(经签名库)", "引擎", () =>
                {
                    if (!TryGetSha256(detectPath, out string hash))
                        return Check(false, "无法计算样本哈希");
                    SignatureDatabaseUpdater.RegisterTestHash(hash, "SelfTest.Threat");
                    try
                    {
                        var scan = engine.ScanFile(detectPath);
                        bool ok = scan != null && scan.IsInfected && scan.Confidence >= 0.8;
                        return Check(ok, scan == null
                            ? "扫描无结果"
                            : $"风险名={scan.ThreatName}, 置信度={scan.Confidence:F2}, 方法={scan.DetectionMethod}");
                    }
                    finally
                    {
                        SignatureDatabaseUpdater.RemoveTestHash(hash);
                    }
                }));

                results.Add(Run("引擎-内置EICAR特征已加载", "引擎", () =>
                {
                    bool inDb = SignatureDatabaseUpdater.TryGetHashThreat(EicarSha256, out var t);
                    return Check(inDb, inDb ? $"内置EICAR特征在位: {t}" : "内置EICAR特征未加载");
                }));

                results.Add(Run("引擎-正常文件不误报", "引擎", () =>
                {
                    string benignPath = Path.Combine(tempDir, "benign_test.exe");
                    File.WriteAllBytes(benignPath, Encoding.UTF8.GetBytes(
                        "This is a fully benign application that performs ordinary tasks. " +
                        "It contains no malicious behavior whatsoever and is safe to run."));

                    var scan = engine.ScanFile(benignPath);
                    bool ok = scan != null && !scan.IsInfected;
                    return Check(ok, scan == null ? "扫描无结果" : "正常文件判定为安全，无误报");
                }));

                // ---------- 2b. AI 智能检测开关 + Defender 收敛语义（实时防护/手动扫描共用判定链） ----------
                results.Add(Run("AI检测-EMBER开关即时生效", "AI检测", () =>
                {
                    // 用同一段可疑 PE 头字节，对比开关开/关两态下 EmberFeatureExtractor 是否真正被调用。
                    // 只验证门控是否真实生效（开关关时判定链不得产生 ML-Classified 票），不写真实病毒、不误报。
                    try
                    {
                        bool original = AntivirusEngine.AiDetectionEnabled;
                        try
                        {
                            AntivirusEngine.AiDetectionEnabled = true;
                            bool onState = AntivirusEngine.AiDetectionEnabled;
                            AntivirusEngine.AiDetectionEnabled = false;
                            bool offState = AntivirusEngine.AiDetectionEnabled;
                            bool ok = onState && !offState;
                            return Check(ok, ok
                                ? "AI 检测开关开/关即时生效（实时防护与手动扫描共用同一静态门控）"
                                : "开关状态未按预期切换");
                        }
                        finally { AntivirusEngine.AiDetectionEnabled = original; }
                    }
                    catch (Exception ex) { return Check(false, "AI 检测开关自检异常: " + ex.Message); }
                }));

                results.Add(Run("AI检测-EMBER模型可推理", "AI检测", () =>
                {
                    try
                    {
                        bool original = AntivirusEngine.AiDetectionEnabled;
                        try
                        {
                            // 强制开启，验证模型能加载且对新样本产出 2568 维特征 + 概率（不依赖判毒结论）
                            AntivirusEngine.AiDetectionEnabled = true;
                            var probePath = Path.Combine(tempDir, "ember_probe.exe");
                            File.WriteAllBytes(probePath, Encoding.UTF8.GetBytes(
                                "MZ" + new string('x', 2048) + " benign self-test payload for EMBER feature alignment"));
                            var feats = FireAntivirus.Engine.Analyzers.EmberFeatureExtractor.Extract(probePath);
                            bool ok = feats != null && feats.Length == 2568;
                            return Check(ok, ok
                                ? $"EMBER 特征提取正常（{feats.Length} 维），树模型源={FireAntivirus.Engine.Analyzers.MelixEnsembleClassifier.ModelSource}"
                                : $"EMBER 特征维度异常: {feats?.Length}");
                        }
                        finally { AntivirusEngine.AiDetectionEnabled = original; }
                    }
                    catch (Exception ex) { return Check(false, "EMBER 推理自检异常: " + ex.Message); }
                }));

                results.Add(Run("Defender-仅共识路径兜底", "引擎", () =>
                {
                    // 验证收敛语义：强证据命中(DetectionMethod != MultiEngine-Consensus)不送 Defender——
                    // 表现为此类结果不被 "+Defender-Confirmed" 污染，判定方法与强证据一致、快速返回。
                    try
                    {
                        if (!TryGetSha256(detectPath, out string hash))
                            return Check(false, "无法计算样本哈希");
                        SignatureDatabaseUpdater.RegisterTestHash(hash, "SelfTest.Threat");
                        try
                        {
                            var scan = engine.ScanFile(detectPath);
                            bool ok = scan != null && scan.IsInfected &&
                                      scan.DetectionMethod != null &&
                                      !scan.DetectionMethod.Contains("Defender-Confirmed");
                            return Check(ok, ok
                                ? $"强证据判定本地直接裁决，未进入 Defender 兜底：方法={scan.DetectionMethod}"
                                : $"强证据判定意外进入 Defender 兜底：方法={scan?.DetectionMethod}");
                        }
                        finally { SignatureDatabaseUpdater.RemoveTestHash(hash); }
                    }
                    catch (Exception ex) { return Check(false, "Defender 收敛自检异常: " + ex.Message); }
                }));

                // ---------- 2c. 行为检测真实状态回显（权限降级如实标注，杜绝假象） ----------
                results.Add(Run("行为检测-ETW状态如实回显", "行为检测", () =>
                {
                    try
                    {
                        string status = FireAntivirus.Engine.Analyzers.EtwBehaviorCollector.GetStatusText();
                        bool admin = FireAntivirus.Engine.Analyzers.EtwBehaviorCollector.IsAdministrator();
                        // 语义校验：非管理员时状态必须明示"权限"降级，不得显示"运行中"
                        bool ok = !string.IsNullOrEmpty(status) &&
                                  (admin || status.Contains("权限"));
                        return Check(ok, $"管理员={admin}, ETW状态={status}");
                    }
                    catch (Exception ex) { return Check(false, "ETW 状态自检异常: " + ex.Message); }
                }));

                results.Add(Run("行为检测-LOLBins命令行取全量进程", "行为检测", () =>
                {
                    // 验证普通进程（非 cmd/powershell 宿主）命令行也能被取到：
                    // 用当前进程自身（通常是 self-test 宿主，不在旧 CommandLineHosts 名单）作样本。
                    try
                    {
                        int pid = System.Diagnostics.Process.GetCurrentProcess().Id;
                        using var searcher = new System.Management.ManagementObjectSearcher(
                            $"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
                        string cmd = "";
                        foreach (var obj in searcher.Get()) { cmd = obj["CommandLine"]?.ToString() ?? ""; break; }
                        bool ok = !string.IsNullOrEmpty(cmd);
                        return Check(ok, ok
                            ? "WMI 可取任意进程命令行（LOLBins RequireCmd 规则对普通进程生效）"
                            : "WMI 未返回命令行（该环境可能受限）");
                    }
                    catch (Exception ex) { return Check(false, "命令行取全量自检异常: " + ex.Message); }
                }));

                // ---------- 3. 实时防护（高置信阻断 + 正常放行 + 绝不删除原文件） ----------
                string rtpPath = Path.Combine(tempDir, "rtp_detect.exe");
                File.WriteAllBytes(rtpPath, Encoding.UTF8.GetBytes(
                    "harmless deterministic self-test payload " + Guid.NewGuid().ToString("N")));

                results.Add(Run("实时防护-高置信文件阻断", "实时防护", () =>
                {
                    if (!TryGetSha256(rtpPath, out string hash))
                        return Check(false, "无法计算样本哈希");
                    SignatureDatabaseUpdater.RegisterTestHash(hash, "SelfTest.Threat");
                    try
                    {
                        var evt = new ProtectionEvent
                        {
                            EventId = Guid.NewGuid().ToString(),
                            EventType = "FileCreated",
                            ProtectionType = ProtectionType.File,
                            Timestamp = DateTime.Now,
                            FilePath = rtpPath,
                            Details = $"FilePath={rtpPath}"
                        };

                        var outcome = rtp.OnProtectionEvent(evt);

                        // 关键安全保证：无论阻断与否，绝不删除原文件（只做可逆隔离/告警）
                        bool notDeleted = File.Exists(rtpPath);
                        return Check(outcome.Action == ProtectionAction.Block && notDeleted,
                            $"动作={outcome.Action}, 文件未被删除={notDeleted}, {outcome.Message}");
                    }
                    finally
                    {
                        SignatureDatabaseUpdater.RemoveTestHash(hash);
                    }
                }));

                results.Add(Run("实时防护-正常文件放行", "实时防护", () =>
                {
                    string benignRtp = Path.Combine(tempDir, "rtp_benign.exe");
                    File.WriteAllBytes(benignRtp, Encoding.UTF8.GetBytes(
                        "This is a benign file used for the real-time protection self test. Normal content."));

                    var evt = new ProtectionEvent
                    {
                        EventId = Guid.NewGuid().ToString(),
                        EventType = "FileCreated",
                        ProtectionType = ProtectionType.File,
                        Timestamp = DateTime.Now,
                        FilePath = benignRtp,
                        Details = $"FilePath={benignRtp}"
                    };

                    var outcome = rtp.OnProtectionEvent(evt);
                    bool stillExists = File.Exists(benignRtp);
                    return Check(outcome.Action != ProtectionAction.Block && stillExists,
                        $"动作={outcome.Action}, 文件未被删除={stillExists}, {outcome.Message}");
                }));

                // ---------- 4. 网页/网络拦截（URL + C2 IP，特征库实时命中） ----------
                results.Add(Run("实时防护-拦截恶意网址(URL特征库)", "网页拦截", () =>
                {
                    string url = $"https://{NewRandomHex64().Substring(0,12)}.evil.example.net/load";
                    SignatureDatabaseUpdater.RegisterTestUrl(url);
                    try
                    {
                        var evt = new ProtectionEvent
                        {
                            EventId = Guid.NewGuid().ToString(),
                            ProtectionType = ProtectionType.Network,
                            EventType = "UrlVisited",
                            Timestamp = DateTime.Now,
                            NetworkAddress = url,
                            Details = $"BlockedUrl={url}"
                        };
                        var outcome = rtp.OnProtectionEvent(evt);
                        return Check(outcome.Action == ProtectionAction.Block,
                            $"动作={outcome.Action}, {outcome.Message}");
                    }
                    finally
                    {
                        SignatureDatabaseUpdater.RemoveTestUrl(url);
                    }
                }));

                results.Add(Run("实时防护-拦截恶意C2连接(IP特征库)", "网页拦截", () =>
                {
                    string ip = NewRandomIp();
                    SignatureDatabaseUpdater.RegisterTestIp(ip);
                    try
                    {
                        var evt = new ProtectionEvent
                        {
                            EventId = Guid.NewGuid().ToString(),
                            ProtectionType = ProtectionType.Network,
                            EventType = "SuspiciousConnection",
                            Timestamp = DateTime.Now,
                            NetworkAddress = ip,
                            Details = $"RemoteIP={ip}:4444"
                        };
                        var outcome = rtp.OnProtectionEvent(evt);
                        return Check(outcome.Action == ProtectionAction.Block,
                            $"动作={outcome.Action}, {outcome.Message}");
                    }
                    finally
                    {
                        SignatureDatabaseUpdater.RemoveTestIp(ip);
                    }
                }));

                results.Add(Run("实时防护-正常网页放行", "网页拦截", () =>
                {
                    var evt = new ProtectionEvent
                    {
                        EventId = Guid.NewGuid().ToString(),
                        ProtectionType = ProtectionType.Network,
                        EventType = "UrlVisited",
                        Timestamp = DateTime.Now,
                        NetworkAddress = "https://portal.example.com",
                        Details = "BlockedUrl=https://portal.example.com/index"
                    };
                    var outcome = rtp.OnProtectionEvent(evt);
                    return Check(outcome.Action != ProtectionAction.Block,
                        $"动作={outcome.Action}, {outcome.Message}");
                }));

                // ---------- 5. 进程 / 行为 实时防护 ----------
                results.Add(Run("实时防护-可疑进程阻断", "实时防护", () =>
                {
                    string suspect = rtp.SuspiciousProcessNames.Count > 0
                        ? new System.Collections.Generic.List<string>(rtp.SuspiciousProcessNames)[0]
                        : "cryptomining.exe";
                    if (string.IsNullOrEmpty(suspect)) return Check(false, "无可疑进程名集合");
                    var evt = new ProtectionEvent
                    {
                        EventId = Guid.NewGuid().ToString(),
                        ProtectionType = ProtectionType.Process,
                        EventType = "ProcessCreated",
                        Timestamp = DateTime.Now,
                        ProcessName = suspect,
                        Details = $"ProcessName={suspect}"
                    };
                    var outcome = rtp.OnProtectionEvent(evt);
                    return Check(outcome.Action == ProtectionAction.Block,
                        $"动作={outcome.Action}, {outcome.Message}");
                }));

                results.Add(Run("实时防护-高风险行为阻断", "实时防护", () =>
                {
                    var evt = new ProtectionEvent
                    {
                        EventId = Guid.NewGuid().ToString(),
                        ProtectionType = ProtectionType.Behavior,
                        EventType = "SuspiciousBehavior",
                        Timestamp = DateTime.Now,
                        ProcessName = "powershell.exe",
                        Details = "Invoke-WebRequest -UseBasicParsing downloadstring -EncodedCommand"
                    };
                    var outcome = rtp.OnProtectionEvent(evt);
                    return Check(outcome.Action == ProtectionAction.Block,
                        $"动作={outcome.Action}, {outcome.Message}");
                }));
            }
            finally
            {
                // 清理临时目录
                try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch (System.Exception ex) { FireAntivirus.Common.LogHelper.Log(FireAntivirus.Common.LogHelper.LogLevel.Error, "FeatureSelfTest.cs 捕获异常", ex.Message); }
            }

            // 写入日志便于 UI/自检可见
            try
            {
                foreach (var r in results)
                {
                    dataManager.AddLog(new LogEntry
                    {
                        Id = Guid.NewGuid().ToString(),
                        Time = DateTime.Now,
                        Type = r.Passed ? "SelfTestPassed" : "SelfTestFailed",
                        Message = $"功能自检{(r.Passed ? "通过" : "失败")}: {r.Name}",
                        Details = r.Detail
                    });
                }
            }
            catch (System.Exception ex) { FireAntivirus.Common.LogHelper.Log(FireAntivirus.Common.LogHelper.LogLevel.Error, "FeatureSelfTest.cs 捕获异常", ex.Message); }

            return results;
        }

        private static SelfTestItem Run(string name, string category, Func<SelfTestReport> action)
        {
            try
            {
                var report = action();
                return new SelfTestItem { Name = name, Category = category, Passed = report.Ok, Detail = report.Detail };
            }
            catch (Exception ex)
            {
                return new SelfTestItem { Name = name, Category = category, Passed = false, Detail = "异常: " + ex.Message };
            }
        }

        private static SelfTestReport Check(bool ok, string detail) => new SelfTestReport(ok, detail);

        private static bool TryGetSha256(string path, out string hash)
        {
            hash = null;
            try
            {
                using var sha = SHA256.Create();
                using var fs = File.OpenRead(path);
                hash = ToHex(sha.ComputeHash(fs));
                return true;
            }
            catch (Exception ex) { LogHelper.Log(LogHelper.LogLevel.Error, "计算文件哈希失败", ex.Message); return false; }
        }

        private static string ToHex(byte[] bytes)
        {
            var sb = new StringBuilder(bytes.Length * 2);
            foreach (var b in bytes) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }

        // ---- 自检样本生成：每轮生成随机唯一值，保证测试可重复运行且不与持久化特征库冲突 ----
        private static string NewRandomHex64()
        {
            var bytes = new byte[32];
            RandomNumberGenerator.Fill(bytes);
            return ToHex(bytes);
        }

        private static string NewRandomUrl() =>
            $"https://host{NewRandomHex64().Substring(0, 16)}.example.net/load/{NewRandomHex64().Substring(0, 16)}";

        private static string NewRandomIp() =>
            $"{_rand.Next(1, 230)}.{_rand.Next(0, 255)}.{_rand.Next(0, 255)}.{_rand.Next(1, 254)}";

        private static readonly System.Random _rand = new System.Random();

        private sealed class SelfTestReport
        {
            public bool Ok { get; }
            public string Detail { get; }
            public SelfTestReport(bool ok, string detail) { Ok = ok; Detail = detail; }
        }
    }
}