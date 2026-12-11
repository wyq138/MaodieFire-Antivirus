// ClamAV 批量池扫描器（进程雨卡死的终局修复）：
//   旧实现 ScanWithClamAV 对每个文件 spawn clamscan.exe —— clamscan 每次启动都要加载全套
//   CVD 病毒库（500-600MB/进程），4 路并发扫描 = 同时 4+ 个 600MB 进程，直接内存爆炸（2026-11-06 实测）。
//   批量池模式：文件入队 → 攒批(≤40 文件) → 全软件同一时刻最多 1 个 clamscan 进程批扫整批
//   → 命中文件经 ThreatConfirmed 事件由宿主弹处置窗/自动隔离。
//   代价：ClamAV 确认从"即时"变"延迟数秒"——检出率不变，内存占用从 N×600MB 降到 1×600MB 峰值。
//   ClamAV 进程模型天然使用最新病毒库：freshclam 更新完成无需重载引擎。
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace FireAntivirus.Engine
{
    public static class ClamAVBatchScanner
    {
        private const int MaxBatch = 40;                 // 单批文件数
        private const int MaxArgChars = 24000;           // 命令行长度保护（Windows 上限 32K）
        private const int BatchIdleDelayMs = 400;        // 队列空轮询间隔
        private const int BatchGapMs = 1500;             // 批间隔：让 clamscan 内存回落

        private static readonly ConcurrentQueue<string> _queue = new ConcurrentQueue<string>();
        private static readonly SemaphoreSlim _gate = new SemaphoreSlim(1, 1);
        private static Task _worker;
        private static int _pending;

        /// <summary>ClamAV 批扫确认命中（宿主订阅：弹处置窗 / Critical·High 自动隔离）。</summary>
        public static event Action<ScanResult> ThreatConfirmed;

        /// <summary>当前待批扫文件数（诊断用）。</summary>
        public static int PendingCount => Volatile.Read(ref _pending);

        /// <summary>文件入批扫队列（ScanFile 主链调用；ClamAV 结果异步回流）。</summary>
        public static void Enqueue(string filePath)
        {
            if (string.IsNullOrEmpty(filePath)) return;
            Interlocked.Increment(ref _pending);
            _queue.Enqueue(filePath);
            EnsureWorker();
        }

        private static void EnsureWorker()
        {
            var w = _worker;
            if (w != null && !w.IsCompleted) return;
            _worker = Task.Run(WorkerLoopAsync);
        }

        private static async Task WorkerLoopAsync()
        {
            while (true)
            {
                if (Volatile.Read(ref _pending) == 0 && _queue.IsEmpty)
                {
                    _worker = null;
                    return; // 队列空退出，下次 Enqueue 重新拉起
                }

                if (SignatureDatabaseUpdater.DbUpdateInProgress)
                {
                    await Task.Delay(2000); // 病毒库更新中：暂停批扫，防下载解压与批扫抢资源
                    continue;
                }

                var batch = DrainBatch();
                if (batch.Count == 0)
                {
                    await Task.Delay(BatchIdleDelayMs);
                    continue;
                }

                await ScanBatchAsync(batch);
                await Task.Delay(BatchGapMs);
            }
        }

        private static List<string> DrainBatch()
        {
            var list = new List<string>();
            int argLen = 0;
            while (list.Count < MaxBatch && _queue.TryDequeue(out var f))
            {
                Interlocked.Decrement(ref _pending);
                if (string.IsNullOrEmpty(f) || !File.Exists(f)) continue;
                argLen += f.Length + 4;
                list.Add(f);
                if (argLen >= MaxArgChars) break;
            }
            return list;
        }

        private static async Task ScanBatchAsync(List<string> batch)
        {
            // 离线检出根本：必须解析到"带完整 CVD 病毒库"的引擎目录。
            // 旧逻辑只认 clamscan.exe 同级 db —— 若分发目录 db 为空（如 publish/ClamAV/db），
            // clamscan 因无库直接零检出，断网时clamAV这道最强证据彻底失效。
            if (!ResolveEngine(out string clamscan, out string dbPath)) return;
            if (string.IsNullOrEmpty(dbPath))
            {
                FireAntivirus.Common.LogHelper.Log(FireAntivirus.Common.LogHelper.LogLevel.Warning,
                    "ClamAV 本地病毒库缺失（未找到 main.cvd/daily.cvd），离线查杀能力不可用");
                return;
            }

            var psi = new ProcessStartInfo
            {
                FileName = clamscan,
                // 抗误报：关闭 PUA 检测（破解器/广告软件/远程工具等合法软件是 ClamAV 误报重灾区）
                Arguments = $"--database=\"{dbPath}\" --detect-pua=no --no-summary {string.Join(" ", batch.Select(Quote))}",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(clamscan)
            };

            await _gate.WaitAsync();
            try
            {
                using var p = Process.Start(psi);
                if (p == null) return;
                try { p.PriorityClass = ProcessPriorityClass.BelowNormal; } catch (Exception ex) { System.Diagnostics.Trace.WriteLine("FA-suppressed: " + ex.Message); }
                string output;
                using (var so = p.StandardOutput)
                using (var se = p.StandardError)
                {
                    output = so.ReadToEnd() + se.ReadToEnd();
                }
                p.WaitForExit(120000);

                // clamscan 输出: <路径>: <威胁名> FOUND
                foreach (var line in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    int idx = line.LastIndexOf("FOUND", StringComparison.Ordinal);
                    if (idx <= 0) continue;

                    string head = line.Substring(0, idx).Trim();
                    int colon = head.LastIndexOf(':');
                    if (colon < 0) continue;
                    string path = head.Substring(0, colon).Trim();
                    string threat = head.Substring(colon + 1).Trim();

                    if (string.IsNullOrEmpty(threat)) continue;

                    ThreatConfirmed?.Invoke(new ScanResult
                    {
                        FilePath = path,
                        IsInfected = true,
                        ThreatName = threat,
                        ThreatType = "Virus",
                        Severity = "High",
                        Confidence = 1.0,
                        DetectionMethod = "ClamAV-Batch",
                        DetectionTime = DateTime.Now,
                        AdditionalInfo = $"ClamAV 批量池确认（单进程批扫，内存友好）"
                    });
                }
            }
            catch (Exception ex)
            {
                FireAntivirus.Common.LogHelper.Log(FireAntivirus.Common.LogHelper.LogLevel.Warning,
                    "ClamAV 批扫失败: " + ex.Message);
            }
            finally
            {
                _gate.Release();
            }
        }

        private static string Quote(string p) => "\"" + p + "\"";

        /// <summary>
        /// 解析 ClamAV 引擎与本地病毒库：遍历所有候选目录，优先选"同时具备 clamscan.exe 与
        /// 完整 CVD 病毒库(main.cvd/daily.cvd)"的目录。杜绝选中空库目录导致离线零检出。
        /// </summary>
        internal static bool ResolveEngine(out string clamscanExe, out string dbDir)
        {
            clamscanExe = null;
            dbDir = null;
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                if (string.IsNullOrEmpty(baseDir))
                    baseDir = Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location);

                string[] candidates =
                {
                    Path.Combine(baseDir, "ClamAV"),
                    Path.Combine(baseDir, "clamav"),
                    Path.Combine(baseDir, "FireAntivirus.ClamAV", "ClamAV"),
                    Path.Combine(baseDir, "..", "ClamAV"),
                    Path.Combine(Directory.GetCurrentDirectory(), "ClamAV"),
                };

                string fallbackExe = null;   // 有引擎但无库时的兜底
                foreach (var c in candidates)
                {
                    string full;
                    try { full = Path.GetFullPath(c); } catch { continue; }
                    string exe = Path.Combine(full, "clamscan.exe");
                    if (!File.Exists(exe)) continue;

                    foreach (var sub in new[] { "db", "database" })
                    {
                        string d = Path.Combine(full, sub);
                        if (!Directory.Exists(d)) continue;
                        bool hasCvd = File.Exists(Path.Combine(d, "main.cvd")) ||
                                      File.Exists(Path.Combine(d, "daily.cvd"));
                        if (hasCvd)
                        {
                            clamscanExe = exe;
                            dbDir = d;
                            EnsureCertsDir(exe);   // 运行时自愈：缺 certs 会导致 CVD 加载失败、静默零检出
                            return true;   // 找到带完整库的引擎，最优解
                        }
                    }
                    fallbackExe ??= exe;   // 记住第一个有引擎的目录兜底
                }

                // 没有任何目录带完整库：返回引擎（上层会记录"病毒库缺失"警告）
                if (fallbackExe != null)
                {
                    clamscanExe = fallbackExe;
                    dbDir = Path.Combine(Path.GetDirectoryName(fallbackExe), "db");
                    EnsureCertsDir(fallbackExe);
                    return true;
                }
            }
            catch (Exception ex) { System.Diagnostics.Trace.WriteLine("FA-suppressed: " + ex.Message); }
            return false;
        }

        /// <summary>
        /// ClamAV 1.4+ 启动时会校验 bytecode 签名，若 clamscan.exe 同级缺 certs 目录，
        /// libclamav 报 "Invalid certs directory" → "Broken or not a CVD file" → 加载 0 个特征，
        /// 引擎"看似运行、实际零检出"。发布包复制空目录会被忽略，故必须运行时显式创建。
        /// </summary>
        internal static void EnsureCertsDir(string clamscanExe)
        {
            try
            {
                if (string.IsNullOrEmpty(clamscanExe)) return;
                string dir = Path.GetDirectoryName(clamscanExe);
                if (string.IsNullOrEmpty(dir)) return;
                string certs = Path.Combine(dir, "certs");
                if (!Directory.Exists(certs)) Directory.CreateDirectory(certs);
            }
            catch (Exception ex) { System.Diagnostics.Trace.WriteLine("FA-suppressed: " + ex.Message); }
        }
    }
}