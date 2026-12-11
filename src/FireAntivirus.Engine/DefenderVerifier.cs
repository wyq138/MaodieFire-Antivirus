// Defender 兜底二次确认器：
//   仅在主引擎已判定为病毒后调用，作为交叉验证层（非主引擎、不推翻判定）。
//   作用：降低误报——若微软官方引擎也判毒，双引擎确认；若微软未报，如实标注分歧供复核。
//   调用系统自带 MpCmdRun.exe -ScanType 3 按需扫描，用 Windows Defender 本地签名库，断网可用。
using System;
using System.Diagnostics;
using System.IO;

namespace FireAntivirus.Engine
{
    public static class DefenderVerifier
    {
        /// <summary>是否启用兜底二次确认。</summary>
        public static bool Enabled { get; set; } = true;

        /// <summary>单次复扫超时（毫秒）。</summary>
        public static int TimeoutMs { get; set; } = 15000;

        private static readonly object _lock = new object();
        private static bool? _available;
        private static DateTime _checkedAt;
        private static readonly TimeSpan Ttl = TimeSpan.FromMinutes(10);

        public struct Verdict
        {
            public bool Confirmed;      // Defender 也判毒
            public string ThreatName;   // 威胁名（若有）
            public bool Attempted;      // 是否实际执行了复扫
        }

        private static string FindMpCmdRun()
        {
            try
            {
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                string[] candidates =
                {
                    Path.Combine(pf, "Windows Defender", "MpCmdRun.exe"),
                    Path.Combine(pf86, "Windows Defender", "MpCmdRun.exe"),
                    Path.Combine(win, "System32", "Windows Defender", "MpCmdRun.exe"),
                };
                foreach (var c in candidates)
                    try { if (File.Exists(c)) return c; } catch { }
            }
            catch (Exception ex) { System.Diagnostics.Trace.WriteLine("FA-suppressed: " + ex.Message); }
            return null;
        }

        public static bool IsAvailable()
        {
            lock (_lock)
            {
                if (_available.HasValue && DateTime.Now - _checkedAt < Ttl)
                    return _available.Value;
                _available = FindMpCmdRun() != null;
                _checkedAt = DateTime.Now;
                return _available.Value;
            }
        }

        /// <summary>用 Defender 本地引擎复扫文件，返回是否确认判毒。</summary>
        public static Verdict Verify(string filePath)
        {
            var v = new Verdict();
            if (string.IsNullOrEmpty(filePath) || !File.Exists(filePath)) return v;
            string exe = FindMpCmdRun();
            if (string.IsNullOrEmpty(exe)) return v;

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = $"-Scan -ScanType 3 -File \"{filePath}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using var p = Process.Start(psi);
                if (p == null) return v;

                string output = p.StandardOutput.ReadToEnd() + "\n" + p.StandardError.ReadToEnd();
                if (!p.WaitForExit(TimeoutMs))
                {
                    try { p.Kill(); } catch { }
                    return v;
                }

                v.Attempted = true;
                int code = p.ExitCode;
                bool foundByCode = code == 2; // MpCmdRun: 2=发现威胁
                bool foundByText = output.IndexOf("threat", StringComparison.OrdinalIgnoreCase) >= 0 &&
                                   output.IndexOf("found", StringComparison.OrdinalIgnoreCase) >= 0;
                if (foundByCode || foundByText)
                {
                    v.Confirmed = true;
                    v.ThreatName = ExtractName(output);
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine("FA-suppressed DefenderVerifier: " + ex.Message);
            }
            return v;
        }

        private static string ExtractName(string output)
        {
            try
            {
                foreach (var raw in output.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    var line = raw.Trim();
                    if (line.IndexOf("threat", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    int colon = line.IndexOf(':');
                    if (colon > 0 && colon < line.Length - 1)
                    {
                        string name = line.Substring(colon + 1).Trim();
                        if (name.Length > 0 && name.Length < 200) return name.Split(' ')[0];
                    }
                }
            }
            catch { }
            return null;
        }
    }
}
