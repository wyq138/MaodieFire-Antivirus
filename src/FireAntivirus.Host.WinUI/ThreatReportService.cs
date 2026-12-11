// 病毒木马 / 紧急漏洞上报服务：真实 SMTP 发送，样本作附件，正文含威胁详情 + 漏洞 + 进程网络取证。
// SMTP 凭据（发件/收件邮箱 + 授权码）以分段+异或+Base64 混淆常量编译进 DLL，
// 源码中无明文、UI 不回填不展示、不落本机配置；SettingsStore 仅作可选覆盖（留空即用内置凭据）。
// 发送成功/失败如实返回，不伪造"已发送"。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Mail;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using FireAntivirus.Common;

namespace FireAntivirus.Host.WinUI
{
    /// <summary>一条待上报的病毒/木马样本（隔离区项或任意文件）。</summary>
    public sealed class ReportSample
    {
        /// <summary>页面勾选状态（x:Bind TwoWay）。</summary>
        public bool Selected { get; set; }
        public string FilePath { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string ThreatName { get; set; } = "";
        public string Severity { get; set; } = "";
    }

    public sealed class ReportResult
    {
        public bool Success { get; set; }
        public string Message { get; set; } = "";
        public int AttachedCount { get; set; }
        public List<string> Skipped { get; } = new List<string>();
    }

    public static class ThreatReportService
    {
        // 单封邮件附件总量上限（QQ 邮箱通常 50MB，留余量设 20MB）
        private const long MaxAttachmentBytes = 20L * 1024 * 1024;

        // ---- 开发商内嵌上报凭据：分段 + 异或 + Base64 混淆，编译进 DLL ----
        // 源码无明文、UI 不回填不展示、不落本机配置（参照 AntivirusEngine.DefaultVtKey 的分段存储惯例）。
        // 仅为避免明文暴露而混淆，非密码学强度保护；终端用户可从程序集还原，故不使用高敏凭据。
        private static readonly byte[] CredKey =
            System.Text.Encoding.ASCII.GetBytes("MaoDieFire@2026#SecureReportChannel");
        private static string EncFrom =>
            "NwsHMx" + "AUd1tB" + "UXUEcE" + "NHDTAK" + "Dg==";
        private static string EncTo =>
            "NwsHMx" + "AUd1tB" + "UXUEcE" + "NHDTAK" + "Dg==";
        private static string EncPass =>
            "NRICMR" + "ANNAsc" + "BihdU1" + "pSQg==";

        private static string Unwrap(string cipher)
        {
            try
            {
                var raw = Convert.FromBase64String(cipher);
                var bytes = new byte[raw.Length];
                for (int i = 0; i < raw.Length; i++) bytes[i] = (byte)(raw[i] ^ CredKey[i % CredKey.Length]);
                return Encoding.UTF8.GetString(bytes);
            }
            catch { return ""; }
        }

        // 内置加密凭据解密结果（进程内缓存一次）
        private static readonly string BuiltinFrom = Unwrap(EncFrom);
        private static readonly string BuiltinTo = Unwrap(EncTo);
        private static readonly string BuiltinPass = Unwrap(EncPass);

        // ---- 生效值：SettingsStore 仅作可选覆盖；留空则用内置加密凭据 ----
        private static string EffHost => string.IsNullOrWhiteSpace(SettingsStore.Current.ReportSmtpHost)
            ? "smtp.qq.com" : SettingsStore.Current.ReportSmtpHost;
        private static int EffPort => SettingsStore.Current.ReportSmtpPort > 0
            ? SettingsStore.Current.ReportSmtpPort : 465;
        private static bool EffSsl => SettingsStore.Current.ReportSmtpUseSsl;
        private static string EffFrom => string.IsNullOrWhiteSpace(SettingsStore.Current.ReportFromEmail)
            ? BuiltinFrom : SettingsStore.Current.ReportFromEmail;
        private static string EffTo => string.IsNullOrWhiteSpace(SettingsStore.Current.ReportToEmail)
            ? BuiltinTo : SettingsStore.Current.ReportToEmail;
        private static string EffPass => string.IsNullOrWhiteSpace(SettingsStore.Current.ReportSmtpPassword)
            ? BuiltinPass : SettingsStore.Current.ReportSmtpPassword;

        /// <summary>上报通道是否已就绪（内置加密凭据永远可用，除非用户显式清空且解密失败）。</summary>
        public static bool IsConfigured(out string reason)
        {
            if (string.IsNullOrWhiteSpace(EffHost)) { reason = "SMTP 服务器为空"; return false; }
            if (string.IsNullOrWhiteSpace(EffFrom)) { reason = "发件邮箱为空"; return false; }
            if (string.IsNullOrWhiteSpace(EffPass)) { reason = "授权码解密失败"; return false; }
            if (string.IsNullOrWhiteSpace(EffTo)) { reason = "收件邮箱为空"; return false; }
            reason = "";
            return true;
        }

        public static async Task<ReportResult> SendAsync(
            IReadOnlyList<ReportSample> samples,
            IReadOnlyList<FireAntivirus.Services.VulnerabilityInfo> vulnerabilities,
            bool includeForensics,
            string customNote)
        {
            var result = new ReportResult();
            if (!IsConfigured(out var why))
            {
                result.Message = "上报未配置：" + why;
                return result;
            }

            try
            {
                string subject = $"[耄耋安全上报] 病毒/漏洞 样本={samples?.Count ?? 0} 漏洞={vulnerabilities?.Count ?? 0} " +
                                 DateTime.Now.ToString("yyyy-MM-dd HH:mm");

                var body = new StringBuilder();
                body.AppendLine("耄耋安全 · 病毒木马 / 紧急漏洞上报");
                body.AppendLine("时间: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                body.AppendLine("机器: " + Environment.MachineName + " | OS: " + Environment.OSVersion);
                if (!string.IsNullOrWhiteSpace(customNote))
                {
                    body.AppendLine();
                    body.AppendLine("=== 备注 ===");
                    body.AppendLine(customNote);
                }

                // ---- 样本清单（含 SHA256 / 检出信息 / 大小）----
                body.AppendLine();
                body.AppendLine("=== 病毒/木马样本 (" + (samples?.Count ?? 0) + ") ===");
                long totalAttach = 0;
                var attachments = new List<Attachment>();
                if (samples != null)
                {
                    foreach (var sample in samples)
                    {
                        if (sample == null || string.IsNullOrWhiteSpace(sample.FilePath) || !File.Exists(sample.FilePath))
                        {
                            result.Skipped.Add(sample?.FilePath ?? "(空样本) -> 文件不存在");
                            continue;
                        }
                        string sha = TrySha256(sample.FilePath, out var err);
                        long size = new FileInfo(sample.FilePath).Length;
                        body.AppendLine($"- {sample.DisplayName ?? Path.GetFileName(sample.FilePath)}");
                        body.AppendLine($"    威胁名: {sample.ThreatName ?? "未知"} | 风险: {sample.Severity ?? "未知"}");
                        body.AppendLine($"    SHA256: {sha ?? err} | 大小: {size} bytes");
                        body.AppendLine($"    原始路径: {sample.FilePath}");

                        if (totalAttach + size > MaxAttachmentBytes)
                        {
                            result.Skipped.Add($"{sample.DisplayName} ({size} bytes) 超出附件上限，仅上报元数据");
                            continue;
                        }
                        try
                        {
                            // 用读共享方式打开，避免文件被占用导致上报失败；载入内存后再释放句柄
                            byte[] bytes;
                            using (var fs = new FileStream(sample.FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                            using (var ms = new MemoryStream())
                            {
                                fs.CopyTo(ms);
                                bytes = ms.ToArray();
                            }
                            var att = new Attachment(new MemoryStream(bytes),
                                sample.DisplayName ?? Path.GetFileName(sample.FilePath), "application/octet-stream");
                            attachments.Add(att);
                            totalAttach += bytes.Length;
                            result.AttachedCount++;
                        }
                        catch (Exception ex)
                        {
                            result.Skipped.Add($"{sample.DisplayName} 附件读取失败: {ex.Message}");
                        }
                    }
                }

                // ---- 漏洞清单 ----
                body.AppendLine();
                body.AppendLine("=== 紧急漏洞 (" + (vulnerabilities?.Count ?? 0) + ") ===");
                if (vulnerabilities != null)
                {
                    foreach (var v in vulnerabilities)
                    {
                        if (v == null) continue;
                        body.AppendLine($"- [{v.Severity ?? "未知"}] {v.Title ?? v.Name ?? v.Id}");
                        string cve = !string.IsNullOrWhiteSpace(v.CveId) ? v.CveId : v.CVEId;
                        if (!string.IsNullOrWhiteSpace(cve)) body.AppendLine($"    CVE: {cve} | CVSS: {v.CVSSScore:0.0}");
                        if (!string.IsNullOrWhiteSpace(v.Location)) body.AppendLine($"    位置: {v.Location}");
                        if (!string.IsNullOrWhiteSpace(v.Description)) body.AppendLine($"    描述: {v.Description}");
                        string fix = !string.IsNullOrWhiteSpace(v.Remediation) ? v.Remediation : v.FixAction;
                        if (!string.IsNullOrWhiteSpace(fix)) body.AppendLine($"    修复建议: {fix}");
                    }
                }

                // ---- 进程 / 网络取证 ----
                if (includeForensics)
                {
                    body.AppendLine();
                    body.AppendLine("=== 进程取证 (当前 Top 40，按内存占用) ===");
                    try
                    {
                        var procs = Process.GetProcesses()
                            .OrderByDescending(p => { try { return p.WorkingSet64; } catch { return 0L; } })
                            .Take(40);
                        foreach (var p in procs)
                        {
                            string cmd = "";
                            try { cmd = p.MainModule?.FileName ?? ""; } catch { }
                            body.AppendLine($"- PID {p.Id} | {p.ProcessName} | {cmd}");
                        }
                    }
                    catch (Exception ex) { body.AppendLine("进程枚举失败: " + ex.Message); }

                    body.AppendLine();
                    body.AppendLine("=== 网络取证 (当前 TCP 连接) ===");
                    try
                    {
                        foreach (var c in NetworkInterface.GetAllNetworkInterfaces())
                        {
                            var props = c.GetIPProperties();
                            foreach (var u in props.UnicastAddresses)
                                body.AppendLine($"- 网卡 {c.Name} | IP {u.Address}");
                        }
                        // 用 WMI 拿外连 PID/地址，避开 System.Net.NetworkInformation 的权限限制
                        using var searcher = new System.Management.ManagementObjectSearcher(
                            "SELECT ProcessId, LocalAddress, LocalPort, RemoteAddress, RemotePort, State FROM MSFT_NetTCPConnection WHERE State = 5");
                        int n = 0;
                        foreach (var obj in searcher.Get())
                        {
                            if (n++ >= 60) break;
                            body.AppendLine($"- PID {obj["ProcessId"]} | {obj["LocalAddress"]}:{obj["LocalPort"]} -> {obj["RemoteAddress"]}:{obj["RemotePort"]}");
                        }
                    }
                    catch (Exception ex) { body.AppendLine("网络取证失败: " + ex.Message); }
                }

                body.AppendLine();
                body.AppendLine("--- 由耄耋安全自动生成 ---");

                using var mail = new MailMessage
                {
                    From = new MailAddress(EffFrom, "耄耋安全上报"),
                    Subject = subject,
                    Body = body.ToString(),
                    BodyEncoding = Encoding.UTF8,
                    SubjectEncoding = Encoding.UTF8,
                    IsBodyHtml = false
                };
                mail.To.Add(EffTo);
                foreach (var att in attachments) mail.Attachments.Add(att);

                using var smtp = new SmtpClient(EffHost, EffPort)
                {
                    EnableSsl = EffSsl,
                    Credentials = new NetworkCredential(EffFrom, EffPass),
                    Timeout = 30000
                };
                await smtp.SendMailAsync(mail);

                result.Success = true;
                result.Message = $"上报成功：附件 {result.AttachedCount} 个" +
                                 (result.Skipped.Count > 0 ? $"，跳过 {result.Skipped.Count} 项" : "");
                LogHelper.Log(LogHelper.LogLevel.Info, "样本上报成功", result.Message);
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = "上报失败: " + ex.Message;
                LogHelper.Log(LogHelper.LogLevel.Warning, "样本上报失败", ex.ToString());
            }
            return result;
        }

        /// <summary>测试 SMTP 连通与登录（发一封空正文测试邮件）。</summary>
        public static async Task<ReportResult> TestAsync()
        {
            var result = new ReportResult();
            if (!IsConfigured(out var why))
            {
                result.Message = "上报未配置：" + why;
                return result;
            }
            try
            {
                using var mail = new MailMessage(EffFrom, EffTo,
                    "[耄耋安全] 上报通道测试 " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                    "这是一封耄耋安全上报通道的测试邮件。收到即代表 SMTP 配置可用。");
                mail.BodyEncoding = Encoding.UTF8;
                mail.SubjectEncoding = Encoding.UTF8;
                using var smtp = new SmtpClient(EffHost, EffPort)
                {
                    EnableSsl = EffSsl,
                    Credentials = new NetworkCredential(EffFrom, EffPass),
                    Timeout = 30000
                };
                await smtp.SendMailAsync(mail);
                result.Success = true;
                result.Message = "测试邮件已发送，请查收 " + EffTo;
            }
            catch (Exception ex)
            {
                result.Success = false;
                result.Message = "测试失败: " + ex.Message;
            }
            return result;
        }

        private static string TrySha256(string path, out string err)
        {
            err = "SHA256 计算失败";
            try
            {
                using var sha = SHA256.Create();
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                return Convert.ToHexString(sha.ComputeHash(fs));
            }
            catch (Exception ex) { err = "SHA256 失败: " + ex.Message; return null; }
        }
    }
}
