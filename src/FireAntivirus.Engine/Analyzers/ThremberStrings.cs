// thrember StringExtractor (177 维) 精确移植。
// 布局: numstrings(1) avlength(1) printables(1) printabledist(96) entropy(1) string_counts(77)
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace FireAntivirus.Engine.Analyzers
{
    public sealed partial class ThremberFeatureExtractor
    {
        // 77 个正则，按 key 排序后的固定顺序（与官方 sorted(self._regexes) 一致）
        private sealed class StrRegex
        {
            public string Key;
            public Regex Rx;
            public StrRegex(string key, string pattern, bool ignoreCase = false)
            {
                Key = key;
                Rx = new Regex(pattern, ignoreCase ? RegexOptions.IgnoreCase | RegexOptions.CultureInvariant : RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
            }
        }

        private static readonly StrRegex[] StringRegexes = BuildStringRegexes();

        private static StrRegex[] BuildStringRegexes()
        {
            // 顺序即 sorted(keys) 顺序 —— 见导出列表
            var list = new List<StrRegex>();
            list.Add(new StrRegex(".click(", "\\.click", true));           // 0: pattern '.click' (点未转义，匹配任意字符+click)
            list.Add(new StrRegex("/EmbeddedFile", "/EmbeddedFile"));
            list.Add(new StrRegex("/FlateDecode", "/FlateDecode"));
            list.Add(new StrRegex("/URI", "/URI"));
            list.Add(new StrRegex("/bin/", "/bin/"));
            list.Add(new StrRegex("/dev/", "/dev/"));
            list.Add(new StrRegex("/proc/", "/proc/"));
            list.Add(new StrRegex("/tmp/", "/tmp/"));
            list.Add(new StrRegex("/usr/", "/usr/"));
            list.Add(new StrRegex("<script", "<script", true));
            list.Add(new StrRegex("Invoke-Command", "Invoke-Command"));
            list.Add(new StrRegex("Invoke-Expression", "Invoke-Expression"));
            list.Add(new StrRegex("Start-process", "Start-process"));
            list.Add(new StrRegex("base64", "base64", true));
            list.Add(new StrRegex("base64string", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"));
            list.Add(new StrRegex("btc_wallet", "[13][a-km-zA-HJ-NP-Z1-9]{25,34}"));
            list.Add(new StrRegex("cache", "cache", true));
            list.Add(new StrRegex("certificate", "certificate", true));
            list.Add(new StrRegex("clipboard", "clipboard", true));
            list.Add(new StrRegex("command", "command", true));
            list.Add(new StrRegex("connect", "connect", true));
            list.Add(new StrRegex("cookie", "cookie", true));
            list.Add(new StrRegex("create", "create", true));
            list.Add(new StrRegex("crypt", "crypt"));
            list.Add(new StrRegex("debug", "debug", true));
            list.Add(new StrRegex("decode", "decode", true));
            list.Add(new StrRegex("delete", "delete", true));
            list.Add(new StrRegex("desktop", "desktop", true));
            list.Add(new StrRegex("directory", "directory", true));
            list.Add(new StrRegex("disk", "disk", true));
            list.Add(new StrRegex("dos_msg", "!This program "));
            list.Add(new StrRegex("download", "download", true));
            list.Add(new StrRegex("email_addr", "\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b"));
            list.Add(new StrRegex("encode", "encode", true));
            list.Add(new StrRegex("enum", "enum", true));
            list.Add(new StrRegex("environment", "environment", true));
            list.Add(new StrRegex("exit", "exit", true));
            list.Add(new StrRegex("file", "file", true));
            list.Add(new StrRegex("file_path", "\\bC:/"));
            list.Add(new StrRegex("ftp", "ftp:", true));
            list.Add(new StrRegex("get", "GET /", true));
            list.Add(new StrRegex("hidden", "hidden", true));
            list.Add(new StrRegex("hostname", "hostname", true));
            list.Add(new StrRegex("html", "html", true));
            list.Add(new StrRegex("http", "HTTP/", true));
            list.Add(new StrRegex("http://", "http://", true));
            list.Add(new StrRegex("https://", "https://", true));
            list.Add(new StrRegex("install", "install", true));
            list.Add(new StrRegex("internet", "internet", true));
            list.Add(new StrRegex("ipv4_addr", "\\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\b"));
            list.Add(new StrRegex("ipv6_addr", "\\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\\b|\\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\\b|\\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\\b"));
            list.Add(new StrRegex("javascript", "javascript", true));
            list.Add(new StrRegex("keyboard", "keyboard", true));
            list.Add(new StrRegex("mac_addr", "\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b"));
            list.Add(new StrRegex("memory", "memory", true));
            list.Add(new StrRegex("module", "module", true));
            list.Add(new StrRegex("mutex", "mutex", true));
            list.Add(new StrRegex("onlick", "onclick", true));
            list.Add(new StrRegex("password", "password", true));
            list.Add(new StrRegex("post", "POST /", true));
            list.Add(new StrRegex("powershell", "powershell", true));
            list.Add(new StrRegex("privilege", "privilege", true));
            list.Add(new StrRegex("process", "process", true));
            list.Add(new StrRegex("registry_key", "\\b(?:KHEY_|KHLM|HKCU)"));
            list.Add(new StrRegex("remote", "remote", true));
            list.Add(new StrRegex("resource", "resource", true));
            list.Add(new StrRegex("security", "security", true));
            list.Add(new StrRegex("service", "service", true));
            list.Add(new StrRegex("shell", "shell", true));
            list.Add(new StrRegex("snapshot", "snapshot", true));
            list.Add(new StrRegex("system", "system", true));
            list.Add(new StrRegex("thread", "thread", true));
            list.Add(new StrRegex("token", "token", true));
            list.Add(new StrRegex("url", "\\b(?:http|https|ftp)://[a-zA-Z0-9-._~:?#[\\]@!$&'()*+,;=]+"));
            list.Add(new StrRegex("useragent", "User-Agent", true));
            list.Add(new StrRegex("wallet", "wallet", true));
            list.Add(new StrRegex("window", "window", true));
            return list.ToArray();
        }

        private static readonly Regex AllStringsRegex = new Regex("[\\x20-\\x7f]{5,}", RegexOptions.CultureInvariant);

        private static void BuildStrings(byte[] b, float[] f)
        {
            int o = O_Strings;
            // allstrings = re.findall(b"[\x20-\x7f]{5,}", bytez)
            string latin = Encoding.Latin1.GetString(b);
            var matches = AllStringsRegex.Matches(latin);
            int numStrings = matches.Count;
            var lengths = new List<int>(numStrings);
            var allBytes = new List<byte>(); // 拼接所有字符串字节
            foreach (Match m in matches)
            {
                string s = m.Value;
                lengths.Add(s.Length);
                foreach (char c in s) allBytes.Add((byte)c);
            }

            double avlength = 0;
            int printables = 0;
            double H = 0;
            var dist = new int[96];
            if (numStrings > 0)
            {
                avlength = (double)lengths.Sum() / numStrings;
                foreach (byte bb in allBytes) dist[bb - 0x20]++;
                printables = allBytes.Count;
                for (int i = 0; i < 96; i++)
                {
                    if (dist[i] == 0) continue;
                    double p = (double)dist[i] / printables;
                    H += -p * Math.Log(p, 2);
                }
            }

            // string_counts: 对每个字符串，对每个正则 search，命中 +1
            var counts = new int[StringRegexes.Length];
            for (int si = 0; si < numStrings; si++)
            {
                string s = matches[si].Value;
                for (int ri = 0; ri < StringRegexes.Length; ri++)
                    if (StringRegexes[ri].Rx.IsMatch(s)) counts[ri]++;
            }

            // 布局: numstrings, avlength, printables, dist(96), entropy, counts(77)
            f[o + 0] = numStrings;
            f[o + 1] = (float)avlength;
            f[o + 2] = printables;
            float histDiv = printables > 0 ? printables : 1f;
            for (int i = 0; i < 96; i++) f[o + 3 + i] = dist[i] / histDiv;
            f[o + 99] = (float)H;
            for (int i = 0; i < StringRegexes.Length && 100 + i < 177; i++) f[o + 100 + i] = counts[i];
        }
    }
}
