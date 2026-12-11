// thrember 特征提取所需的 PE 解析（对应 pefile 库的关键字段）。
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace FireAntivirus.Engine.Analyzers
{
    public sealed partial class ThremberFeatureExtractor
    {
        // ============ PE 数据结构 ============
        internal sealed class PeFile
        {
            public byte[] Data;
            public bool Is64;
            // DOS
            public ushort[] Dos = new ushort[20]; // 按 _dos_members 顺序填 e_magic..e_lfanew (用值)
            public long E_lfanew;
            // COFF
            public ushort Machine;
            public uint TimeDateStamp;
            public ushort NumberOfSections;
            public uint NumberOfSymbols;
            public ushort SizeOfOptionalHeader;
            public uint PointerToSymbolTable;
            public HashSet<string> CoffChars = new HashSet<string>();
            // Optional
            public ushort Magic;
            public ushort Subsystem;
            public byte MajorImageVersion, MinorImageVersion;
            public byte MajorLinkerVersion, MinorLinkerVersion;
            public byte MajorOSVersion, MinorOSVersion;
            public byte MajorSubsystemVersion, MinorSubsystemVersion;
            public uint SizeOfCode, SizeOfHeaders, SizeOfImage;
            public uint SizeOfInitializedData, SizeOfUninitializedData;
            public ulong SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
            public uint AddressOfEntryPoint, BaseOfCode, CheckSum, NumberOfRvaAndSizes;
            public ulong ImageBase;
            public uint SectionAlignment;
            public uint FileAlignment;
            public uint BaseOfData; // PE32 only
            public HashSet<string> DllChars = new HashSet<string>();
            public List<DataDirEntry> DataDirectories = new List<DataDirEntry>();
            public bool HasRelocs, HasDynamicRelocs;
            // Sections
            public List<Section> Sections = new List<Section>();
            public long OverlaySize;
            public double OverlayEntropy;
            public string EntrySection = "";
            // Imports / Exports
            public Dictionary<string, List<string>> Imports = new Dictionary<string, List<string>>();
            public List<string> Exports = new List<string>();
            // Rich header
            public List<uint> RichValues = new List<uint>();
            // warnings
            public List<string> Warnings = new List<string>();

            internal sealed class DataDirEntry
            {
                public string Name;
                public uint Size;
                public uint VirtualAddress;
            }
            internal sealed class Section
            {
                public string Name;
                public uint SizeOfRawData;
                public uint VirtualSize;
                public uint VirtualAddress;
                public uint PointerToRawData;
                public uint Characteristics;
                public double Entropy;
                public HashSet<string> Props = new HashSet<string>();
                public bool ContainsRva(uint rva) => VirtualAddress > 0 && rva >= VirtualAddress && rva < (ulong)VirtualAddress + Math.Max(VirtualSize, SizeOfRawData);
            }

            public static PeFile TryParse(byte[] d)
            {
                try
                {
                    if (d.Length < 0x40 || d[0] != 'M' || d[1] != 'Z') return null;
                    var pe = new PeFile { Data = d };
                    // DOS header: 20 ushort members, offsets 0..0x3F (e_lfanew at 0x3C)
                    for (int i = 0; i < 19; i++) pe.Dos[i] = U16(d, i * 2);
                    pe.E_lfanew = I32(d, 0x3C);
                    if (pe.E_lfanew <= 0 || pe.E_lfanew + 24 > d.Length) return null;
                    if (d[pe.E_lfanew] != 'P' || d[pe.E_lfanew + 1] != 'E') return null;

                    int coff = (int)pe.E_lfanew + 4;
                    pe.Machine = U16(d, coff);
                    pe.NumberOfSections = U16(d, coff + 2);
                    pe.TimeDateStamp = U32(d, coff + 4);
                    pe.PointerToSymbolTable = U32(d, coff + 8);
                    pe.NumberOfSymbols = U32(d, coff + 12);
                    pe.SizeOfOptionalHeader = U16(d, coff + 16);
                    pe.CoffChars = ParseCoffCharacteristics(U16(d, coff + 18));

                    int opt = coff + 20;
                    if (opt + 2 > d.Length) return null;
                    pe.Magic = U16(d, opt);
                    pe.Is64 = pe.Magic == 0x20B;
                    // PE Optional Header 标准布局（从 opt 起点）
                    pe.MajorLinkerVersion = d[opt + 2];
                    pe.MinorLinkerVersion = d[opt + 3];
                    pe.SizeOfCode = U32(d, opt + 4);
                    pe.SizeOfInitializedData = U32(d, opt + 8);
                    pe.SizeOfUninitializedData = U32(d, opt + 12);
                    pe.AddressOfEntryPoint = U32(d, opt + 16);
                    pe.BaseOfCode = U32(d, opt + 20);
                    if (pe.Is64)
                    {
                        pe.ImageBase = U64(d, opt + 24);
                        pe.SectionAlignment = U32(d, opt + 32);
                        pe.FileAlignment = U32(d, opt + 36);
                        pe.MajorOSVersion = (byte)U16(d, opt + 40); pe.MinorOSVersion = (byte)U16(d, opt + 42);
                        pe.MajorImageVersion = (byte)U16(d, opt + 44); pe.MinorImageVersion = (byte)U16(d, opt + 46);
                        pe.MajorSubsystemVersion = (byte)U16(d, opt + 48); pe.MinorSubsystemVersion = (byte)U16(d, opt + 50);
                        pe.SizeOfImage = U32(d, opt + 56);
                        pe.SizeOfHeaders = U32(d, opt + 60);
                        pe.CheckSum = U32(d, opt + 64);
                        pe.Subsystem = U16(d, opt + 68);
                        pe.DllChars = ParseDllCharacteristics(U16(d, opt + 70));
                        pe.SizeOfStackReserve = U64(d, opt + 72);
                        pe.SizeOfStackCommit = U64(d, opt + 80);
                        pe.SizeOfHeapReserve = U64(d, opt + 88);
                        pe.SizeOfHeapCommit = U64(d, opt + 96);
                        pe.NumberOfRvaAndSizes = U32(d, opt + 108); // LoaderFlags@104, NumberOfRva@108
                    }
                    else
                    {
                        pe.BaseOfData = U32(d, opt + 24);
                        pe.ImageBase = U32(d, opt + 28);
                        pe.SectionAlignment = U32(d, opt + 32);
                        pe.FileAlignment = U32(d, opt + 36);
                        pe.MajorOSVersion = (byte)U16(d, opt + 40); pe.MinorOSVersion = (byte)U16(d, opt + 42);
                        pe.MajorImageVersion = (byte)U16(d, opt + 44); pe.MinorImageVersion = (byte)U16(d, opt + 46);
                        pe.MajorSubsystemVersion = (byte)U16(d, opt + 48); pe.MinorSubsystemVersion = (byte)U16(d, opt + 50);
                        pe.SizeOfImage = U32(d, opt + 52);
                        pe.SizeOfHeaders = U32(d, opt + 56);
                        pe.CheckSum = U32(d, opt + 60);
                        pe.Subsystem = U16(d, opt + 64);
                        pe.DllChars = ParseDllCharacteristics(U16(d, opt + 66));
                        pe.SizeOfStackReserve = U32(d, opt + 68);
                        pe.SizeOfStackCommit = U32(d, opt + 72);
                        pe.SizeOfHeapReserve = U32(d, opt + 76);
                        pe.SizeOfHeapCommit = U32(d, opt + 80);
                        pe.NumberOfRvaAndSizes = U32(d, opt + 88);
                    }

                    // data directories
                    int dirOff = opt + (pe.Is64 ? 112 : 96);
                    string[] dirNames = { "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED" };
                    int ndir = (int)Math.Min(16, pe.NumberOfRvaAndSizes);
                    for (int i = 0; i < ndir; i++)
                    {
                        int p = dirOff + i * 8;
                        if (p + 8 > d.Length) break;
                        pe.DataDirectories.Add(new DataDirEntry { VirtualAddress = U32(d, p), Size = U32(d, p + 4), Name = i < dirNames.Length ? dirNames[i] : "RESERVED" });
                    }

                    // sections
                    int secTable = opt + pe.SizeOfOptionalHeader;
                    // pefile.section_characteristics 精确映射（sc[10:] -> 值），含别名
                    string[] propNames = {
                        "CNT_CODE","CNT_INITIALIZED_DATA","CNT_UNINITIALIZED_DATA","LNK_OTHER","LNK_INFO","LNK_REMOVE","LNK_COMDAT",
                        "NO_DEFER_SPEC_EXC","GPREL","MEM_FARDATA","MEM_SYSHEAP","MEM_PURGEABLE","MEM_16BIT","MEM_LOCKED","MEM_PRELOAD",
                        "ALIGN_1BYTES","ALIGN_2BYTES","ALIGN_8BYTES","ALIGN_128BYTES","LNK_NRELOC_OVFL","MEM_DISCARDABLE",
                        "MEM_NOT_CACHED","MEM_NOT_PAGED","MEM_SHARED","MEM_EXECUTE","MEM_READ","MEM_WRITE"
                    };
                    uint[] propBits = {
                        0x20,0x40,0x80,0x100,0x200,0x800,0x1000,
                        0x4000,0x8000,0x8000,0x10000,0x20000,0x20000,0x40000,0x80000,
                        0x100000,0x200000,0x400000,0x800000,0x1000000,0x2000000,
                        0x4000000,0x8000000,0x10000000,0x20000000,0x40000000,0x80000000
                    };
                    for (int i = 0; i < pe.NumberOfSections; i++)
                    {
                        int p = secTable + i * 40;
                        if (p + 40 > d.Length) break;
                        var s = new Section
                        {
                            Name = ReadName(d, p, 8),
                            VirtualSize = U32(d, p + 8),
                            VirtualAddress = U32(d, p + 12),
                            SizeOfRawData = U32(d, p + 16),
                            PointerToRawData = U32(d, p + 20),
                            Characteristics = U32(d, p + 36),
                        };
                        s.Entropy = (s.SizeOfRawData > 0 && (long)s.PointerToRawData + s.SizeOfRawData <= d.Length)
                            ? SectionEntropy(d, (int)s.PointerToRawData, (int)s.SizeOfRawData) : 0;
                        for (int k = 0; k < propNames.Length; k++)
                        {
                            bool set = (s.Characteristics & propBits[k]) != 0;
                            // pefile 的 MEM_EXECUTE 在 bit 0x20000000; MEM_READ 0x40000000; MEM_WRITE 0x80000000
                            if (set) s.Props.Add(propNames[k]);
                        }
                        pe.Sections.Add(s);
                    }

                    // entry section
                    foreach (var s in pe.Sections)
                        if (s.ContainsRva(pe.AddressOfEntryPoint)) { pe.EntrySection = s.Name.ToLowerInvariant(); break; }
                    if (pe.EntrySection == "")
                        foreach (var s in pe.Sections)
                            if ((s.Characteristics & 0x20000000) != 0) { pe.EntrySection = s.Name.ToLowerInvariant(); break; }

                    // overlay
                    long lastEnd = pe.Sections.Count > 0 ? pe.Sections.Max(s => (long)s.PointerToRawData + s.SizeOfRawData) : (pe.SizeOfHeaders);
                    if (lastEnd < d.Length)
                    {
                        pe.OverlaySize = d.Length - lastEnd;
                        var overlay = new byte[pe.OverlaySize];
                        Array.Copy(d, lastEnd, overlay, 0, overlay.Length);
                        pe.OverlayEntropy = ShannonEntropy(overlay);
                    }

                    // relocs flags
                    var relocDir = pe.DataDirectories.FirstOrDefault(x => x.Name == "BASERELOC");
                    pe.HasRelocs = relocDir != null && relocDir.Size > 0;
                    pe.HasDynamicRelocs = false;

                    ParseImportsExports(pe);
                    ParseRichHeader(pe);
                    BuildWarnings(pe);
                    return pe;
                }
                catch { return null; }
            }

            private static void ParseImportsExports(PeFile pe)
            {
                var d = pe.Data;
                var impDir = pe.DataDirectories.FirstOrDefault(x => x.Name == "IMPORT");
                if (impDir != null && impDir.VirtualAddress > 0)
                {
                    int off = RvaToOffset(pe, impDir.VirtualAddress);
                    if (off > 0)
                    {
                        for (int i = 0; i < 512; i++)
                        {
                            int p = off + i * 20;
                            if (p + 20 > d.Length) break;
                            uint ilt = U32(d, p), nameRva = U32(d, p + 12);
                            if (ilt == 0 && nameRva == 0) break;
                            int nameOff = RvaToOffset(pe, nameRva);
                            if (nameOff <= 0) continue;
                            string dll = ReadAsciiZ(d, nameOff);
                            if (string.IsNullOrEmpty(dll)) continue;
                            var list = new List<string>();
                            uint thunkRva = ilt != 0 ? ilt : U32(d, p + 16);
                            int thunkOff = RvaToOffset(pe, thunkRva);
                            if (thunkOff > 0)
                            {
                                int ts = pe.Is64 ? 8 : 4;
                                for (int t = 0; t < 10000; t++)
                                {
                                    int tp = thunkOff + t * ts;
                                    if (tp + ts > d.Length) break;
                                    ulong v = pe.Is64 ? U64(d, tp) : U32(d, tp);
                                    if (v == 0) break;
                                    bool byOrd = (v & (pe.Is64 ? 0x8000000000000000UL : 0x80000000UL)) != 0;
                                    if (byOrd) list.Add($"{dll}:ordinal{(v & 0xFFFF)}");
                                    else
                                    {
                                        int hintOff = RvaToOffset(pe, (uint)(v & 0x7FFFFFFF));
                                        if (hintOff > 0 && hintOff + 2 < d.Length)
                                        {
                                            string api = ReadAsciiZ(d, hintOff + 2);
                                            if (!string.IsNullOrEmpty(api)) list.Add(api);
                                        }
                                    }
                                }
                            }
                            pe.Imports[dll] = list;
                        }
                    }
                }
                var expDir = pe.DataDirectories.FirstOrDefault(x => x.Name == "EXPORT");
                if (expDir != null && expDir.VirtualAddress > 0)
                {
                    int off = RvaToOffset(pe, expDir.VirtualAddress);
                    if (off > 0 && off + 40 <= d.Length)
                    {
                        uint nameCount = U32(d, off + 24), namesRva = U32(d, off + 32);
                        int namesOff = RvaToOffset(pe, namesRva);
                        if (namesOff > 0)
                        {
                            for (int i = 0; i < Math.Min(nameCount, 100000); i++)
                            {
                                int p = namesOff + i * 4;
                                if (p + 4 > d.Length) break;
                                int no = RvaToOffset(pe, U32(d, p));
                                if (no <= 0) continue;
                                string n = ReadAsciiZ(d, no);
                                if (!string.IsNullOrEmpty(n)) pe.Exports.Add(n);
                            }
                        }
                    }
                }
            }

            private static void ParseRichHeader(PeFile pe)
            {
                // "Rich" 标记后跟 XorKey；用 XorKey 异或前面的 DanS 结构还原值
                var d = pe.Data;
                int rich = -1;
                for (int i = d.Length - 4; i >= 0; i -= 1)
                {
                    if (d[i] == 'R' && d[i + 1] == 'i' && d[i + 2] == 'c' && d[i + 3] == 'h') { rich = i; break; }
                }
                if (rich < 0 || rich + 8 > d.Length) return;
                uint xorKey = U32(d, rich + 4);
                // DanS 起始
                int dans = -1;
                uint dansEnc = 0x536e6144 ^ xorKey; // "DanS"
                for (int i = rich - 4; i >= 0; i -= 4)
                {
                    if (U32(d, i) == dansEnc) { dans = i; break; }
                }
                if (dans < 0) return;
                var vals = new List<uint>();
                for (int i = dans + 4; i < rich; i += 4)
                {
                    uint v = U32(d, i) ^ xorKey;
                    vals.Add(v); // pefile RICH_HEADER.values 是原始异或后的对列表
                }
                pe.RichValues = vals;
            }

            private static void BuildWarnings(PeFile pe)
            {
                // pefile get_warnings 的常见项（AEP=0 时 pefile 仍判"不在任何 section 内"并告警）
                bool inSection = pe.Sections.Any(s => s.ContainsRva(pe.AddressOfEntryPoint));
                if (!inSection)
                    pe.Warnings.Add("AddressOfEntryPoint lies outside the sections' boundaries. AddressOfEntryPoint: 0x" + pe.AddressOfEntryPoint.ToString("x"));
                if (pe.SizeOfHeaders <= pe.AddressOfEntryPoint || pe.AddressOfEntryPoint == 0)
                    pe.Warnings.Add("SizeOfHeaders is smaller than AddressOfEntryPoint: this file cannot run under Windows 8.");
            }

            private static int RvaToOffset(PeFile pe, uint rva)
            {
                foreach (var s in pe.Sections)
                    if (rva >= s.VirtualAddress && rva < (ulong)s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData))
                        return (int)(s.PointerToRawData + (rva - s.VirtualAddress));
                return -1;
            }

            private static string ReadName(byte[] d, int p, int len)
            {
                var sb = new StringBuilder();
                for (int i = 0; i < len; i++) { byte b = d[p + i]; if (b == 0) break; sb.Append((char)b); }
                return sb.ToString();
            }

            private static string ReadAsciiZ(byte[] d, int off)
            {
                var sb = new StringBuilder();
                for (int i = off; i < d.Length && i < off + 10000; i++)
                {
                    byte b = d[i];
                    if (b == 0) break;
                    if (b < 0x20 || b > 0x7E) break;
                    sb.Append((char)b);
                }
                return sb.ToString();
            }

            private static double SectionEntropy(byte[] d, int off, int len)
            {
                var counts = new int[256];
                for (int i = 0; i < len; i++) counts[d[off + i]]++;
                double e = 0;
                for (int i = 0; i < 256; i++)
                {
                    if (counts[i] == 0) continue;
                    double p = (double)counts[i] / len;
                    e -= p * Math.Log(p, 2);
                }
                return e;
            }

            private static HashSet<string> ParseCoffCharacteristics(ushort c)
            {
                var s = new HashSet<string>();
                string[] names = { "RELOCS_STRIPPED", "EXECUTABLE_IMAGE", "LINE_NUMS_STRIPPED", "LOCAL_SYMS_STRIPPED", "AGGRESIVE_WS_TRIM", "LARGE_ADDRESS_AWARE", "16BIT_MACHINE", "BYTES_REVERSED_LO", "32BIT_MACHINE", "DEBUG_STRIPPED", "REMOVABLE_RUN_FROM_SWAP", "NET_RUN_FROM_SWAP", "SYSTEM", "DLL", "UP_SYSTEM_ONLY", "BYTES_REVERSED_HI" };
                for (int i = 0; i < 16; i++) if ((c & (1 << i)) != 0) s.Add(names[i]);
                return s;
            }

            private static HashSet<string> ParseDllCharacteristics(ushort c)
            {
                var s = new HashSet<string>();
                string[] names = { "HIGH_ENTROPY_VA", "DYNAMIC_BASE", "FORCE_INTEGRITY", "NX_COMPAT", "NO_ISOLATION", "NO_SEH", "NO_BIND", "APPCONTAINER", "WDM_DRIVER", "GUARD_CF", "TERMINAL_SERVER_AWARE" };
                // pefile bit 顺序: bit5=HIGH_ENTROPY_VA 起。用 pefile 实际位映射
                uint[] bits = { 0x0020, 0x0040, 0x0080, 0x0100, 0x0200, 0x0400, 0x0800, 0x1000, 0x2000, 0x4000, 0x8000 };
                for (int i = 0; i < names.Length; i++) if ((c & bits[i]) != 0) s.Add(names[i]);
                return s;
            }

            private static ushort U16(byte[] d, int p) => (ushort)(d[p] | (d[p + 1] << 8));
            private static uint U32(byte[] d, int p) => (uint)(d[p] | (d[p + 1] << 8) | (d[p + 2] << 16) | (d[p + 3] << 24));
            private static ulong U64(byte[] d, int p) => U32(d, p) | ((ulong)U32(d, p + 4) << 32);
            private static int I32(byte[] d, int p) => unchecked((int)U32(d, p));
        }
    }
}
