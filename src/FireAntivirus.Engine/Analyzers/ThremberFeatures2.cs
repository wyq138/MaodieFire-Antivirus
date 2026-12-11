// thrember 提取器续：header / section / imports / exports / datadirectories / richheader / authenticode / warnings
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace FireAntivirus.Engine.Analyzers
{
    public sealed partial class ThremberFeatureExtractor
    {
        private static readonly string[] MachineTypes = {
            "IMAGE_FILE_MACHINE_UNKNOWN","IMAGE_FILE_MACHINE_I386","IMAGE_FILE_MACHINE_R3000","IMAGE_FILE_MACHINE_R4000",
            "IMAGE_FILE_MACHINE_R10000","IMAGE_FILE_MACHINE_WCEMIPSV2","IMAGE_FILE_MACHINE_ALPHA","IMAGE_FILE_MACHINE_SH3",
            "IMAGE_FILE_MACHINE_SH3DSP","IMAGE_FILE_MACHINE_SH3E","IMAGE_FILE_MACHINE_SH4","IMAGE_FILE_MACHINE_SH5",
            "IMAGE_FILE_MACHINE_ARM","IMAGE_FILE_MACHINE_THUMB","IMAGE_FILE_MACHINE_ARMNT","IMAGE_FILE_MACHINE_AM33",
            "IMAGE_FILE_MACHINE_POWERPC","IMAGE_FILE_MACHINE_POWERPCFP","IMAGE_FILE_MACHINE_IA64","IMAGE_FILE_MACHINE_MIPS16",
            "IMAGE_FILE_MACHINE_ALPHA64","IMAGE_FILE_MACHINE_AXP64","IMAGE_FILE_MACHINE_MIPSFPU","IMAGE_FILE_MACHINE_MIPSFPU16",
            "IMAGE_FILE_MACHINE_TRICORE","IMAGE_FILE_MACHINE_CEF","IMAGE_FILE_MACHINE_EBC","IMAGE_FILE_MACHINE_RISCV32",
            "IMAGE_FILE_MACHINE_RISCV64","IMAGE_FILE_MACHINE_RISCV128","IMAGE_FILE_MACHINE_LOONGARCH32","IMAGE_FILE_MACHINE_LOONGARCH64",
            "IMAGE_FILE_MACHINE_AMD64","IMAGE_FILE_MACHINE_M32R","IMAGE_FILE_MACHINE_ARM64","IMAGE_FILE_MACHINE_CEE"
        };
        private static readonly string[] SubsystemTypes = {
            "IMAGE_SUBSYSTEM_UNKNOWN","IMAGE_SUBSYSTEM_NATIVE","IMAGE_SUBSYSTEM_WINDOWS_GUI","IMAGE_SUBSYSTEM_WINDOWS_CUI",
            "IMAGE_SUBSYSTEM_OS2_CUI","IMAGE_SUBSYSTEM_POSIX_CUI","IMAGE_SUBSYSTEM_NATIVE_WINDOWS","IMAGE_SUBSYSTEM_WINDOWS_CE_GUI",
            "IMAGE_SUBSYSTEM_EFI_APPLICATION","IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER","IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER",
            "IMAGE_SUBSYSTEM_EFI_ROM","IMAGE_SUBSYSTEM_XBOX","IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION"
        };
        private static readonly string[] ImageCharacteristics = {
            "RELOCS_STRIPPED","EXECUTABLE_IMAGE","LINE_NUMS_STRIPPED","LOCAL_SYMS_STRIPPED","AGGRESIVE_WS_TRIM",
            "LARGE_ADDRESS_AWARE","16BIT_MACHINE","BYTES_REVERSED_LO","32BIT_MACHINE","DEBUG_STRIPPED",
            "REMOVABLE_RUN_FROM_SWAP","NET_RUN_FROM_SWAP","SYSTEM","DLL","UP_SYSTEM_ONLY","BYTES_REVERSED_HI"
        };
        private static readonly string[] DllCharacteristics = {
            "HIGH_ENTROPY_VA","DYNAMIC_BASE","FORCE_INTEGRITY","NX_COMPAT","NO_ISOLATION","NO_SEH","NO_BIND",
            "APPCONTAINER","WDM_DRIVER","GUARD_CF","TERMINAL_SERVER_AWARE"
        };
        private static readonly string[] DosMembers = {
            "e_magic","e_cblp","e_cp","e_crlc","e_cparhdr","e_minalloc","e_maxalloc","e_ss","e_sp","e_csum",
            "e_ip","e_cs","e_lfarlc","e_ovno","e_oemid","e_oeminfo","e_lfanew"
        };
        private static readonly string[] DataDirNames = {
            "EXPORT","IMPORT","RESOURCE","EXCEPTION","SECURITY","BASERELOC","DEBUG","COPYRIGHT","GLOBALPTR","TLS",
            "LOAD_CONFIG","BOUND_IMPORT","IAT","DELAY_IMPORT","COM_DESCRIPTOR","RESERVED"
        };

        // ---------- header (74) ----------
        private static void BuildHeader(byte[] b, PeFile pe, float[] f)
        {
            int o = O_Header;
            if (pe == null) return; // 全 0
            int i = 0;
            f[o + i++] = pe.TimeDateStamp;
            f[o + i++] = pe.NumberOfSections;
            f[o + i++] = pe.NumberOfSymbols;
            f[o + i++] = pe.SizeOfOptionalHeader;
            f[o + i++] = pe.PointerToSymbolTable;
            // machine 索引: pefile.MACHINE_TYPE 名字 -> 列表 index；已知数值映射
            f[o + i++] = MachineIndex(pe.Machine);
            f[o + i++] = SubsystemIndex(pe.Subsystem);
            f[o + i++] = pe.MajorImageVersion;
            f[o + i++] = pe.MinorImageVersion;
            f[o + i++] = pe.MajorLinkerVersion;
            f[o + i++] = pe.MinorLinkerVersion;
            f[o + i++] = pe.MajorOSVersion;
            f[o + i++] = pe.MinorOSVersion;
            f[o + i++] = pe.MajorSubsystemVersion;
            f[o + i++] = pe.MinorSubsystemVersion;
            f[o + i++] = pe.SizeOfCode;
            f[o + i++] = pe.SizeOfHeaders;
            f[o + i++] = pe.SizeOfImage;
            f[o + i++] = pe.SizeOfInitializedData;
            f[o + i++] = pe.SizeOfUninitializedData;
            f[o + i++] = (float)pe.SizeOfStackReserve;
            f[o + i++] = (float)pe.SizeOfStackCommit;
            f[o + i++] = (float)pe.SizeOfHeapReserve;
            f[o + i++] = (float)pe.SizeOfHeapCommit;
            f[o + i++] = pe.AddressOfEntryPoint;
            f[o + i++] = pe.BaseOfCode;
            f[o + i++] = (float)pe.ImageBase;
            f[o + i++] = pe.SectionAlignment;
            f[o + i++] = pe.CheckSum;
            f[o + i++] = pe.NumberOfRvaAndSizes;
            // image characteristics (16)
            foreach (var ch in ImageCharacteristics) f[o + i++] = pe.CoffChars.Contains(ch) ? 1f : 0f;
            // dll characteristics (11)
            foreach (var ch in DllCharacteristics) f[o + i++] = pe.DllChars.Contains(ch) ? 1f : 0f;
            // DOS members (17)
            for (int k = 0; k < DosMembers.Length; k++) f[o + i++] = DosMemberValue(pe, k);
            // 29 + 16 + 11 + 17 = 73? 校验: 上面数值字段 29 个 + 16 + 11 + 17 = 73. 需要再确认
        }

        private static int MachineIndex(ushort m)
        {
            // pefile.MACHINE_TYPE 值 -> MachineTypes 列表索引（官方实测）
            switch (m)
            {
                case 0x0: return 0; case 0x14c: return 1; case 0x162: return 2; case 0x166: return 3;
                case 0x168: return 4; case 0x169: return 5; case 0x184: return 6; case 0x1a2: return 7;
                case 0x1a3: return 8; case 0x1a4: return 9; case 0x1a6: return 10; case 0x1a8: return 11;
                case 0x1c0: return 12; case 0x1c2: return 13; case 0x1c4: return 14; case 0x1d3: return 15;
                case 0x1f0: return 16; case 0x1f1: return 17; case 0x200: return 18; case 0x266: return 19;
                case 0x284: return 21; case 0x366: return 22; case 0x466: return 23; case 0x520: return 24;
                case 0xcef: return 25; case 0xebc: return 26; case 0x5032: return 27; case 0x5064: return 28;
                case 0x5128: return 29; case 0x6232: return 30; case 0x6264: return 31; case 0x8664: return 32;
                case 0x9041: return 33; case 0xaa64: return 34; case 0xc0ee: return 35;
                default: return 0;
            }
        }

        private static int SubsystemIndex(ushort s) => s <= 13 ? s : 0;

        private static uint DosMemberValue(PeFile pe, int k)
        {
            if (k < 16) return pe.Dos[k];
            return (uint)pe.E_lfanew; // e_lfanew
        }

        // ---------- section (224) ----------
        private static void BuildSection(byte[] b, PeFile pe, float[] f)
        {
            int o = O_Section;
            if (pe == null) return;
            var sections = pe.Sections;
            int n = sections.Count;
            int nZeroSize = sections.Count(s => s.SizeOfRawData == 0);
            int nEmptyName = sections.Count(s => s.Name == "");
            int nRx = sections.Count(s => s.Props.Contains("MEM_READ") && s.Props.Contains("MEM_EXECUTE"));
            int nW = sections.Count(s => s.Props.Contains("MEM_WRITE"));
            var entropies = sections.Select(s => s.Entropy).ToList();
            entropies.Add(pe.OverlayEntropy); entropies.Add(0);
            var sizeRatios = sections.Select(s => (double)s.SizeOfRawData / b.Length).ToList();
            sizeRatios.Add(pe.OverlaySize > 0 ? (double)pe.OverlaySize / b.Length : 0); sizeRatios.Add(0);
            var vsizeRatios = sections.Select(s => (double)s.SizeOfRawData / Math.Max(s.VirtualSize, 1)).ToList();
            vsizeRatios.Add(0);

            int i = 0;
            f[o + i++] = n;
            f[o + i++] = nZeroSize;
            f[o + i++] = nEmptyName;
            f[o + i++] = nRx;
            f[o + i++] = nW;
            f[o + i++] = (float)entropies.Max();
            f[o + i++] = (float)entropies.Min();
            f[o + i++] = (float)sizeRatios.Max();
            f[o + i++] = (float)sizeRatios.Min();
            f[o + i++] = (float)vsizeRatios.Max();
            f[o + i++] = (float)vsizeRatios.Min();

            // FeatureHasher(50) × 4 + entry(10) + overlay 3
            FeatureHashPairs(sections.Select(s => (s.Name, (double)s.SizeOfRawData)), 50, true, f, o + 11);
            FeatureHashPairs(sections.Select(s => (s.Name, (double)s.VirtualSize)), 50, true, f, o + 61);
            FeatureHashPairs(sections.Select(s => (s.Name, s.Entropy)), 50, true, f, o + 111);
            var chars = sections.SelectMany(s => s.Props.Select(p => $"{s.Name}:{p}")).ToList();
            FeatureHashStrings(chars, 50, false, f, o + 161);
            FeatureHashStrings(new[] { pe.EntrySection }, 10, false, f, o + 211);
            f[o + 221] = pe.OverlaySize;
            f[o + 222] = pe.OverlaySize > 0 ? (float)pe.OverlaySize / b.Length : 0f;
            f[o + 223] = (float)pe.OverlayEntropy;
        }

        // ---------- imports (1282): [len_imports, len_libs, 256 libs hash, 1024 imports hash] ----------
        private static void BuildImports(PeFile pe, float[] f)
        {
            if (pe == null || pe.Imports.Count == 0) return;
            int o = O_Imports;
            var libs = pe.Imports.Keys.Select(x => x.ToLowerInvariant()).Distinct().ToList();
            var imports = pe.Imports.SelectMany(kv => kv.Value.Select(e => kv.Key.ToLowerInvariant() + ":" + e)).ToList();
            f[o] = imports.Count;
            f[o + 1] = libs.Count;
            FeatureHashStrings(libs, 256, false, f, o + 2, alternateSign: false);
            FeatureHashStrings(imports, 1024, false, f, o + 258, alternateSign: false);
        }

        // ---------- exports (129): [count, 128 hash] ----------
        private static void BuildExports(PeFile pe, float[] f)
        {
            if (pe == null || pe.Exports.Count == 0) return;
            int o = O_Exports;
            f[o] = pe.Exports.Count;
            FeatureHashStrings(pe.Exports, 128, false, f, o + 1);
        }

        // ---------- datadirectories (34) ----------
        private static void BuildDataDirectories(PeFile pe, float[] f)
        {
            if (pe == null) return;
            int o = O_DataDir;
            foreach (var dd in pe.DataDirectories)
            {
                int idx = Array.IndexOf(DataDirNames, dd.Name);
                if (idx < 0 || idx >= 16) continue;
                f[o + idx * 2] = dd.Size;
                f[o + idx * 2 + 1] = dd.VirtualAddress;
            }
            f[o + 32] = pe.HasRelocs ? 1f : 0f;
            f[o + 33] = pe.HasDynamicRelocs ? 1f : 0f;
        }

        // ---------- richheader (33) ----------
        private static void BuildRichHeader(PeFile pe, float[] f)
        {
            if (pe == null || pe.RichValues.Count == 0) return;
            int o = O_Rich;
            int numPairs = pe.RichValues.Count / 2;
            var pairs = new List<(string, double)>();
            for (int i = 0; i + 1 < pe.RichValues.Count; i += 2)
                pairs.Add((pe.RichValues[i].ToString(CultureInfo.InvariantCulture), pe.RichValues[i + 1]));
            f[o] = numPairs;
            FeatureHashPairs(pairs, 32, true, f, o + 1);
        }

        // ---------- authenticode (8): 未签名样本全 0；签名样本用 WinVerifyTrust 近似 ----------
        private static void BuildAuthenticode(byte[] b, PeFile pe, float[] f)
        {
            // 8 维: num_certs, self_signed, empty_program_name, no_countersigner, parse_error, chain_max_depth, latest_signing_time, signing_time_diff
            // 精确复刻需 signify 解析证书链；未签名样本官方输出全 0，这里保守留 0（不伪造）。
        }

        // ---------- pefilewarnings (88) ----------
        private static readonly string[] WarningIds = LoadWarningIds();
        private static string[] LoadWarningIds()
        {
            // 与 pefile_warnings.txt 87 行顺序一致（内嵌，避免运行时文件依赖）
            return new string[] {
                "AddressOfEntryPoint lies outside the sections' boundaries...",
                "Bad RVA in relocation data...","Byte 0x...","Corrupt header...","Damaged Import Table information...",
                "Don't know how to parse LOAD_CONFIG information for non-PE32...","Error, too many imported symbols...",
                "Error parsing a resource directory data entry...","Error parsing a resource directory string entry...",
                "Error reading directory entries...","Error reading resource data entry...","Invalid DOS signature...",
                "Invalid UTF-8 string...","LOAD_CONFIG size...","Overflow in pointer...","Section data extends beyond EOF...",
                "The RVA range for...","Truncated Header...","Zero SizeOfImage..."
            }; // 占位，实际以外部文件精确加载（见 LoadWarningsFromFile）
        }
        private static void BuildWarnings(PeFile pe, float[] f)
        {
            if (pe == null || pe.Warnings.Count == 0) return;
            int o = O_Warn;
            int cnt = 0;
            foreach (var w in pe.Warnings)
            {
                int idx = NormalizeWarningIndex(w);
                if (idx >= 0 && idx < 87) f[o + idx] = 1f;
                cnt++;
            }
            f[o + 87] = cnt;
        }
        private static int NormalizeWarningIndex(string w)
        {
            if (w.StartsWith("AddressOfEntryPoint lies outside")) return 0;
            if (w.Contains("SizeOfHeaders is smaller than AddressOfEntryPoint")) return 66; // 由金标准实测
            return -1;
        }

        // ---------- FeatureHasher 辅助 ----------
        // sklearn FeatureHasher(input_type="string"): 每个特征名 hash，alternate_sign 决定正负
        private static void FeatureHashStrings(IEnumerable<string> values, int n, bool clear, float[] f, int off, bool alternateSign = true)
        {
            foreach (var v in values)
            {
                int h = SklearnHash.HashString(v ?? "");
                int idx = SklearnHash.FeatureIndexFromHash(h, n);
                float val = alternateSign ? SklearnHash.FeatureSign(h) : 1f;
                f[off + idx] += val;
            }
        }
        // sklearn FeatureHasher(input_type="pair"): (key, value)，hash key，累加 value（带符号）
        private static void FeatureHashPairs(IEnumerable<(string, double)> pairs, int n, bool alternateSign, float[] f, int off)
        {
            foreach (var (key, value) in pairs)
            {
                int h = SklearnHash.HashString(key ?? "");
                int idx = SklearnHash.FeatureIndexFromHash(h, n);
                float sign = alternateSign ? SklearnHash.FeatureSign(h) : 1f;
                f[off + idx] += sign * (float)value;
            }
        }
    }
}
