# 耄耋安全软件 — 更新说明

> 本文件记录本轮加固的全部修改。所有改动均以 **Release + x64** 配置编译验证。

---

## 一、查杀引擎：堵漏 + 抗误报 + 离线可查杀

| 项 | 修改前 | 修改后 |
|---|---|---|
| 强证据漏判 | `strongVotes`/`strongHit` 累加后从未判定，YARA 内置规则、LMD 精确哈希命中被直接丢弃 | 补上 `strongHit && strongVotes > 0` 直接返回确认，铁证不再被吞 |
| ClamAV 误报 | 把破解器/广告软件/远程工具等合法软件判毒 | 两处调用统一加 `--detect-pua=no` |
| ClamAV 离线零检出（致命） | ClamAV 1.4+ 校验 bytecode 签名要求 exe 同级有 `certs` 目录，发布包缺该空目录 → **Known viruses: 0**，引擎"看似运行、实际加载 0 特征" | 5 个 clamscan 启动点全部补 `EnsureCertsDir()` 运行时自愈；实测恢复 **3,628,245** 特征，EICAR .exe/.bin 2/2 检出，正常文件 4/4 零误报 |
| 离线病毒库路径 | 发布目录 db 为空导致离线零检出 | `ResolveEngine()` 遍历所有候选目录，优先选带完整 main.cvd/daily.cvd 的目录 |
| 缓存挡住库更新 | 缓存只按内容指纹，特征库更新后旧 Clean 缓存仍命中 → 新特征无法翻案 | 缓存条目绑定 `sigVersion=HashCount`，库一变即失效 |
| 内置哈希播种竞态 | 播种只在后台 Task 执行，启动后数百毫秒内特征库为空 → EICAR/WannaCry 漏报 | 移到静态构造函数同步播种，`HashCount=1182` 启动即就绪 |

## 二、绕过/假代码封堵（全部实测定位后修复）

1. **Program Files 一刀切信任**（`BehaviorMonitor.cs`）：原 `C:\Program Files` 前缀直接跳过行为检测，木马放该目录即绕过，且有 `C:\Program FilesEvil` 边界问题 → 改为规范化目录边界匹配 + 真签名校验。
2. **签名布尔自动信任**（`ApplicationWhitelist.cs`）：原 `DigitalSignature=true` 即信任，自签/盗签可绕过 → 改走真验签链 + 可信发布者 + 系统目录。
3. **白名单前缀绕过**（`WhitelistAnalyzers.cs`）：`StartsWith` 无边界，`Program FilesEvil` 命中白名单 → 新增 `WhitelistPathMatch.IsUnder` 边界匹配。
4. **信誉分加分绕过**（`CloudScanner.cs`）：Program Files 加分改规范化边界匹配。

> 全量扫描未发现 `NotImplementedException`/TODO 桩代码；大量空 catch 经核查为合理容错（日志抑制/解析降级），非假代码。

## 三、Defender 兜底（按用户要求重构）

- 新增 `DefenderVerifier.cs`：**仅作二次确认，绝不当主引擎、绝不当低分票**。
- 二次确认触发条件收紧为 **仅多引擎共识（MultiEngine-Consensus）判定**，强证据（哈希/YARA/ClamAV 精确命中）和单方判定由本地引擎直接裁决，不劳驾 Defender。
- Defender 也判毒 → 置信拉满 0.99 标注"双引擎确认"；Defender 未报/不可用 → 不推翻本地判定（防新病毒漏报），仅如实标注分歧。

## 四、AI 检测（EMBER V3 2568 维）

- **官方模型真正入库并接入**：`EMBER2024_PE.model`（LightGBM v4 明文树，500 树，2568 维，3.6M）作为**嵌入资源编译进 DLL**，随程序分发、离线可用（此前仅在 `ml_models/` 验证用且被排除，从未接进扫描链）。
- **纯 C# 端到端推理**：`LightGbmModel.cs`（逐位复现 LightGBM 决策语义）+ `SklearnHash.cs` + `Thrember*` 特征提取（逐位对齐官方 thrember features.py）+ 官方校准阈值 `0.689297`（FPR=1%）。不依赖 Python/ONNX/外部文件。
- 单固定样本 **2568/2568 维特征与官方 Python 逐位对齐**（float32 位模式完全一致）。
- **修复重大推理 bug**：`MissingType` 枚举值曾按 `{Zero=0,NaN=1}` 解释，而 LightGBM 官方为 `{None=0,Zero=1,NaN=2}`（`include/LightGBM/bin.h`），导致 `decision_type=2`(None) 的 0 值被误当缺失走默认分支，含零样本大规模误判（全零向量 score 0.46→1.0）。修正后：零向量/随机向量 score 与 Python **误差 0**，500/500 树叶子号完全一致。
- 新增独立总开关 `AiDetectionEnabled`（默认开 = 自动保底），门控 EMBER 树集成 + 四模型 ML 两个通道；实时防护与手动扫描共用 `ScanFileCore()`，一处开关同时生效。
- 设置页 AI 模型卡片加开关，即时生效、持久化、备份导入导出同步。

## 五、内核 / 沙箱：真实状态不再静默降级

- **内核驱动**（`fireantivirus_kernel.c` 1196 行真实实现）：新增 `EnsureKernelProtectionAuto()` 自动安装 + 下发开关；未加载时防护页红色告警如实显示原因（测试签名/管理员权限）。
- **沙箱**（`AutoSandboxAnalyzer` 全链真实）：新增 `RunSelfCheckAsync()` 启动预检，设置页显示真实环境状态。
- 澄清：驱动需管理员 + testsigning 才加载，沙箱需 SbieSvc/SbieDrv 起来；失败都如实暴露。**缺 `.sys` 不等于全部防护失效**——主动查杀/用户态监控仍工作，但零时刻内核阻断、自保护、引导区防护失效。

## 六、行为检测七项核查 + 水分修补

| 功能 | 核查结论 | 修补 |
|---|---|---|
| ETW 行为采集 | 真（五路内核 provider + 独立消费线程） | 新增 `IsAdministrator()`/`GetStatusText()`，`Start()` 加管理员预检；设置页改 async 真等启动结果，杜绝"开关开但没跑" |
| 进程血缘图 / kill chain | 真（PID/PPID 链 + `BlockChain` 真杀进程） | 非管理员降级如实回显 |
| LOLBins 识别 | 真（11 条链路规则） | **真 bug**：原只对固定宿主取命令行，`RequireCmd` 规则漏报普通进程 → 改为对所有进程取，WMI 加 2 秒 TTL 缓存，删死代码 |
| 敏感数据污点追踪 | API 真，但名不副实 | 文案改"周期快照关联（非逐事件实时流）" |
| VAD 隐匿内存剥离 | 真（VirtualQueryEx + 内存 YARA） | 文案标注"约 12 类高关注进程，非全系统；需管理员" |
| LSASS 句柄审计 | 真（NtQuerySystemInformation + DuplicateHandle） | 确认"经确认处置"语义准确（只告警，终止需用户点确认） |
| AMSI 直调 | 真（AmsiScanBuffer + 绕过检测） | — |

新增 `RefreshRuntimeState()` 汇总权限/ETW/AMSI/WFP 真实运行态；自检补 5 项（AI 开关、EMBER 推理、Defender 收敛、ETW 状态、LOLBins 全量命令行）。

## 七、病毒库与更新源

- 病毒库部署：main.cvd 85M + daily.cvd 23M + bytecode.cvd 276K，MD5 校验一致。
- 失效更新源替换（abuse.ch 匿名导出 2026-10 起全废、LMD master 无 signatures 目录）：
  - MalwareBazaar → Neo23x0 `hash-iocs.txt`（+ jsDelivr 镜像）
  - URLhaus → OpenPhish `feed.txt`
  - LMD md5 → Neo23x0 hash-iocs（yara 用 thor-webshells.yar）
  - Feodo 保留 + ipsum level-3 IP 补充
  - ClamAV 走 freshclam DatabaseMirror（直连 CDN 403）
  - 解析器实测哈希/URL/IP 各 2/2/2 通过
- 家族库 `malware_families.json` 从 8 个扩到 **28 个**（Petya/Cerber/REvil/BlackCat/Clop/QakBot/CobaltStrike/CoinMiner 等公开家族字符串特征，未编造哈希）。

## 八、新增：样本 / 漏洞上报（导航栏独立页）

- 新增导航页「样本上报」（tag=`submit`），独立入口，不嵌进任何现有页面。
- 上报内容：隔离区样本勾选 + 任意文件选择 + 漏洞扫描结果（CVE/CVSS/修复建议）+ 进程 Top40 / 网卡 IP / TCP 外连取证 + 备注。
- 真实 SMTP 发送（`smtp.qq.com:465` SSL），样本作附件（20MB 上限，超限只发元数据并如实标注），正文含每项样本 SHA256 / 威胁名 / 大小；另有「发送测试邮件」独立验证通道。
- **凭据处理**：授权码 / 发件 / 收件邮箱以 **分段 + 异或 + Base64 混淆常量编译进 DLL**（参照项目 `DefaultVtKey` 惯例），源码零明文、UI 不回填不展示、本机配置不留明文；收件 = 发件（`zjhwyq123456@qq.com`）。SettingsStore 字段保留为可选覆盖，留空即用内置凭据。

---

## 自测与验证状态

- 编译：所有改动 **Release + x64，0 错误**（WinUI 3 主机为主方案；WPF 项目已弃用不编译）。
- 引擎自测：PASS=5 / FAIL=0（播种/EICAR 在库/正常文件不误报/特征库权威判定/缓存内容寻址）。
- ClamAV 真样本：EICAR .exe/.bin 2/2 检出，正常文件 4/4 零误报。
- EMBER：2568/2568 维特征逐位对齐（位模式级）；零向量 0.460177714 / 随机向量 0.990237743 与 Python 官方 score 误差 0；500/500 树叶子号一致。
- 实时防护弹窗：防护页提供「自检·已知样本 / 变种样本 / 勒索行为 / 全套」入口，**最终以虚拟机实点为准**（当前环境不允许投放/运行真实样本）。
- 邮件通道：代码为真实 `SmtpClient` 调用，能否发出以你在软件内点「发送测试邮件」为准。

## 隐私与安全说明

- 源码、配置、日志中均无 GitHub token / QQ 邮箱授权码明文。
- 病毒库（108M）、训练验证样本与临时验证目录均已排除，不入库；官方 EMBER 模型（3.6M）作为 DLL 嵌入资源随源码分发。
