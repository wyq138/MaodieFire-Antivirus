// 样本上报页：隔离区样本 + 任意文件 + 漏洞结果 + 进程网络取证，经 SMTP 发到用户邮箱。
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage.Pickers;

namespace FireAntivirus.Host.WinUI.Pages
{
    public sealed partial class SubmitPage : Page
    {
        public ObservableCollection<ReportSample> Samples { get; } = new();
        private List<FireAntivirus.Services.VulnerabilityInfo> _vulns = new();

        public SubmitPage()
        {
            InitializeComponent();
            SampleList.ItemsSource = Samples;
            LoadChannelState();
            LoadSamples();
            LoadVulnerabilities();
        }

        // ---------- 通道状态（凭据加密内置，UI 只展示脱敏状态）----------
        private void LoadChannelState()
        {
            bool ok = ThreatReportService.IsConfigured(out var why);
            ChannelStateText.Text = ok
                ? "上报通道已就绪（SMTP 凭据已加密内置，界面不展示）"
                : "上报通道未就绪：" + why;
            StatusText.Text = ok ? "" : "未就绪：" + why;
        }

        private async void Test_Click(object sender, RoutedEventArgs e)
        {
            TestBtn.IsEnabled = false;
            StatusText.Text = "正在发送测试邮件…";
            var r = await ThreatReportService.TestAsync();
            StatusText.Text = r.Message;
            TestBtn.IsEnabled = true;
        }

        // ---------- 样本来源 ----------
        private void LoadSamples()
        {
            var entries = QuarantineStore.ListAll();
            Samples.Clear();
            foreach (var item in entries)
            {
                if (string.IsNullOrWhiteSpace(item.QuarantinedPath) || !File.Exists(item.QuarantinedPath)) continue;
                Samples.Add(new ReportSample
                {
                    Selected = true,
                    FilePath = item.QuarantinedPath,
                    DisplayName = Path.GetFileName(item.OriginalPath ?? item.QuarantinedPath),
                    ThreatName = item.ThreatName,
                    Severity = item.Severity
                });
            }
            SampleCountText.Text = $"隔离区样本 {Samples.Count} 项（默认全选，可取消）";
        }

        private void RefreshSamples_Click(object sender, RoutedEventArgs e) => LoadSamples();

        private async void PickFile_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var picker = new FileOpenPicker();
                var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(App.MainWindow);
                WinRT.Interop.InitializeWithWindow.Initialize(picker, hwnd);
                picker.FileTypeFilter.Add("*");
                picker.SuggestedStartLocation = Windows.Storage.Pickers.PickerLocationId.Desktop;
                var files = await picker.PickMultipleFilesAsync();
                foreach (var f in files)
                {
                    Samples.Add(new ReportSample
                    {
                        Selected = true,
                        FilePath = f.Path,
                        DisplayName = f.Name,
                        ThreatName = "用户指定样本",
                        Severity = "Unknown"
                    });
                }
                SampleCountText.Text = $"共 {Samples.Count} 项样本";
            }
            catch (Exception ex)
            {
                StatusText.Text = "选择文件失败: " + ex.Message;
            }
        }

        // ---------- 漏洞结果 ----------
        private void LoadVulnerabilities()
        {
            _ = Task.Run(() =>
            {
                try
                {
                    var svc = new FireAntivirus.Services.VulnerabilityScannerService();
                    var found = svc.QuickScan() ?? new List<FireAntivirus.Services.VulnerabilityInfo>();
                    _vulns = found;
                    _ = DispatcherQueue.TryEnqueue(() =>
                        VulnCountText.Text = $"检测到漏洞 {_vulns.Count} 项（发送时附上）");
                }
                catch (Exception ex)
                {
                    _vulns = new List<FireAntivirus.Services.VulnerabilityInfo>();
                    _ = DispatcherQueue.TryEnqueue(() =>
                        VulnCountText.Text = "漏洞扫描失败: " + ex.Message);
                }
            });
        }

        // ---------- 发送 ----------
        private async void Send_Click(object sender, RoutedEventArgs e)
        {
            if (!ThreatReportService.IsConfigured(out var why))
            {
                StatusText.Text = "无法上报：" + why;
                return;
            }
            var selected = Samples.Where(s => s.Selected).ToList();
            if (selected.Count == 0 && !IncludeVulnCheck.IsChecked.GetValueOrDefault() &&
                !IncludeForensicsCheck.IsChecked.GetValueOrDefault())
            {
                StatusText.Text = "请至少选择一项上报内容";
                return;
            }

            SendBtn.IsEnabled = false;
            StatusText.Text = $"正在上报（样本 {selected.Count} 个）…";
            var vulns = IncludeVulnCheck.IsChecked == true ? _vulns : null;
            var r = await ThreatReportService.SendAsync(selected, vulns,
                IncludeForensicsCheck.IsChecked == true, NoteBox.Text.Trim());
            StatusText.Text = r.Message;
            if (r.Skipped.Count > 0)
                StatusText.Text += " | 跳过: " + string.Join("; ", r.Skipped.Take(3));
            SendBtn.IsEnabled = true;
        }
    }
}
