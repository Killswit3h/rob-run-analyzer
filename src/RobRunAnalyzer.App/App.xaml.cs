using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;

namespace RobRunAnalyzer.App;

public partial class App : Application
{
    private AppServices? _services;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        string[] args = e.Args;

        // Headless end-to-end run: consent, discovery, approvals, analysis, report and ZIP, no window.
        // Optional --seconds N overrides MonitoringSeconds (clamped 10-3600). Exit codes:
        // 0 success, 2 run failed, 4 services could not start.
        if (Array.IndexOf(args, "--auto") >= 0)
        {
            int code;
            try
            {
                int? seconds = null;
                int secondsArg = Array.IndexOf(args, "--seconds");
                if (secondsArg >= 0 && secondsArg + 1 < args.Length && int.TryParse(args[secondsArg + 1], out int parsed))
                    seconds = parsed;

                var autoServices = new AppServices();
                try
                {
                    await AutoRunner.Run(autoServices, seconds);
                    code = 0;
                }
                catch (Exception ex)
                {
                    try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "RobRunAnalyzer-auto-error.txt"), ex.ToString()); } catch { }
                    Console.Error.WriteLine("Auto run failed: " + ex.Message);
                    Console.Error.WriteLine("Details: " + Path.Combine(Path.GetTempPath(), "RobRunAnalyzer-auto-error.txt"));
                    code = 2;
                }
                finally
                {
                    autoServices.Dispose();
                }
            }
            catch (Exception ex)
            {
                try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "RobRunAnalyzer-auto-error.txt"), ex.ToString()); } catch { }
                Console.Error.WriteLine("Rob Run Analyzer could not start: " + ex.Message);
                code = 4;
            }
            Shutdown(code);
            return;
        }

        // Headless self-check used by the build pipeline: real discovery, real report, no window.
        int smoke = Array.IndexOf(args, "--smoke-test");
        if (smoke >= 0 && smoke + 1 < args.Length)
        {
            int code;
            try
            {
                string output = Path.GetFullPath(args[smoke + 1]);
                Directory.CreateDirectory(output);
                using var services = new AppServices(Path.Combine(output, "data"));
                code = services.RunSmokeTest(output);
            }
            catch (Exception ex)
            {
                try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "RobRunAnalyzer-smoke-error.txt"), ex.ToString()); } catch { }
                code = 2;
            }
            Shutdown(code);
            return;
        }

        bool uiSmoke = args.Contains("--ui-smoke");
        DispatcherUnhandledException += (_, ex) =>
        {
            _services?.Log.Write(Core.Infrastructure.LogLevel.Error, "app", "Unhandled error", null, ex.Exception);
            if (uiSmoke)
            {
                try { File.WriteAllText(Path.Combine(Path.GetTempPath(), "RobRunAnalyzer-ui-smoke-error.txt"), ex.Exception.ToString()); } catch { }
                ex.Handled = true;
                Shutdown(3);
                return;
            }
            MessageBox.Show("Something went wrong:\n\n" + ex.Exception.Message + "\n\nDetails were written to the log file.", "Rob Run Analyzer", MessageBoxButton.OK, MessageBoxImage.Error);
            ex.Handled = true;
        };

        try
        {
            _services = uiSmoke ? new AppServices(Path.Combine(Path.GetTempPath(), "RobRunAnalyzer-ui-smoke")) : new AppServices();
        }
        catch (Exception ex)
        {
            if (!uiSmoke)
                MessageBox.Show("Rob Run Analyzer could not start:\n\n" + ex.Message, "Rob Run Analyzer", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(4);
            return;
        }

        var window = new MainWindow { DataContext = new MainViewModel(_services) };
        MainWindow = window;
        window.Show();

        if (uiSmoke)
        {
            // Visit every page so any page that fails to load fails the check, then close.
            var vm = (MainViewModel)window.DataContext;
            int tab = 0;
            var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
            timer.Tick += (_, _) =>
            {
                if (tab < 8) { vm.SelectedTab = tab++; return; }
                timer.Stop();
                Shutdown(0);
            };
            timer.Start();
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _services?.Dispose();
        base.OnExit(e);
    }
}

public sealed class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
