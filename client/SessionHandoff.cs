using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.Json;

namespace ThojyyLoader
{
    internal sealed class HandoffResult
    {
        public string StagedDllPath { get; set; }
        public string StageDirectory { get; set; }
        public string LaunchDescription { get; set; }
        public bool InjectorLaunched { get; set; }
    }

    /// <summary>
    /// Post-auth hand-off: stage the patched DLL next to the session token
    /// (from an external file when present, otherwise from the copy embedded
    /// in this exe), launch Unturned, then optionally start the configured
    /// injector exe elevated. The injector itself (which calls
    /// OfflineBootstrap.Install() via its MonoLoader) is user-supplied; this
    /// class only prepares files and starts processes.
    /// </summary>
    internal static class SessionHandoff
    {
        public static HandoffResult StageAndLaunch(LoaderConfig config, AuthResult auth, string hwid)
        {
            string stageDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Thojyyware", "staged");
            Directory.CreateDirectory(stageDir);

            string stagedDll = StageCoreDll(config, stageDir, out string dllPath);

            File.WriteAllText(Path.Combine(stageDir, "session.txt"), auth.Token ?? "");

            var manifest = new
            {
                product = "thojyyware",
                version = "13.5",
                token = auth.Token,
                expires_at = auth.ExpiresAtUnix,
                expires_at_iso = auth.ExpiresAtIso,
                key_id = auth.KeyId,
                hwid = hwid,
                issued_at_iso = DateTimeOffset.UtcNow.ToString("o"),
                staged_dll = stagedDll,
                source_dll = dllPath,
            };
            File.WriteAllText(
                Path.Combine(stageDir, "handoff.json"),
                JsonSerializer.Serialize(manifest, new JsonSerializerOptions { WriteIndented = true }));

            string launchDescription = LaunchGame(config);
            string injectorDescription = LaunchInjector(config, stageDir, out bool injectorLaunched);
            if (!string.IsNullOrEmpty(injectorDescription))
            {
                launchDescription += " " + injectorDescription;
            }

            return new HandoffResult
            {
                StagedDllPath = stagedDll,
                StageDirectory = stageDir,
                LaunchDescription = launchDescription,
                InjectorLaunched = injectorLaunched,
            };
        }

        private static string StageCoreDll(LoaderConfig config, string stageDir, out string sourceDescription)
        {
            string stagedDll = Path.Combine(stageDir, "SandboxMenu.Core.dll");
            string dllPath = config.FindDllPath();

            if (!string.IsNullOrEmpty(dllPath) && File.Exists(dllPath) && new FileInfo(dllPath).Length >= 4096)
            {
                File.Copy(dllPath, stagedDll, overwrite: true);
                sourceDescription = dllPath;
                return stagedDll;
            }

            // External file missing or an LFS pointer (will be tiny): fall back
            // to the copy embedded at build time, when one was available.
            Assembly assembly = Assembly.GetExecutingAssembly();
            string resourceName = assembly.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith("SandboxMenu.Core.dll", StringComparison.OrdinalIgnoreCase));
            if (resourceName != null)
            {
                using (Stream input = assembly.GetManifestResourceStream(resourceName))
                using (var output = new FileStream(stagedDll, FileMode.Create, FileAccess.Write))
                {
                    input.CopyTo(output);
                }
                sourceDescription = "embedded:" + resourceName;
                return stagedDll;
            }

            if (!string.IsNullOrEmpty(dllPath) && File.Exists(dllPath))
            {
                throw new InvalidOperationException(
                    "That DLL is a Git LFS pointer file, not the real binary. " +
                    "In the repo run: git lfs pull (then re-try), or point dllPath at a built SandboxMenu.Core.dll, " +
                    "or use a loader build with the DLL embedded.");
            }

            throw new InvalidOperationException(
                "Patched DLL not found. Looked for: " + dllPath +
                " - set dllPath in loader.config.json, place SandboxMenu.Core.dll next to the loader, " +
                "or use a loader build with the DLL embedded.");
        }

        private static bool TryCopyEmbeddedResource(string suffix, string destination)
        {
            Assembly assembly = Assembly.GetExecutingAssembly();
            string resourceName = assembly.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
            if (resourceName == null)
            {
                return false;
            }

            using (Stream input = assembly.GetManifestResourceStream(resourceName))
            {
                if (input == null)
                {
                    return false;
                }
                if (File.Exists(destination) && new FileInfo(destination).Length == input.Length)
                {
                    return true;
                }
                using (var output = new FileStream(destination, FileMode.Create, FileAccess.Write))
                {
                    input.CopyTo(output);
                }
            }
            return true;
        }

        private static string LaunchInjector(LoaderConfig config, string stageDir, out bool launched)
        {
            launched = false;
            string injectorPath = config.ResolvePath(config.InjectorExePath);
            if (string.IsNullOrWhiteSpace(injectorPath) || !File.Exists(injectorPath))
            {
                // No external injector beside the loader: extract the embedded
                // ThojyyRE copy into the stage dir so the login flow is one file.
                string embeddedPath = Path.Combine(stageDir, "ThojyyRE-loader.exe");
                if (TryCopyEmbeddedResource("ThojyyRE.exe", embeddedPath))
                {
                    injectorPath = embeddedPath;
                }
                else if (!string.IsNullOrWhiteSpace(injectorPath))
                {
                    return "Injector not found (injectorExePath): " + injectorPath + " - skipped.";
                }
                else
                {
                    return "";
                }
            }

            try
            {
                Process.Start(new ProcessStartInfo(injectorPath)
                {
                    UseShellExecute = true,
                    Verb = "runas",
                });
                launched = true;
                return "Injector launched elevated: " + injectorPath +
                       ". Click Yes on the UAC prompt, wait for its injection-complete line, then press F2 in-game.";
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                return "Injector launch cancelled at the UAC prompt - skipped.";
            }
            catch (Exception ex)
            {
                return "Injector launch failed (" + ex.Message + ") - skipped.";
            }
        }

        private static string LaunchGame(LoaderConfig config)
        {
            string exePath = config.ResolvePath(config.UnturnedExePath);
            if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
            {
                Process.Start(new ProcessStartInfo(exePath) { UseShellExecute = true });
                return "Launched Unturned from: " + exePath;
            }

            if (config.LaunchViaSteam)
            {
                string url = "steam://rungameid/" + config.SteamAppId;
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                return "Launched Unturned via Steam (app " + config.SteamAppId + ").";
            }

            return "Launch skipped (no unturnedExePath configured and launchViaSteam is off).";
        }
    }
}
