using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;

namespace ThojyyLoader
{
    internal sealed class HandoffResult
    {
        public string StagedDllPath { get; set; }
        public string StageDirectory { get; set; }
        public string LaunchDescription { get; set; }
    }

    /// <summary>
    /// Post-auth hand-off: stage the patched DLL next to the session token,
    /// then launch Unturned. The actual Mono injection stays with the user's
    /// injector (which calls OfflineBootstrap.Install()); this class only
    /// prepares files and starts the game.
    /// </summary>
    internal static class SessionHandoff
    {
        public static HandoffResult StageAndLaunch(LoaderConfig config, AuthResult auth, string hwid)
        {
            string dllPath = config.FindDllPath();
            if (string.IsNullOrEmpty(dllPath) || !File.Exists(dllPath))
            {
                throw new InvalidOperationException(
                    "Patched DLL not found. Looked for: " + dllPath +
                    " - set dllPath in loader.config.json or place SandboxMenu.Core.dll next to the loader.");
            }

            byte[] dllBytes = File.ReadAllBytes(dllPath);
            if (dllBytes.Length < 4096 && Encoding.UTF8.GetString(dllBytes).StartsWith("version https://git-lfs", StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "That DLL is a Git LFS pointer file, not the real binary. " +
                    "In the repo run: git lfs pull  (then re-try), or point dllPath at a built SandboxMenu.Core.dll.");
            }

            string stageDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Thojyyware", "staged");
            Directory.CreateDirectory(stageDir);

            string stagedDll = Path.Combine(stageDir, Path.GetFileName(dllPath));
            File.Copy(dllPath, stagedDll, overwrite: true);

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

            return new HandoffResult
            {
                StagedDllPath = stagedDll,
                StageDirectory = stageDir,
                LaunchDescription = launchDescription,
            };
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
