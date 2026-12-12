using System;
using System.IO;
using System.Text.Json;

namespace ThojyyLoader
{
    internal sealed class LoaderConfig
    {
        public string ServerUrl { get; set; } = "http://127.0.0.1:8765";
        public string DllPath { get; set; } = @"..\patched\SandboxMenu.Core.dll";
        public string UnturnedExePath { get; set; } = "";
        public bool LaunchViaSteam { get; set; } = true;
        public string SteamAppId { get; set; } = "304930";
        /// <summary>Optional injector exe (e.g. ThojyyRE) launched elevated after login+game launch.</summary>
        public string InjectorExePath { get; set; } = "";

        public string BaseDirectory { get; private set; }

        public static LoaderConfig Load(string baseDirectory)
        {
            var config = new LoaderConfig { BaseDirectory = baseDirectory };
            string path = Path.Combine(baseDirectory, "loader.config.json");
            try
            {
                if (File.Exists(path))
                {
                    string json = File.ReadAllText(path);
                    LoaderConfig parsed = JsonSerializer.Deserialize<LoaderConfig>(
                        json,
                        new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    if (parsed != null)
                    {
                        parsed.BaseDirectory = baseDirectory;
                        return parsed;
                    }
                }
            }
            catch
            {
                // A broken config file should not brick the loader; fall back to defaults.
            }
            return config;
        }

        public string ResolvePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return null;
            }
            return Path.IsPathRooted(path) ? path : Path.GetFullPath(Path.Combine(BaseDirectory, path));
        }

        /// <summary>
        /// Searches the configured location first, then the obvious spots next to
        /// the exe / repo layout, returning the first existing file (or the
        /// configured path so the caller can report exactly what was missing).
        /// </summary>
        public string FindDllPath()
        {
            string configured = ResolvePath(DllPath);
            var candidates = new[]
            {
                configured,
                Path.Combine(BaseDirectory, "SandboxMenu.Core.dll"),
                Path.GetFullPath(Path.Combine(BaseDirectory, @"..\patched\SandboxMenu.Core.dll")),
                Path.GetFullPath(Path.Combine(BaseDirectory, @"..\..\patched\SandboxMenu.Core.dll")),
                Path.GetFullPath(Path.Combine(BaseDirectory, @"..\..\..\patched\SandboxMenu.Core.dll")),
            };

            foreach (string candidate in candidates)
            {
                if (!string.IsNullOrEmpty(candidate) && File.Exists(candidate))
                {
                    return candidate;
                }
            }
            return configured;
        }
    }
}
