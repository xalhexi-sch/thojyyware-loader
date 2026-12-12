using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace ThojyyLoader
{
    internal static class HwidProvider
    {
        /// <summary>
        /// Stable per-machine id: SHA-256 of the Windows MachineGuid when
        /// available, falling back to machine + user name. Sent to the auth
        /// server so a key can be bound/unbound per machine.
        /// </summary>
        public static string GetHwid()
        {
            string material = null;
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Cryptography"))
                {
                    material = key?.GetValue("MachineGuid") as string;
                }
            }
            catch
            {
                // Fall through to the fallback material below.
            }

            if (string.IsNullOrWhiteSpace(material))
            {
                material = Environment.MachineName + "|" + Environment.UserName + "|" +
                           Environment.OSVersion.VersionString;
            }

            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(material.Trim().ToUpperInvariant()));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
    }
}
