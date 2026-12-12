using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ThojyyLoader
{
    /// <summary>
    /// Best-effort "remember my key" storage via DPAPI (per-user encrypted).
    /// Every failure is swallowed by the caller: remembering a key must never
    /// be able to brick login.
    /// </summary>
    internal static class DpapiHelper
    {
        private const int CryptProtectUiForbidden = 0x01;

        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob
        {
            public int CbData;
            public IntPtr PbData;
        }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptProtectData(
            ref DataBlob pDataIn, string szDataDescr, ref DataBlob pOptionalEntropy,
            IntPtr pvReserved, ref DataBlob pPromptStruct, int dwFlags, out DataBlob pDataOut);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptUnprotectData(
            ref DataBlob pDataIn, ref DataBlob pOptionalEntropy, IntPtr pvReserved,
            ref DataBlob pPromptStruct, int dwFlags, out DataBlob pDataOut);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool LocalFree(IntPtr hMem);

        private static string RememberedKeyPath
        {
            get
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "Thojyyware", "remembered_key.bin");
            }
        }

        public static void Save(string plaintext)
        {
            byte[] cipher = Protect(Encoding.UTF8.GetBytes(plaintext));
            string dir = Path.GetDirectoryName(RememberedKeyPath);
            Directory.CreateDirectory(dir);
            File.WriteAllBytes(RememberedKeyPath, cipher);
        }

        public static string Load()
        {
            if (!File.Exists(RememberedKeyPath))
            {
                return null;
            }
            byte[] plain = Unprotect(File.ReadAllBytes(RememberedKeyPath));
            return plain == null ? null : Encoding.UTF8.GetString(plain);
        }

        public static void Clear()
        {
            if (File.Exists(RememberedKeyPath))
            {
                File.Delete(RememberedKeyPath);
            }
        }

        private static byte[] Protect(byte[] plain)
        {
            return Crypt32(plain, protect: true);
        }

        private static byte[] Unprotect(byte[] cipher)
        {
            return Crypt32(cipher, protect: false);
        }

        private static byte[] Crypt32(byte[] input, bool protect)
        {
            var blobIn = new DataBlob();
            var blobOut = new DataBlob();
            var empty = new DataBlob();
            bool ok = false;
            try
            {
                blobIn.PbData = Marshal.AllocHGlobal(input.Length);
                blobIn.CbData = input.Length;
                Marshal.Copy(input, 0, blobIn.PbData, input.Length);

                ok = protect
                    ? CryptProtectData(ref blobIn, "Thojyyware loader key", ref empty,
                        IntPtr.Zero, ref empty, CryptProtectUiForbidden, out blobOut)
                    : CryptUnprotectData(ref blobIn, ref empty, IntPtr.Zero,
                        ref empty, CryptProtectUiForbidden, out blobOut);
                if (!ok)
                {
                    throw new InvalidOperationException("DPAPI call failed: " + Marshal.GetLastWin32Error());
                }

                byte[] output = new byte[blobOut.CbData];
                Marshal.Copy(blobOut.PbData, output, 0, output.Length);
                return output;
            }
            finally
            {
                if (blobIn.PbData != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(blobIn.PbData);
                }
                if (blobOut.PbData != IntPtr.Zero)
                {
                    LocalFree(blobOut.PbData);
                }
            }
        }
    }
}
