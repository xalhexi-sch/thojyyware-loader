using System;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ThojyyLoader
{
    internal sealed class AuthResult
    {
        public bool Ok { get; set; }
        public string Error { get; set; }
        public string Message { get; set; }
        public string Token { get; set; }
        public long ExpiresAtUnix { get; set; }
        public string ExpiresAtIso { get; set; }
        public string KeyId { get; set; }
    }

    internal static class AuthClient
    {
        private static readonly HttpClient Http = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15),
        };

        public static async Task<AuthResult> AuthenticateAsync(
            string serverUrl, string key, string hwid, CancellationToken cancellationToken)
        {
            string url = (serverUrl ?? "").Trim().TrimEnd('/') + "/api/auth";
            string body = JsonSerializer.Serialize(new { key = key, hwid = hwid });

            HttpResponseMessage response;
            try
            {
                using (var content = new StringContent(body, Encoding.UTF8, "application/json"))
                {
                    response = await Http.PostAsync(url, content, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (TaskCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                return new AuthResult
                {
                    Ok = false,
                    Error = "unreachable",
                    Message = "Could not reach the auth server (" + serverUrl + "). " +
                              "Is it running and is the URL/port right? (" + ex.Message + ")",
                };
            }

            string json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                using (JsonDocument doc = JsonDocument.Parse(json))
                {
                    JsonElement root = doc.RootElement;
                    var result = new AuthResult
                    {
                        Ok = GetBool(root, "ok"),
                        Error = GetString(root, "error"),
                        Message = GetString(root, "message"),
                        Token = GetString(root, "token"),
                        ExpiresAtIso = GetString(root, "expires_at_iso"),
                        KeyId = GetString(root, "key_id"),
                    };
                    if (root.TryGetProperty("expires_at", out JsonElement exp) && exp.ValueKind == JsonValueKind.Number)
                    {
                        result.ExpiresAtUnix = exp.GetInt64();
                    }
                    return result;
                }
            }
            catch (Exception)
            {
                return new AuthResult
                {
                    Ok = false,
                    Error = "bad_response",
                    Message = "Server replied with HTTP " + (int)response.StatusCode + " but no readable JSON.",
                };
            }
        }

        private static string GetString(JsonElement root, string name)
        {
            return root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
        }

        private static bool GetBool(JsonElement root, string name)
        {
            return root.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.True;
        }
    }
}
