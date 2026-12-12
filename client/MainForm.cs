using System;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace ThojyyLoader
{
    internal sealed class MainForm : Form
    {
        private readonly LoaderConfig _config;
        private readonly string _hwid;
        private readonly CancellationTokenSource _shutdown = new CancellationTokenSource();

        private TextBox _keyBox;
        private TextBox _serverBox;
        private CheckBox _rememberBox;
        private Button _loginButton;
        private Label _statusLabel;

        public MainForm()
        {
            Text = "Thojyyware v13.5 - Loader";
            ClientSize = new Size(520, 330);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9.5f);

            _config = LoaderConfig.Load(AppContext.BaseDirectory);
            _hwid = HwidProvider.GetHwid();

            BuildLayout();
            LoadRememberedKey();
        }

        private void BuildLayout()
        {
            var title = new Label
            {
                Text = "Thojyyware v13.5",
                Font = new Font("Segoe UI", 16f, FontStyle.Bold),
                AutoSize = true,
                Location = new Point(16, 14),
            };
            Controls.Add(title);

            var keyLabel = new Label { Text = "License key", AutoSize = true, Location = new Point(16, 58) };
            Controls.Add(keyLabel);

            _keyBox = new TextBox
            {
                Location = new Point(16, 80),
                Size = new Size(488, 25),
                PlaceholderText = "THJY-XXXX-XXXX-XXXX-XXXX",
                PasswordChar = '●',
                Font = new Font("Consolas", 11f),
            };
            Controls.Add(_keyBox);

            var serverLabel = new Label { Text = "Auth server", AutoSize = true, Location = new Point(16, 116) };
            Controls.Add(serverLabel);

            _serverBox = new TextBox
            {
                Location = new Point(16, 138),
                Size = new Size(488, 25),
                Text = _config.ServerUrl,
                Font = new Font("Consolas", 9.5f),
            };
            Controls.Add(_serverBox);

            _rememberBox = new CheckBox
            {
                Text = "Remember key on this PC",
                AutoSize = true,
                Location = new Point(16, 172),
            };
            Controls.Add(_rememberBox);

            _loginButton = new Button
            {
                Text = "Login && Launch",
                Location = new Point(16, 204),
                Size = new Size(488, 36),
                Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            };
            _loginButton.Click += OnLoginClick;
            Controls.Add(_loginButton);

            _statusLabel = new Label
            {
                Location = new Point(16, 252),
                Size = new Size(488, 52),
                ForeColor = Color.DimGray,
                Text = "Enter your key to authenticate and launch.",
                AutoSize = false,
            };
            Controls.Add(_statusLabel);

            var hwidLabel = new Label
            {
                Text = "HWID: " + ShortHwid(),
                AutoSize = true,
                Location = new Point(16, 308),
                ForeColor = Color.Gray,
                Font = new Font("Consolas", 8f),
            };
            Controls.Add(hwidLabel);
        }

        private string ShortHwid()
        {
            return _hwid.Length > 16 ? _hwid.Substring(0, 8) + "…" + _hwid.Substring(_hwid.Length - 8) : _hwid;
        }

        private void LoadRememberedKey()
        {
            try
            {
                string saved = DpapiHelper.Load();
                if (!string.IsNullOrEmpty(saved))
                {
                    _keyBox.Text = saved;
                    _rememberBox.Checked = true;
                }
            }
            catch
            {
                // Remembered key is optional; ignore any DPAPI weirdness.
            }
        }

        private void SetStatus(string text, Color color)
        {
            _statusLabel.Text = text;
            _statusLabel.ForeColor = color;
        }

        private async void OnLoginClick(object sender, EventArgs e)
        {
            string key = _keyBox.Text.Trim();
            if (string.IsNullOrEmpty(key))
            {
                SetStatus("Paste a key first.", Color.Firebrick);
                _keyBox.Focus();
                return;
            }

            _loginButton.Enabled = false;
            SetStatus("Contacting auth server…", Color.DimGray);
            try
            {
                AuthResult auth = await AuthClient.AuthenticateAsync(
                    _serverBox.Text.Trim(), key, _hwid, _shutdown.Token);
                if (!auth.Ok)
                {
                    SetStatus(auth.Message ?? "Login failed.", Color.Firebrick);
                    return;
                }

                HandoffResult handoff = SessionHandoff.StageAndLaunch(_config, auth, _hwid);

                try
                {
                    if (_rememberBox.Checked)
                    {
                        DpapiHelper.Save(key);
                    }
                    else
                    {
                        DpapiHelper.Clear();
                    }
                }
                catch
                {
                    // Non-fatal.
                }

                SetStatus(
                    "Key accepted. " + handoff.LaunchDescription +
                    " Staged DLL: " + handoff.StagedDllPath +
                    (handoff.InjectorLaunched
                        ? " Press F2 in-game once injection completes."
                        : " Now inject it with your injector (OfflineBootstrap.Install()), then press F2 in-game."),
                    Color.DarkGreen);
            }
            catch (OperationCanceledException)
            {
                SetStatus("Cancelled.", Color.DimGray);
            }
            catch (InvalidOperationException ex)
            {
                // Handoff problems (missing/LFS-pointer DLL) after a good login.
                SetStatus("Key accepted, but hand-off failed: " + ex.Message, Color.DarkOrange);
            }
            catch (Exception ex)
            {
                SetStatus("Unexpected error: " + ex.Message, Color.Firebrick);
            }
            finally
            {
                _loginButton.Enabled = true;
            }
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            _shutdown.Cancel();
            base.OnFormClosed(e);
        }
    }
}
