using System;
using System.IO;
using System.Text;
using UnityEditor;
using UnityEngine;

namespace Nrea.Editor
{
    /// <summary>
    /// Experimental EditorWindow that runs the external nrea CLI (scan, protect,
    /// verify, report generation) against a selected release or build folder.
    /// </summary>
    public sealed class NreaWindow : EditorWindow
    {
        private static readonly string[] ProfileLabels = { "Audit", "Standard", "Hardened" };
        private static readonly string[] FailOnLabels = { "info", "low", "medium", "high", "critical" };
        private const int CliTimeoutMs = 300000;

        private string _folder = string.Empty;
        private string _protectedFolder = string.Empty;
        private string _signKeyPath = string.Empty;
        private int _profileIndex = (int)NreaProfile.Standard;
        private int _failOnIndex = 3;
        private string _reportPath = string.Empty;
        private string _cliPathField = string.Empty;
        private bool _showSettings;
        private string _status = "Choose a release or build output folder, then run a Nrea command.";
        private MessageType _statusType = MessageType.Info;
        private string _output = string.Empty;
        private Vector2 _scroll;

        [MenuItem("Tools/NREA Shield/NREA Window")]
        public static void OpenWindow()
        {
            NreaWindow window = GetWindow<NreaWindow>(false, "NREA Shield", true);
            window.minSize = new Vector2(540f, 460f);
            window.Show();
        }

        private void OnEnable()
        {
            _profileIndex = (int)NreaSettings.Profile;
            _folder = NreaSettings.BuildOutputFolder ?? string.Empty;
            _protectedFolder = NreaSettings.ProtectedOutputFolder ?? string.Empty;
            if (string.IsNullOrEmpty(_protectedFolder) && !string.IsNullOrEmpty(_folder))
            {
                _protectedFolder = DefaultProtectedFolder(_folder);
            }
            _signKeyPath = NreaSettings.SignKeyPath ?? string.Empty;
            _reportPath = string.IsNullOrEmpty(_folder)
                ? "nrea-report.json"
                : Path.Combine(_folder, "nrea-report.json");
            _cliPathField = NreaSettings.CliPath;

            string failOn = NreaSettings.FailOnSeverity;
            _failOnIndex = 3;
            for (int i = 0; i < FailOnLabels.Length; i++)
            {
                if (string.Equals(FailOnLabels[i], failOn, StringComparison.OrdinalIgnoreCase))
                {
                    _failOnIndex = i;
                    break;
                }
            }
        }

        private void OnGUI()
        {
            EditorGUILayout.LabelField("NREA Shield " + NreaSettings.PackageVersion + " (experimental)", EditorStyles.boldLabel);
            EditorGUILayout.HelpBox(
                "Unity Editor integration. Runs the external Nrea CLI on a release or build output folder. Verified in batchmode on Unity 6000.7.0f1 (Windows Standalone).",
                MessageType.Info);

            EditorGUILayout.Space();
            EditorGUILayout.LabelField("Release folder", EditorStyles.boldLabel);
            EditorGUILayout.BeginHorizontal();
            _folder = EditorGUILayout.TextField(_folder);
            if (GUILayout.Button("Browse...", GUILayout.Width(90f)))
            {
                string startFolder = Directory.Exists(_folder) ? _folder : Directory.GetCurrentDirectory();
                string picked = EditorUtility.OpenFolderPanel("Select release or build folder", startFolder, string.Empty);
                if (!string.IsNullOrEmpty(picked))
                {
                    _folder = picked;
                    NreaSettings.BuildOutputFolder = _folder;
                    _protectedFolder = DefaultProtectedFolder(_folder);
                    NreaSettings.ProtectedOutputFolder = _protectedFolder;
                    _reportPath = Path.Combine(_folder, "nrea-report.json");
                }
            }
            EditorGUILayout.EndHorizontal();

            int newProfileIndex = EditorGUILayout.Popup("Profile", _profileIndex, ProfileLabels);
            if (newProfileIndex != _profileIndex)
            {
                _profileIndex = Mathf.Clamp(newProfileIndex, 0, ProfileLabels.Length - 1);
                NreaSettings.Profile = (NreaProfile)_profileIndex;
            }

            EditorGUI.BeginChangeCheck();
            _protectedFolder = EditorGUILayout.TextField("Protected output", _protectedFolder);
            if (EditorGUI.EndChangeCheck())
            {
                NreaSettings.ProtectedOutputFolder = _protectedFolder;
            }

            _reportPath = EditorGUILayout.TextField("Report path", _reportPath);

            EditorGUILayout.Space();
            EditorGUILayout.LabelField("Actions", EditorStyles.boldLabel);
            EditorGUILayout.BeginHorizontal();
            if (GUILayout.Button("Run Scan")) RunCommand("scan", false);
            if (GUILayout.Button("Protect")) RunCommand("protect", false);
            if (GUILayout.Button("Verify")) RunCommand("verify", false);
            if (GUILayout.Button("Generate Report")) RunCommand("scan", true);
            EditorGUILayout.EndHorizontal();

            _showSettings = EditorGUILayout.Foldout(_showSettings, "CLI & build hook settings", true);
            if (_showSettings)
            {
                EditorGUI.indentLevel++;

                string envOverride = NreaSettings.EnvironmentCliOverride;
                if (envOverride.Length > 0)
                {
                    EditorGUILayout.HelpBox("NREA_BIN is set and overrides the saved CLI path: " + envOverride, MessageType.Info);
                }

                EditorGUI.BeginChangeCheck();
                string editedCli = EditorGUILayout.TextField("nrea CLI path", _cliPathField);
                if (EditorGUI.EndChangeCheck())
                {
                    _cliPathField = editedCli;
                    NreaSettings.CliPath = editedCli;
                }
                if (GUILayout.Button("Reset CLI path to default (\"nrea\")"))
                {
                    NreaSettings.CliPath = string.Empty;
                    _cliPathField = NreaSettings.CliPath;
                }

                EditorGUI.BeginChangeCheck();
                string editedSignKey = EditorGUILayout.TextField("Signing key (Hardened, optional)", _signKeyPath);
                if (EditorGUI.EndChangeCheck())
                {
                    _signKeyPath = editedSignKey;
                    NreaSettings.SignKeyPath = editedSignKey;
                }
                EditorGUILayout.HelpBox("Hardened protect requires a signing key file (create one with nrea keygen --out <file>).", MessageType.None);

                bool scanOnBuild = EditorGUILayout.Toggle("Run scan after Unity builds", NreaSettings.ScanOnBuild);
                if (scanOnBuild != NreaSettings.ScanOnBuild)
                {
                    NreaSettings.ScanOnBuild = scanOnBuild;
                }

                int newFailOnIndex = EditorGUILayout.Popup("Fail on severity", _failOnIndex, FailOnLabels);
                if (newFailOnIndex != _failOnIndex)
                {
                    _failOnIndex = Mathf.Clamp(newFailOnIndex, 0, FailOnLabels.Length - 1);
                    NreaSettings.FailOnSeverity = FailOnLabels[_failOnIndex];
                }

                EditorGUILayout.HelpBox(
                    "The build hook writes nrea-build-metadata.json next to the build output. When enabled, it then runs nrea scan on the build folder.",
                    MessageType.None);
                EditorGUI.indentLevel--;
            }

            EditorGUILayout.Space();
            EditorGUILayout.HelpBox(_status, _statusType);
            EditorGUILayout.LabelField("Output", EditorStyles.boldLabel);
            _scroll = EditorGUILayout.BeginScrollView(_scroll, GUILayout.ExpandHeight(true));
            EditorGUILayout.TextArea(_output, GUILayout.ExpandHeight(true));
            EditorGUILayout.EndScrollView();
        }

        private void RunCommand(string command, bool writeReport)
        {
            if (string.IsNullOrEmpty(_folder) || !Directory.Exists(_folder))
            {
                SetStatus("Choose an existing release or build output folder first.", MessageType.Error);
                return;
            }

            string cli = NreaSettings.CliPath;
            string profile = NreaSettings.ProfileName;
            string arguments;

            if (command == "verify")
            {
                // Verify the staged protected copy when it exists; otherwise check the selected folder.
                string verifyTarget = (!string.IsNullOrEmpty(_protectedFolder) && Directory.Exists(_protectedFolder))
                    ? _protectedFolder
                    : _folder;
                arguments = NreaCli.BuildArguments("verify", verifyTarget);
            }
            else if (command == "protect")
            {
                if (string.IsNullOrWhiteSpace(_protectedFolder))
                {
                    _protectedFolder = DefaultProtectedFolder(_folder);
                    NreaSettings.ProtectedOutputFolder = _protectedFolder;
                }
                if (IsSamePath(_folder, _protectedFolder))
                {
                    SetStatus("Protected output folder must differ from the release folder.", MessageType.Error);
                    return;
                }
                if (!string.IsNullOrWhiteSpace(_signKeyPath))
                {
                    arguments = NreaCli.BuildArguments("protect", _folder, "--output", _protectedFolder, "--profile", profile, "--sign-key", _signKeyPath);
                }
                else
                {
                    arguments = NreaCli.BuildArguments("protect", _folder, "--output", _protectedFolder, "--profile", profile);
                }
            }
            else if (writeReport)
            {
                if (string.IsNullOrWhiteSpace(_reportPath))
                {
                    _reportPath = Path.Combine(_folder, "nrea-report.json");
                }
                string reportDirectory = Path.GetDirectoryName(_reportPath);
                if (!string.IsNullOrEmpty(reportDirectory) && !Directory.Exists(reportDirectory))
                {
                    Directory.CreateDirectory(reportDirectory);
                }
                arguments = NreaCli.BuildArguments(command, _folder, "--profile", profile, "--json", _reportPath);
            }
            else
            {
                arguments = NreaCli.BuildArguments(command, _folder, "--profile", profile);
            }

            NreaCliResult result;
            try
            {
                EditorUtility.DisplayProgressBar("NREA Shield", "Running nrea " + command + "...", 0.5f);
                result = NreaCli.Run(cli, arguments, CliTimeoutMs);
            }
            finally
            {
                EditorUtility.ClearProgressBar();
            }

            var sb = new StringBuilder();
            sb.Append("$ ").Append(cli).Append(' ').Append(arguments).AppendLine();
            sb.Append("exit code: ").Append(result.ExitCode);
            if (result.TimedOut)
            {
                sb.Append(" (timed out after ").Append(CliTimeoutMs / 1000).Append("s)");
            }
            sb.AppendLine();
            if (!string.IsNullOrEmpty(result.StandardOutput))
            {
                sb.AppendLine("--- stdout ---");
                sb.AppendLine(result.StandardOutput.TrimEnd());
            }
            if (!string.IsNullOrEmpty(result.StandardError))
            {
                sb.AppendLine("--- stderr ---");
                sb.AppendLine(result.StandardError.TrimEnd());
            }
            _output = sb.ToString();
            _scroll = Vector2.zero;

            if (result.Succeeded)
            {
                string message = "nrea " + command + " finished successfully.";
                if (writeReport)
                {
                    message += " Report written to " + _reportPath + ".";
                    AssetDatabase.Refresh();
                }
                if (command == "protect")
                {
                    message += " Protected copy staged at " + _protectedFolder + ".";
                }
                SetStatus(message, MessageType.Info);
            }
            else
            {
                SetStatus("nrea " + command + " failed (exit code " + result.ExitCode + ").", MessageType.Error);
                Debug.LogWarning("[NREA Shield] nrea " + command + " failed (exit code " + result.ExitCode + ").\n" + _output);
            }
        }

        private static string DefaultProtectedFolder(string folder)
        {
            string trimmed = folder.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            return trimmed + "-protected";
        }

        private static bool IsSamePath(string left, string right)
        {
            try
            {
                char[] separators = { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar };
                string a = Path.GetFullPath(left).TrimEnd(separators);
                string b = Path.GetFullPath(right).TrimEnd(separators);
                return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception)
            {
                return string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
            }
        }

        private void SetStatus(string message, MessageType type)
        {
            _status = message;
            _statusType = type;
            Repaint();
        }
    }
}
