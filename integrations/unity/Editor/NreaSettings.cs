using System;
using System.Diagnostics;
using System.Text;
using UnityEditor;

namespace Nrea.Editor
{
    public enum NreaProfile
    {
        Audit = 0,
        Standard = 1,
        Hardened = 2
    }

    /// <summary>
    /// EditorPrefs-backed settings for NREA Shield. The CLI path can also be
    /// supplied through the NREA_BIN environment variable, which takes precedence.
    /// </summary>
    public static class NreaSettings
    {
        public const string PackageVersion = "0.1.0";

        private const string CliPathKey = "Nrea.Shield.CliPath";
        private const string ProfileKey = "Nrea.Shield.Profile";
        private const string BuildOutputKey = "Nrea.Shield.BuildOutputFolder";
        private const string ProtectedOutputKey = "Nrea.Shield.ProtectedOutputFolder";
        private const string SignKeyPathKey = "Nrea.Shield.SignKeyPath";
        private const string ScanOnBuildKey = "Nrea.Shield.ScanOnBuild";
        private const string FailOnSeverityKey = "Nrea.Shield.FailOnSeverity";

        public static string EnvironmentCliOverride
        {
            get
            {
                string env = Environment.GetEnvironmentVariable("NREA_BIN");
                return string.IsNullOrEmpty(env) ? string.Empty : env.Trim();
            }
        }

        public static string CliPath
        {
            get
            {
                string env = EnvironmentCliOverride;
                if (env.Length > 0) return env;
                string saved = EditorPrefs.GetString(CliPathKey, string.Empty);
                return string.IsNullOrEmpty(saved) ? "nrea" : saved.Trim();
            }
            set
            {
                EditorPrefs.SetString(CliPathKey, (value ?? string.Empty).Trim());
            }
        }

        public static NreaProfile Profile
        {
            get
            {
                int raw = EditorPrefs.GetInt(ProfileKey, (int)NreaProfile.Standard);
                if (raw < (int)NreaProfile.Audit || raw > (int)NreaProfile.Hardened)
                {
                    return NreaProfile.Standard;
                }
                return (NreaProfile)raw;
            }
            set
            {
                EditorPrefs.SetInt(ProfileKey, (int)value);
            }
        }

        public static string ProfileName
        {
            get { return Profile.ToString().ToLowerInvariant(); }
        }

        public static string BuildOutputFolder
        {
            get { return EditorPrefs.GetString(BuildOutputKey, string.Empty); }
            set { EditorPrefs.SetString(BuildOutputKey, value ?? string.Empty); }
        }

        public static string ProtectedOutputFolder
        {
            get { return EditorPrefs.GetString(ProtectedOutputKey, string.Empty); }
            set { EditorPrefs.SetString(ProtectedOutputKey, value ?? string.Empty); }
        }

        public static string SignKeyPath
        {
            get { return EditorPrefs.GetString(SignKeyPathKey, string.Empty); }
            set { EditorPrefs.SetString(SignKeyPathKey, (value ?? string.Empty).Trim()); }
        }

        public static bool ScanOnBuild
        {
            get { return EditorPrefs.GetBool(ScanOnBuildKey, false); }
            set { EditorPrefs.SetBool(ScanOnBuildKey, value); }
        }

        public static string FailOnSeverity
        {
            get
            {
                string value = EditorPrefs.GetString(FailOnSeverityKey, "high");
                return string.IsNullOrEmpty(value) ? "high" : value.Trim().ToLowerInvariant();
            }
            set
            {
                EditorPrefs.SetString(FailOnSeverityKey, string.IsNullOrEmpty(value) ? "high" : value.Trim().ToLowerInvariant());
            }
        }
    }

    /// <summary>Minimal JSON string escaping for manually built JSON documents.</summary>
    public static class NreaJson
    {
        public static string Escape(string value)
        {
            if (string.IsNullOrEmpty(value)) return string.Empty;
            var sb = new StringBuilder(value.Length + 8);
            foreach (char c in value)
            {
                switch (c)
                {
                    case '\\':
                        sb.Append("\\\\");
                        break;
                    case '"':
                        sb.Append("\\\"");
                        break;
                    case '\b':
                        sb.Append("\\b");
                        break;
                    case '\f':
                        sb.Append("\\f");
                        break;
                    case '\n':
                        sb.Append("\\n");
                        break;
                    case '\r':
                        sb.Append("\\r");
                        break;
                    case '\t':
                        sb.Append("\\t");
                        break;
                    default:
                        if (c < 0x20)
                        {
                            sb.Append("\\u").Append(((int)c).ToString("x4"));
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
            return sb.ToString();
        }
    }

    public sealed class NreaCliResult
    {
        public int ExitCode;
        public bool TimedOut;
        public string StandardOutput = string.Empty;
        public string StandardError = string.Empty;

        public bool Succeeded
        {
            get { return !TimedOut && ExitCode == 0; }
        }
    }

    /// <summary>Runs the external nrea CLI with quoted arguments and captured output.</summary>
    public static class NreaCli
    {
        public static string Quote(string value)
        {
            if (value == null) value = string.Empty;
            var sb = new StringBuilder(value.Length + 2);
            sb.Append('"');
            int backslashes = 0;
            foreach (char c in value)
            {
                if (c == '\\')
                {
                    backslashes++;
                    continue;
                }
                if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                    continue;
                }
                if (backslashes > 0)
                {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
            if (backslashes > 0)
            {
                sb.Append('\\', backslashes * 2);
            }
            sb.Append('"');
            return sb.ToString();
        }

        public static string BuildArguments(params string[] args)
        {
            if (args == null || args.Length == 0) return string.Empty;
            var sb = new StringBuilder();
            for (int i = 0; i < args.Length; i++)
            {
                if (i > 0) sb.Append(' ');
                sb.Append(Quote(args[i]));
            }
            return sb.ToString();
        }

        public static NreaCliResult Run(string cliPath, string arguments, int timeoutMs)
        {
            var result = new NreaCliResult();
            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = cliPath,
                    Arguments = arguments ?? string.Empty,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    WorkingDirectory = Environment.CurrentDirectory
                };

                using (var process = new Process())
                {
                    process.StartInfo = startInfo;
                    var stdout = new StringBuilder();
                    var stderr = new StringBuilder();
                    process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (e.Data != null) stdout.AppendLine(e.Data);
                    };
                    process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e)
                    {
                        if (e.Data != null) stderr.AppendLine(e.Data);
                    };

                    process.Start();
                    process.BeginOutputReadLine();
                    process.BeginErrorReadLine();

                    if (!process.WaitForExit(timeoutMs))
                    {
                        result.TimedOut = true;
                        try { process.Kill(); } catch (Exception) { }
                        try { process.WaitForExit(5000); } catch (Exception) { }
                    }
                    else
                    {
                        process.WaitForExit();
                        result.ExitCode = process.ExitCode;
                    }

                    result.StandardOutput = stdout.ToString();
                    result.StandardError = stderr.ToString();
                }
            }
            catch (Exception ex)
            {
                result.ExitCode = -1;
                result.StandardError = ex.Message;
            }
            return result;
        }
    }
}
