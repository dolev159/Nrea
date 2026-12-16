using System;
using System.Globalization;
using System.IO;
using System.Text;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEngine;

namespace Nrea.Editor
{
    /// <summary>
    /// Post-build hook that writes Nrea build metadata JSON next to the build output
    /// and, when enabled in NreaSettings, runs "nrea scan" on the build folder.
    /// </summary>
    public sealed class NreaBuildHook : IPostprocessBuildWithReport
    {
        public const string MetadataFileName = "nrea-build-metadata.json";
        public const string DefaultReportFileName = "nrea-report.json";
        private const int CliTimeoutMs = 300000;

        public int callbackOrder
        {
            get { return 1000; }
        }

        public void OnPostprocessBuild(BuildReport report)
        {
            if (report == null) return;

            BuildSummary summary = report.summary;
            if (summary.result != BuildResult.Succeeded) return;

            string outputPath = summary.outputPath ?? string.Empty;
            if (outputPath.Length == 0) return;

            string buildFolder = ResolveBuildFolder(outputPath);
            if (string.IsNullOrEmpty(buildFolder)) return;

            string metadataPath = Path.Combine(buildFolder, MetadataFileName);
            try
            {
                Directory.CreateDirectory(buildFolder);
                File.WriteAllText(metadataPath, BuildMetadataJson(report, buildFolder), new UTF8Encoding(false));
                Debug.Log("[NREA Shield] Build metadata written to " + metadataPath);
            }
            catch (Exception ex)
            {
                Debug.LogError("[NREA Shield] Failed to write build metadata: " + ex.Message);
            }

            if (!NreaSettings.ScanOnBuild) return;

            string reportPath = Path.Combine(buildFolder, DefaultReportFileName);
            string arguments = NreaCli.BuildArguments(
                "scan",
                buildFolder,
                "--profile",
                NreaSettings.ProfileName,
                "--json",
                reportPath,
                "--fail-on",
                NreaSettings.FailOnSeverity);

            NreaCliResult result = NreaCli.Run(NreaSettings.CliPath, arguments, CliTimeoutMs);
            if (result.Succeeded)
            {
                Debug.Log("[NREA Shield] nrea scan passed. Report: " + reportPath);
            }
            else
            {
                Debug.LogWarning(
                    "[NREA Shield] nrea scan failed (exit code " + result.ExitCode + ").\n" +
                    result.StandardError + result.StandardOutput);
            }
        }

        private static string ResolveBuildFolder(string outputPath)
        {
            string fullPath = Path.GetFullPath(outputPath);
            if (Directory.Exists(fullPath))
            {
                // Folder-style outputs (for example WebGL) keep metadata inside the folder;
                // macOS .app bundles keep metadata next to the bundle.
                if (fullPath.EndsWith(".app", StringComparison.OrdinalIgnoreCase))
                {
                    return Path.GetDirectoryName(fullPath) ?? fullPath;
                }
                return fullPath;
            }
            string parent = Path.GetDirectoryName(fullPath);
            return string.IsNullOrEmpty(parent) ? fullPath : parent;
        }

        private static string BuildMetadataJson(BuildReport report, string buildFolder)
        {
            BuildSummary summary = report.summary;
            BuildTarget platform = summary.platform;
            bool development = (summary.options & BuildOptions.Development) != 0;

            string scriptingBackend = "Unknown";
            try
            {
                BuildTargetGroup group = BuildPipeline.GetBuildTargetGroup(platform);
                NamedBuildTarget namedTarget = NamedBuildTarget.FromBuildTargetGroup(group);
                ScriptingImplementation backend = PlayerSettings.GetScriptingBackend(namedTarget);
                scriptingBackend = backend.ToString();
            }
            catch (Exception ex)
            {
                Debug.LogWarning("[NREA Shield] Could not read scripting backend: " + ex.Message);
            }

            // On some Unity versions (observed on 6000.7.0f1) the report passed to
            // IPostprocessBuildWithReport still has summary.totalSize == 0; fall back
            // to measuring the files written into the build folder.
            ulong totalSizeBytes = summary.totalSize;
            if (totalSizeBytes == 0)
            {
                totalSizeBytes = MeasureFolderBytes(buildFolder);
            }

            var optionFlags = new StringBuilder();
            optionFlags.Append('[');
            bool firstFlag = true;
            foreach (string part in summary.options.ToString().Split(','))
            {
                string flag = part.Trim();
                if (flag.Length == 0 || string.Equals(flag, "None", StringComparison.OrdinalIgnoreCase)) continue;
                if (!firstFlag) optionFlags.Append(", ");
                optionFlags.Append('"').Append(NreaJson.Escape(flag)).Append('"');
                firstFlag = false;
            }
            optionFlags.Append(']');

            var sb = new StringBuilder();
            sb.Append("{\n");
            sb.Append("  \"schema\": \"nrea.unity.build.v1\",\n");
            sb.Append("  \"generatedAtUtc\": \"").Append(NreaJson.Escape(DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture))).Append("\",\n");
            sb.Append("  \"nreaPackageVersion\": \"").Append(NreaJson.Escape(NreaSettings.PackageVersion)).Append("\",\n");
            sb.Append("  \"unityVersion\": \"").Append(NreaJson.Escape(Application.unityVersion)).Append("\",\n");
            sb.Append("  \"targetPlatform\": \"").Append(NreaJson.Escape(platform.ToString())).Append("\",\n");
            sb.Append("  \"buildOptions\": ").Append(optionFlags).Append(",\n");
            sb.Append("  \"development\": ").Append(development ? "true" : "false").Append(",\n");
            sb.Append("  \"scriptingBackend\": \"").Append(NreaJson.Escape(scriptingBackend)).Append("\",\n");
            sb.Append("  \"outputPath\": \"").Append(NreaJson.Escape(summary.outputPath ?? string.Empty)).Append("\",\n");
            sb.Append("  \"buildFolder\": \"").Append(NreaJson.Escape(buildFolder)).Append("\",\n");
            sb.Append("  \"totalSizeBytes\": ").Append(totalSizeBytes.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"totalTimeSeconds\": ").Append(summary.totalTime.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"totalErrors\": ").Append(summary.totalErrors.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"totalWarnings\": ").Append(summary.totalWarnings.ToString(CultureInfo.InvariantCulture)).Append("\n");
            sb.Append("}\n");
            return sb.ToString();
        }

        private static ulong MeasureFolderBytes(string folder)
        {
            ulong total = 0;
            try
            {
                if (!Directory.Exists(folder)) return 0;
                foreach (string file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        total += (ulong)new FileInfo(file).Length;
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }
            }
            catch (Exception ex)
            {
                Debug.LogWarning("[NREA Shield] Could not measure build folder size: " + ex.Message);
            }
            return total;
        }
    }
}
