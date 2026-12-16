using System;
using System.Globalization;
using System.IO;
using System.Text;
using Nrea.Demo;
using Nrea.Editor;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEditor.SceneManagement;
using UnityEngine;
using UnityEngine.SceneManagement;

namespace Nrea.DemoEditor
{
    /// <summary>
    /// Batchmode entry points for the NREA Unity demo fixture:
    ///   Unity.exe -batchmode -nographics -quit -projectPath fixtures/unity-demo \
    ///     -executeMethod Nrea.DemoEditor.NreaDemoBuild.BuildWindows64 \
    ///     -logFile build.log
    ///   Unity.exe -batchmode -nographics -quit -projectPath fixtures/unity-demo \
    ///     -executeMethod Nrea.DemoEditor.NreaDemoBuild.BuildWindows64Hardened \
    ///     -logFile build.log
    /// Environment variables:
    ///   NREA_UNITY_OUTPUT            output player path
    ///                                baseline default: Builds/Windows64/NreaUnityDemo.exe
    ///                                hardened default: Builds/Windows64-Hardened/NreaUnityDemo.exe
    ///   NREA_UNITY_SCAN_ON_BUILD     "1" enables NreaBuildHook's post-build scan
    /// </summary>
    public static class NreaDemoBuild
    {
        private const string ScenePath = "Assets/Scenes/Demo.unity";
        private const string HardenedMetadataFileName = "nrea-hardened-build-metadata.json";

        public static void BuildWindows64()
        {
            string output = ResolveOutput(
                "NREA_UNITY_OUTPUT",
                Path.Combine("Builds", "Windows64", "NreaUnityDemo.exe"));
            BuildPlayer(output);
        }

        public static void BuildWindows64Hardened()
        {
            string output = ResolveOutput(
                "NREA_UNITY_OUTPUT",
                Path.Combine("Builds", "Windows64-Hardened", "NreaUnityDemo.exe"));

            NamedBuildTarget namedTarget = NamedBuildTarget.Standalone;
            bool il2cppModuleInstalled = IsIl2CppModuleInstalled();
            ScriptingImplementation backend = il2cppModuleInstalled
                ? ScriptingImplementation.IL2CPP
                : ScriptingImplementation.Mono2x;

            // Apply documented Unity player build hardening settings before BuildPlayer.
            PlayerSettings.SetScriptingBackend(namedTarget, backend);
            if (il2cppModuleInstalled)
            {
                PlayerSettings.SetIl2CppCompilerConfiguration(namedTarget, Il2CppCompilerConfiguration.Release);
            }
            PlayerSettings.SetManagedStrippingLevel(namedTarget, ManagedStrippingLevel.High);
            PlayerSettings.stripEngineCode = true;

            BuildReport report = BuildPlayer(output);
            WriteHardenedMetadata(report, output, il2cppModuleInstalled);
        }

        /// <summary>
        /// Explicit IL2CPP hardened build entry point. Fails honestly (exit code 2)
        /// when the Windows Standalone IL2CPP player variation is not installed.
        /// </summary>
        public static void BuildWindows64Il2Cpp()
        {
            string output = ResolveOutput(
                "NREA_UNITY_OUTPUT",
                Path.Combine("Builds", "Windows64-Il2Cpp", "NreaUnityDemo.exe"));

            NamedBuildTarget namedTarget = NamedBuildTarget.Standalone;
            if (!IsIl2CppModuleInstalled())
            {
                string message =
                    "BuildWindows64Il2Cpp requested but no *il2cpp* variation was found under " +
                    "PlaybackEngines/windowsstandalonesupport/Variations for Unity " + Application.unityVersion + ".";
                Debug.LogError("[NreaDemo] " + message);
                EditorApplication.Exit(2);
                throw new Exception(message);
            }

            // Documented Unity player build hardening settings for IL2CPP.
            PlayerSettings.SetScriptingBackend(namedTarget, ScriptingImplementation.IL2CPP);
            PlayerSettings.SetIl2CppCompilerConfiguration(namedTarget, Il2CppCompilerConfiguration.Release);
            PlayerSettings.SetManagedStrippingLevel(namedTarget, ManagedStrippingLevel.High);
            PlayerSettings.stripEngineCode = true;

            BuildReport report = BuildPlayer(output);
            WriteHardenedMetadata(report, output, true);
        }

        private static string ResolveOutput(string envName, string defaultRelative)
        {
            string output = Environment.GetEnvironmentVariable(envName);
            if (string.IsNullOrEmpty(output))
            {
                output = defaultRelative;
            }
            output = Path.GetFullPath(output);
            Directory.CreateDirectory(Path.GetDirectoryName(output));
            return output;
        }

        private static BuildReport BuildPlayer(string output)
        {
            EnsureScene();

            NreaSettings.ScanOnBuild =
                string.Equals(Environment.GetEnvironmentVariable("NREA_UNITY_SCAN_ON_BUILD"), "1", StringComparison.Ordinal);

            var options = new BuildPlayerOptions
            {
                scenes = new[] { ScenePath },
                locationPathName = output,
                target = BuildTarget.StandaloneWindows64,
                options = BuildOptions.None
            };

            BuildReport report = BuildPipeline.BuildPlayer(options);
            BuildSummary summary = report.summary;
            Debug.Log("[NreaDemo] Build result: " + summary.result
                + " errors=" + summary.totalErrors
                + " warnings=" + summary.totalWarnings
                + " size=" + summary.totalSize
                + " time=" + summary.totalTime
                + " output=" + output);

            if (summary.result != BuildResult.Succeeded)
            {
                Debug.LogError("[NreaDemo] Build failed: " + summary.result);
                EditorApplication.Exit(1);
                throw new Exception("NreaDemo build failed: " + summary.result);
            }
            return report;
        }

        private static bool IsIl2CppModuleInstalled()
        {
            try
            {
                string variations = Path.Combine(
                    EditorApplication.applicationContentsPath,
                    "PlaybackEngines",
                    "windowsstandalonesupport",
                    "Variations");
                if (!Directory.Exists(variations))
                {
                    return false;
                }
                foreach (string directory in Directory.GetDirectories(variations))
                {
                    string name = Path.GetFileName(directory);
                    if (name.IndexOf("il2cpp", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                Debug.LogWarning("[NreaDemo] Could not probe IL2CPP module: " + ex.Message);
            }
            return false;
        }

        private static void WriteHardenedMetadata(BuildReport report, string output, bool il2cppModuleInstalled)
        {
            BuildSummary summary = report.summary;
            string fullOutput = Path.GetFullPath(output);
            string buildFolder = Path.GetDirectoryName(fullOutput) ?? fullOutput;
            NamedBuildTarget namedTarget = NamedBuildTarget.Standalone;

            ScriptingImplementation actualBackend = PlayerSettings.GetScriptingBackend(namedTarget);
            ManagedStrippingLevel actualStripping = PlayerSettings.GetManagedStrippingLevel(namedTarget);
            bool actualStripEngineCode = PlayerSettings.stripEngineCode;
            bool development = (summary.options & BuildOptions.Development) != 0;
            string il2cppCompilerConfiguration = actualBackend == ScriptingImplementation.IL2CPP
                ? PlayerSettings.GetIl2CppCompilerConfiguration(namedTarget).ToString()
                : "NotApplicable";

            int runtimeFiles;
            ulong runtimeBytes;
            int folderFiles;
            ulong folderBytes;
            MeasureSizes(buildFolder, out runtimeFiles, out runtimeBytes, out folderFiles, out folderBytes);

            var sb = new StringBuilder();
            sb.Append("{\n");
            sb.Append("  \"schema\": \"nrea.unity.hardened-build.v1\",\n");
            sb.Append("  \"generatedAtUtc\": \"").Append(NreaJson.Escape(DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture))).Append("\",\n");
            sb.Append("  \"unityVersion\": \"").Append(NreaJson.Escape(Application.unityVersion)).Append("\",\n");
            sb.Append("  \"targetPlatform\": \"").Append(NreaJson.Escape(summary.platform.ToString())).Append("\",\n");
            sb.Append("  \"namedBuildTarget\": \"Standalone\",\n");
            sb.Append("  \"buildResult\": \"").Append(NreaJson.Escape(summary.result.ToString())).Append("\",\n");
            sb.Append("  \"buildOptions\": ").Append(BuildOptionsJson(summary.options)).Append(",\n");
            sb.Append("  \"development\": ").Append(development ? "true" : "false").Append(",\n");
            sb.Append("  \"scriptingBackend\": \"").Append(NreaJson.Escape(actualBackend.ToString())).Append("\",\n");
            sb.Append("  \"il2cppModuleDetected\": ").Append(il2cppModuleInstalled ? "true" : "false").Append(",\n");
            sb.Append("  \"il2cppCompilerConfiguration\": \"").Append(NreaJson.Escape(il2cppCompilerConfiguration)).Append("\",\n");
            sb.Append("  \"il2cppNote\": \"").Append(NreaJson.Escape(il2cppModuleInstalled
                ? "IL2CPP player variation detected; scripting backend set to IL2CPP with Release compiler configuration."
                : "No *il2cpp* variation under PlaybackEngines/windowsstandalonesupport/Variations; kept Mono2x honestly (IL2CPP not available).")).Append("\",\n");
            sb.Append("  \"managedStrippingLevel\": \"").Append(NreaJson.Escape(actualStripping.ToString())).Append("\",\n");
            sb.Append("  \"requestedManagedStrippingLevel\": \"High\",\n");
            sb.Append("  \"stripEngineCode\": ").Append(actualStripEngineCode ? "true" : "false").Append(",\n");
            sb.Append("  \"requestedStripEngineCode\": true,\n");
            sb.Append("  \"outputPath\": \"").Append(NreaJson.Escape(summary.outputPath ?? fullOutput)).Append("\",\n");
            sb.Append("  \"buildFolder\": \"").Append(NreaJson.Escape(buildFolder)).Append("\",\n");
            sb.Append("  \"summaryTotalSizeBytes\": ").Append(summary.totalSize.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"summaryTotalTimeSeconds\": ").Append(summary.totalTime.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"totalErrors\": ").Append(summary.totalErrors.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"totalWarnings\": ").Append(summary.totalWarnings.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"runtimeFiles\": ").Append(runtimeFiles.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"runtimeBytes\": ").Append(runtimeBytes.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"buildFolderFilesBeforeMetadata\": ").Append(folderFiles.ToString(CultureInfo.InvariantCulture)).Append(",\n");
            sb.Append("  \"buildFolderBytesBeforeMetadata\": ").Append(folderBytes.ToString(CultureInfo.InvariantCulture)).Append("\n");
            sb.Append("}\n");

            string metadataPath = Path.Combine(buildFolder, HardenedMetadataFileName);
            try
            {
                File.WriteAllText(metadataPath, sb.ToString(), new UTF8Encoding(false));
                Debug.Log("[NreaDemo] Hardened build metadata written to " + metadataPath);
            }
            catch (Exception ex)
            {
                Debug.LogError("[NreaDemo] Failed to write hardened build metadata: " + ex.Message);
                throw;
            }
        }

        private static void MeasureSizes(
            string folder,
            out int runtimeFiles,
            out ulong runtimeBytes,
            out int folderFiles,
            out ulong folderBytes)
        {
            runtimeFiles = 0;
            runtimeBytes = 0;
            folderFiles = 0;
            folderBytes = 0;
            if (!Directory.Exists(folder))
            {
                return;
            }
            foreach (string file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
            {
                try
                {
                    ulong size = (ulong)new FileInfo(file).Length;
                    folderFiles++;
                    folderBytes += size;
                    string relative = file.Substring(folder.Length).TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                    bool rootNreaMetadata = relative.IndexOf(Path.DirectorySeparatorChar) < 0
                        && relative.IndexOf(Path.AltDirectorySeparatorChar) < 0
                        && relative.StartsWith("nrea-", StringComparison.Ordinal);
                    if (!rootNreaMetadata)
                    {
                        runtimeFiles++;
                        runtimeBytes += size;
                    }
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }

        private static string BuildOptionsJson(BuildOptions options)
        {
            var sb = new StringBuilder();
            sb.Append('[');
            bool first = true;
            foreach (string part in options.ToString().Split(','))
            {
                string flag = part.Trim();
                if (flag.Length == 0 || string.Equals(flag, "None", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                if (!first)
                {
                    sb.Append(", ");
                }
                sb.Append('"').Append(NreaJson.Escape(flag)).Append('"');
                first = false;
            }
            sb.Append(']');
            return sb.ToString();
        }

        private static void EnsureScene()
        {
            string sceneDir = Path.GetDirectoryName(ScenePath);
            if (!Directory.Exists(sceneDir))
            {
                Directory.CreateDirectory(sceneDir);
                AssetDatabase.Refresh();
            }

            Scene scene = EditorSceneManager.NewScene(NewSceneSetup.EmptyScene, NewSceneMode.Single);
            var go = new GameObject("NreaDemo");
            go.AddComponent<DemoRuntime>();
            EditorSceneManager.SaveScene(scene, ScenePath);
            AssetDatabase.Refresh();
        }
    }
}
