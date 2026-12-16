using System;
using System.IO;
using Nrea.Demo;
using Nrea.Editor;
using UnityEditor;
using UnityEditor.Build.Reporting;
using UnityEditor.SceneManagement;
using UnityEngine;
using UnityEngine.SceneManagement;

namespace Nrea.DemoEditor
{
    /// <summary>
    /// Batchmode entry point for the NREA Unity demo fixture:
    ///   Unity.exe -batchmode -nographics -quit -projectPath fixtures/unity-demo \
    ///     -executeMethod Nrea.DemoEditor.NreaDemoBuild.BuildWindows64 \
    ///     -logFile build.log
    /// Environment variables:
    ///   NREA_UNITY_OUTPUT            output player path (default Builds/Windows64/NreaUnityDemo.exe)
    ///   NREA_UNITY_SCAN_ON_BUILD     "1" enables NreaBuildHook's post-build scan
    /// </summary>
    public static class NreaDemoBuild
    {
        private const string ScenePath = "Assets/Scenes/Demo.unity";

        public static void BuildWindows64()
        {
            string output = Environment.GetEnvironmentVariable("NREA_UNITY_OUTPUT");
            if (string.IsNullOrEmpty(output))
            {
                output = Path.Combine("Builds", "Windows64", "NreaUnityDemo.exe");
            }
            output = Path.GetFullPath(output);
            Directory.CreateDirectory(Path.GetDirectoryName(output));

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
