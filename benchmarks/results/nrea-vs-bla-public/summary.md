# NREA vs BLA on public builds (MEASURED)

Unlabelled public builds. A finding is counted when the tool reports it. NREA-only rows are exposure findings whose path BLA did not report on the same tree. NREA-INT-001 (missing NREA manifest) is excluded because BLA does not check NREA manifests. BLA lint walk-truncation warnings are excluded from the BLA finding count.

| Artifact | Kind | NREA findings | BLA findings | NREA-only |
|---|---|---|---|---|
| sharkdp/bat v0.27.0 linux x86_64 release | native | 0 | 0 | 0 |
| agalwood/Motrix 2.7.1 linux amd64 deb | electron | 7 | 0 | 7 |
| godotengine/godot-demo-projects 4.7 dodge-the-creeps PCK (text scripts) | godot | 4 | 0 | 4 |
| PQMarine/UnderworldRevisited 0.32.0 linux64 player | unity | 141 | 0 | 141 |
| bokuweb/rust-wasm-game-of-life web release subset | wasm | 0 | 1 | 0 |

## Findings NREA reported that BLA did not

### sharkdp/bat v0.27.0 linux x86_64 release
None in the first 40 recorded rows.

### agalwood/Motrix 2.7.1 linux amd64 deb
- `NREA-NATIVE-002` `opt/Motrix/libffmpeg.so` — Embedded debug file reference in ELF binary
- `NREA-NATIVE-002` `opt/Motrix/libvk_swiftshader.so` — Embedded debug file reference in ELF binary
- `NREA-NATIVE-001` `opt/Motrix/libvulkan.so.1` — Debug sections present in ELF binary
- `NREA-NATIVE-004` `opt/Motrix/libvulkan.so.1` — ELF symbol table present (unstripped symbols)
- `NREA-NATIVE-007` `opt/Motrix/libffmpeg.so` — ELF dynamic symbol table exposes defined exported symbol names
- `NREA-NATIVE-007` `opt/Motrix/libvk_swiftshader.so` — ELF dynamic symbol table exposes defined exported symbol names
- `NREA-NATIVE-007` `opt/Motrix/libvulkan.so.1` — ELF dynamic symbol table exposes defined exported symbol names

### godotengine/godot-demo-projects 4.7 dodge-the-creeps PCK (text scripts)
- `NREA-PCK-001` `dodge.pck!hud.gd` — Godot source script shipped inside PCK archive
- `NREA-PCK-001` `dodge.pck!main.gd` — Godot source script shipped inside PCK archive
- `NREA-PCK-001` `dodge.pck!mob.gd` — Godot source script shipped inside PCK archive
- `NREA-PCK-001` `dodge.pck!player.gd` — Godot source script shipped inside PCK archive

### PQMarine/UnderworldRevisited 0.32.0 linux64 player
- `NREA-NATIVE-002` `UR_Data/Managed/Assembly-CSharp.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/MeltySynth.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Mono.Security.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/System.Collections.Immutable.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/System.Reflection.Metadata.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/System.Runtime.CompilerServices.Unsafe.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/System.ServiceModel.Internals.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/UWDataImport.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.AI.Navigation.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Burst.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Collections.LowLevel.ILSupport.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Collections.Tests.CoreCLR.InternalJobNestedPrivate.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Collections.Tests.CoreCLR.PrivateJobNested.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Collections.Tests.CoreCLR.ProtectedJobNested.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Collections.Tests.CoreCLR.PublicJobPrivateGeneric.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Collections.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.InputSystem.ForUI.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.InputSystem.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.InternalAPIEngineBridge.004.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.InternalAPIEngineBridge.ObjectDispatcher.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.InternalAPIEngineBridge.RenderPipelines.Core.Runtime.Shared.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.PathTracing.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Profiling.Core.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipeline.Universal.ShaderLibrary.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.Core.Runtime.Shared.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.Core.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.Core.ShaderLibrary.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.GPUDriven.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.ShaderGraph.ShaderGraphLibrary.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.Universal.2D.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.Universal.Config.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.Universal.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.RenderPipelines.Universal.Shaders.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Scripting.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.SurfaceCache.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.TextMeshPro.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.Timeline.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/Unity.UnifiedRayTracing.Runtime.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/UnityEngine.AIModule.dll` — Embedded debug file path in PE binary
- `NREA-NATIVE-002` `UR_Data/Managed/UnityEngine.AccessibilityModule.dll` — Embedded debug file path in PE binary

### bokuweb/rust-wasm-game-of-life web release subset
None in the first 40 recorded rows.

