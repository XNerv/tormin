# Build toolchain

The build system uses CMake presets as the canonical profile definitions.
All generated files stay below `build/`.

## Profiles

- `windows-x64-msvc-debug`: MSVC x64 Debug with Ninja.
- `windows-x64-msvc-audit`: MSVC x64 Debug with strict diagnostics.
- `windows-x64-msvc-vs2022-debug`: MSVC x64 Debug with the Visual Studio 2022 generator.

Each profile uses `build/<profile>/projects/<generator>` for its CMake binary
directory and `build/<profile>/artifact/<generator>` for installed artifacts.

## Windows commands

Run these commands from the repository root in a Visual Studio Developer
Command Prompt, or use the supplied scripts which configure the environment.

```bat
scripts\build.cmd
scripts\build_audit.cmd
```

The equivalent preset commands are:

```bat
cmake --preset windows-x64-msvc-debug
cmake --build --preset windows-x64-msvc-debug
ctest --test-dir build/windows-x64-msvc-debug/projects/ninja -L unit --output-on-failure
ctest --test-dir build/windows-x64-msvc-debug/projects/ninja -L integ --output-on-failure
ctest --test-dir build/windows-x64-msvc-debug/projects/ninja -R ^api_proof$ --output-on-failure
cmake --install build/windows-x64-msvc-debug/projects/ninja --config Debug
```

To generate a Visual Studio solution:

```bat
cmake --preset windows-x64-msvc-vs2022-debug
cmake --build --preset windows-x64-msvc-vs2022-debug
```

The generated solution is:

```text
build/windows-x64-msvc-vs2022-debug/projects/vs2022/tormin.sln
```

## API proof

The API proof is a CMake target registered with the `api` label. It can be run
through CTest or through the compatibility wrapper:

```powershell
scripts\api_proof.ps1 -BuildDir build\windows-x64-msvc-debug\projects\ninja
```

## Live tests

Live tests require an explicit profile configured with `TORMIN_LIVE=ON` and
network access. They are never enabled by the default development profile.

```powershell
scripts\run_live.ps1 -Scenario live -BuildDir <live-build-directory>
```

## Portability status

Windows Ninja and Visual Studio profiles are validated. POSIX transport,
clock, store, and reference backends are implemented, with a test-only
compatibility layer for mocknet and live-test sources. POSIX core, CLI,
OpenSSL backends, API proof, pure/crypto tests, channel/TLS, mocknet
integration, and onion scenarios pass in Ubuntu WSL. Live binaries also link,
but live network scenarios remain opt-in and were not executed.
