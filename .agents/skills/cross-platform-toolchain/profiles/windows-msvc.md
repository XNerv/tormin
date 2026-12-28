# Windows MSVC profile

This profile describes a Ninja/MSVC CMake workflow. It does not install MSVC,
a compiler, or any other compiler. A missing `cl` is a blocking prerequisite.
The caller supplies `source_dir` and `build_dir`; no repository path, library
name, CMake target, or build configuration is embedded here.

```json
{
  "name": "windows-msvc",
  "platform": "windows",
  "prerequisites": [
    {"tool": "cmake", "required": true},
    {"tool": "ninja", "required": true},
    {"tool": "ctest", "required": true},
    {"tool": "clang-format", "required": false},
    {"tool": "clang-tidy", "required": false},
    {"tool": "doxygen", "required": false},
    {"tool": "cl", "required": true, "compiler": true}
  ],
  "commands": [
    {
      "name": "configure",
      "argv": ["{cmake}", "-S", "{source_dir}", "-B", "{build_dir}", "-G", "Ninja"],
      "cwd": "{project_root}",
      "required": true
    },
    {
      "name": "build",
      "argv": ["{cmake}", "--build", "{build_dir}"],
      "cwd": "{project_root}",
      "required": true
    },
    {
      "name": "test",
      "argv": ["{ctest}", "--test-dir", "{build_dir}", "--output-on-failure"],
      "cwd": "{project_root}",
      "required": true
    }
  ],
  "artifacts": [
    {"name": "build-tree", "path": "{build_dir}", "required": true}
  ],
  "expected_tests": [
    {"name": "CTest suite", "command": "test", "expected_returncode": 0}
  ]
}
```

Override `commands`, `artifacts`, or `tests` in the input JSON when a project
needs a different workflow. Every command remains an argv array and is run
with `shell=False`.

See the [skill guide](../README.md) and [common tools](../references/common-tools.md).
