#!/usr/bin/env python3
"""Verify toolchain tools without installing or changing anything.

The module also contains the small amount of shared code used by the other
scripts.  It intentionally uses only the Python standard library.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Importing a sibling module must not leave __pycache__ directories behind.
sys.dont_write_bytecode = True

SKILL_DIR = Path(__file__).resolve().parent
PROFILE_DIR = SKILL_DIR.parent / "profiles"
BASE_TOOLS = ("cmake", "ninja", "clang-format", "clang-tidy", "doxygen")
EXTRA_TOOLS = ("ctest", "gcc", "g++", "clang", "clang++", "cl")
PROFILE_NAMES = ("windows-msvc", "linux-gcc", "linux-clang", "macos-clang")
COMPILER_TOOLS = frozenset(("gcc", "g++", "clang", "clang++", "cl"))
INSTALLABLE_TOOLS = frozenset(BASE_TOOLS + ("ctest",))
KNOWN_TOOLS = frozenset(BASE_TOOLS + EXTRA_TOOLS)

_EXECUTABLES = {
    "cmake": ("cmake", "cmake.exe", "cmake.cmd"),
    "ctest": ("ctest", "ctest.exe", "ctest.cmd"),
    "ninja": ("ninja", "ninja.exe", "ninja.cmd"),
    "clang-format": ("clang-format", "clang-format.exe", "clang-format.cmd"),
    "clang-tidy": ("clang-tidy", "clang-tidy.exe", "clang-tidy.cmd"),
    "doxygen": ("doxygen", "doxygen.exe", "doxygen.cmd"),
    "gcc": ("gcc", "gcc.exe", "gcc.cmd"),
    "g++": ("g++", "g++.exe", "g++.cmd"),
    "clang": ("clang", "clang.exe", "clang.cmd"),
    "clang++": ("clang++", "clang++.exe", "clang++.cmd"),
    "cl": ("cl", "cl.exe", "cl.cmd"),
}


class ToolError(Exception):
    """A safe, user-actionable validation or execution error."""


def executable_names(tool: str) -> Tuple[str, ...]:
    return _EXECUTABLES.get(tool, (tool, tool + ".exe", tool + ".cmd"))


def validate_root(value: Any) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ToolError("project_root must be a non-empty path")
    try:
        root = Path(value).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ToolError("project_root does not exist or cannot be resolved: %s" % exc)
    if not root.is_dir():
        raise ToolError("project_root must name a directory")
    return root


def confined_path(root: Path, value: Any, label: str = "path") -> Path:
    """Resolve a path and require the resolved result to remain below root."""
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ToolError("%s must be a non-empty path string" % label)
    raw = Path(value).expanduser()
    try:
        candidate = raw.resolve(strict=False) if raw.is_absolute() else (root / raw).resolve(strict=False)
        candidate.relative_to(root)
    except (ValueError, OSError, RuntimeError):
        raise ToolError("%s escapes project_root: %s" % (label, value))
    return candidate


def tools_dir(root: Path) -> Path:
    """Return the only directory that the installer is allowed to write."""
    raw = root / ".tools"
    if raw.is_symlink():
        raise ToolError(".tools must not be a symbolic link")
    path = confined_path(root, ".tools", ".tools")
    if path.exists() and not path.is_dir():
        raise ToolError(".tools exists but is not a directory")
    return path


def load_profile(name: str) -> Dict[str, Any]:
    if name not in PROFILE_NAMES:
        raise ToolError("unknown profile: %s" % name)
    path = PROFILE_DIR / (name + ".md")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ToolError("cannot read profile %s: %s" % (name, exc))
    blocks = re.findall(r"```json[ \t]*\r?\n(.*?)```", text, re.DOTALL)
    if len(blocks) != 1:
        raise ToolError("profile %s must contain exactly one JSON code block" % name)
    try:
        profile = json.loads(blocks[0])
    except json.JSONDecodeError as exc:
        raise ToolError("profile %s contains invalid JSON: %s" % (name, exc))
    for key in ("prerequisites", "commands", "artifacts", "expected_tests"):
        if key not in profile:
            raise ToolError("profile %s lacks %s" % (name, key))
    return profile


def validate_constraints(value: Any) -> Dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ToolError("tool_versions must be an object")
    result: Dict[str, str] = {}
    for tool, constraint in value.items():
        if tool not in KNOWN_TOOLS:
            raise ToolError("unknown tool in tool_versions: %s" % tool)
        if not isinstance(constraint, str):
            raise ToolError("version constraint for %s must be a string" % tool)
        result[tool] = constraint
    return result


def _numeric_version(value: str) -> Tuple[int, ...]:
    match = re.search(r"\d+(?:\.\d+)*", value)
    if not match:
        raise ToolError("cannot parse version: %s" % value)
    return tuple(int(part) for part in match.group(0).split("."))


def _compare_versions(left: Tuple[int, ...], right: Tuple[int, ...]) -> int:
    size = max(len(left), len(right))
    left += (0,) * (size - len(left))
    right += (0,) * (size - len(right))
    return (left > right) - (left < right)


def version_satisfies(actual: str, constraint: str) -> bool:
    """Evaluate exact, wildcard, and comma-separated comparison constraints.

    Examples: ``3.28.3``, ``3.x``, ``>=3.20,<4``, and ``!=3.28.0``.
    Numeric components are compared; a trailing prerelease/build suffix is
    ignored for ordering and reported separately in the JSON report.
    """
    if not isinstance(constraint, str):
        raise ToolError("version constraint must be a string")
    constraint = constraint.strip()
    if constraint in ("", "*"):
        return True
    actual_version = _numeric_version(actual)
    for raw_part in constraint.split(","):
        part = raw_part.strip()
        if not part:
            raise ToolError("empty version constraint component")
        wildcard = re.fullmatch(r"(\d+(?:\.\d+)*)\.(?:x|\*)", part, re.IGNORECASE)
        if wildcard:
            wanted = _numeric_version(wildcard.group(1))
            if len(actual_version) < len(wanted) or actual_version[: len(wanted)] != wanted:
                return False
            continue
        match = re.fullmatch(
            r"(>=|<=|==|!=|>|<|=)?\s*v?(\d+(?:\.\d+)*)(?:[-+][0-9A-Za-z.-]+)?",
            part,
        )
        if not match:
            raise ToolError("unsupported version constraint: %s" % part)
        operator = match.group(1) or "=="
        wanted_version = _numeric_version(match.group(2))
        comparison = _compare_versions(actual_version, wanted_version)
        accepted = {
            ">=": comparison >= 0,
            "<=": comparison <= 0,
            ">": comparison > 0,
            "<": comparison < 0,
            "=": comparison == 0,
            "==": comparison == 0,
            "!=": comparison != 0,
        }[operator]
        if not accepted:
            return False
    return True


def detect_version(executable: Path, tool: str) -> Optional[str]:
    command = [str(executable)] if tool == "cl" else [str(executable), "--version"]
    try:
        completed = subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    output = (completed.stdout or "") + "\n" + (completed.stderr or "")
    match = re.search(r"(?<!\d)(\d+\.\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?)(?!\d)", output)
    return match.group(1) if match else None


def _is_executable(path: Path) -> bool:
    if not path.is_file():
        return False
    return os.name == "nt" or os.access(str(path), os.X_OK)


def _local_manifest(root: Path) -> Dict[str, str]:
    directory = tools_dir(root)
    path = directory / "tool-paths.json"
    if not path.exists():
        return {}
    if path.is_symlink() or not path.is_file():
        raise ToolError(".tools/tool-paths.json must be a regular file")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolError("cannot read .tools/tool-paths.json: %s" % exc)
    if not isinstance(data, dict):
        raise ToolError(".tools/tool-paths.json must contain an object")
    result: Dict[str, str] = {}
    directory = directory.resolve()
    for tool, relative in data.items():
        if not isinstance(tool, str) or not isinstance(relative, str) or Path(relative).is_absolute():
            raise ToolError("invalid entry in .tools/tool-paths.json")
        candidate = (directory / relative).resolve(strict=False)
        try:
            candidate.relative_to(directory)
        except ValueError:
            raise ToolError("local tool path escapes .tools: %s" % relative)
        result[tool] = relative
    return result


def find_local_tool(root: Path, tool: str) -> Optional[Path]:
    manifest = _local_manifest(root)
    directory = tools_dir(root).resolve()
    if tool in manifest:
        candidate = (directory / manifest[tool]).resolve(strict=False)
        try:
            candidate.relative_to(directory)
        except ValueError:
            raise ToolError("local tool path escapes .tools: %s" % tool)
        if not _is_executable(candidate):
            raise ToolError("local tool %s is missing or not executable" % tool)
        return candidate
    bin_dir = directory / "bin"
    if bin_dir.is_symlink():
        raise ToolError(".tools/bin must not be a symbolic link")
    for name in executable_names(tool):
        candidate = (bin_dir / name).resolve(strict=False)
        try:
            candidate.relative_to(directory)
        except ValueError:
            raise ToolError("local tool path escapes .tools: %s" % name)
        if _is_executable(candidate):
            return candidate
    return None


def resolve_tool(root: Path, tool: str) -> Tuple[Optional[Path], str, Optional[str]]:
    """Resolve project-local tools before consulting the system PATH."""
    try:
        local = find_local_tool(root, tool)
    except ToolError as exc:
        return None, "project", str(exc)
    if local is not None:
        return local, "project", None
    for name in executable_names(tool):
        found = shutil.which(name)
        if found:
            return Path(found).resolve(strict=False), "path", None
    return None, "missing", None


def check_tool(
    root: Path, tool: str, constraint: Optional[str] = None, required: bool = True
) -> Tuple[Dict[str, Any], List[str]]:
    path, source, resolution_error = resolve_tool(root, tool)
    check: Dict[str, Any] = {
        "tool": tool,
        "path": str(path) if path else None,
        "source": source,
        "required": required,
        "status": "missing",
        "version": None,
        "constraint": constraint,
    }
    blockers: List[str] = []
    if resolution_error:
        check["status"] = "invalid"
        blockers.append(str(resolution_error))
        return check, blockers
    if path is None:
        if required:
            blockers.append("Missing required tool: %s" % tool)
        return check, blockers
    check["status"] = "present"
    actual = detect_version(path, tool)
    check["version"] = actual
    if constraint:
        if not actual:
            blockers.append("Cannot determine version for %s (%s)" % (tool, path))
        else:
            try:
                satisfied = version_satisfies(actual, constraint)
            except ToolError as exc:
                blockers.append(str(exc))
            else:
                if not satisfied:
                    blockers.append(
                        "Tool %s version %s does not satisfy %s" % (tool, actual, constraint)
                    )
    return check, blockers


def _profile_requirements(profile: Optional[Dict[str, Any]]) -> Tuple[List[str], Dict[str, bool]]:
    tools = list(BASE_TOOLS)
    required = {tool: tool in BASE_TOOLS for tool in BASE_TOOLS}
    if profile is None:
        tools.append("ctest")
        required["ctest"] = False
        return tools, required
    for item in profile.get("prerequisites", []):
        if not isinstance(item, dict) or not isinstance(item.get("tool"), str):
            raise ToolError("invalid prerequisite in profile")
        tool = item["tool"]
        if tool not in KNOWN_TOOLS:
            raise ToolError("unknown prerequisite tool: %s" % tool)
        if tool not in tools:
            tools.append(tool)
        required[tool] = bool(item.get("required", True))
    return tools, required


def verification_report(root: Path, profile_name: Optional[str], constraints: Dict[str, str]) -> Dict[str, Any]:
    profile = load_profile(profile_name) if profile_name else None
    tools, required = _profile_requirements(profile)
    checks: List[Dict[str, Any]] = []
    blockers: List[str] = []
    paths: Dict[str, Optional[str]] = {}
    for tool in tools:
        check, found_blockers = check_tool(
            root, tool, constraints.get(tool), required.get(tool, False)
        )
        checks.append(check)
        blockers.extend(found_blockers)
        paths[tool] = check["path"]
    warnings = [
        "Optional tool not found: %s" % check["tool"]
        for check in checks
        if check["status"] == "missing" and not check["required"]
    ]
    return {
        "schema_version": "1.0",
        "status": "blocked" if blockers else "passed",
        "project_root": str(root),
        "profile": profile_name,
        "tool_versions": constraints,
        "commands": [],
        "artifacts": [],
        "tests": [],
        "blockers": blockers,
        "installed_tools": [],
        "tool_paths": paths,
        "tool_checks": checks,
        "warnings": warnings,
    }


def input_from_args(args: argparse.Namespace) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    if getattr(args, "input", None):
        try:
            loaded = json.loads(Path(args.input).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ToolError("cannot read input JSON: %s" % exc)
        if not isinstance(loaded, dict):
            raise ToolError("input JSON must contain an object")
        data.update(loaded)
    for attribute, key in (("project_root", "project_root"), ("profile", "profile")):
        value = getattr(args, attribute, None)
        if value is not None:
            data[key] = value
    versions = data.get("tool_versions")
    if versions is None:
        versions = {}
    if not isinstance(versions, dict):
        raise ToolError("tool_versions must be an object")
    data["tool_versions"] = versions
    for value in getattr(args, "tool_version", None) or []:
        if "=" not in value:
            raise ToolError("--tool-version expects TOOL=CONSTRAINT")
        tool, constraint = value.split("=", 1)
        data.setdefault("tool_versions", {})[tool] = constraint
    if getattr(args, "output", None):
        data["output"] = args.output
    return data


def emit_report(report: Dict[str, Any], root: Optional[Path], output: Any = None) -> None:
    text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if output is not None:
        if root is None:
            raise ToolError("cannot write a report without a valid project_root")
        target = confined_path(root, output, "output")
        if target.exists() and target.is_dir():
            raise ToolError("output must name a file")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    sys.stdout.write(text)


def error_report(message: str, project_root: Any = "") -> Dict[str, Any]:
    return {
        "schema_version": "1.0",
        "status": "error",
        "project_root": project_root if isinstance(project_root, str) else "",
        "profile": None,
        "tool_versions": {},
        "commands": [],
        "artifacts": [],
        "tests": [],
        "blockers": [message],
        "installed_tools": [],
        "tool_paths": {},
        "tool_checks": [],
        "warnings": [],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", help="JSON input file")
    parser.add_argument("--project-root", help="project directory")
    parser.add_argument("--profile", choices=PROFILE_NAMES, help="profile to inspect")
    parser.add_argument(
        "--tool-version",
        action="append",
        metavar="TOOL=CONSTRAINT",
        help="version constraint; repeat for multiple tools",
    )
    parser.add_argument("--output", help="optional report path inside project_root")
    args = parser.parse_args(argv)
    root: Optional[Path] = None
    try:
        data = input_from_args(args)
        root = validate_root(data.get("project_root"))
        profile_name = data.get("profile")
        if profile_name is not None and profile_name not in PROFILE_NAMES:
            raise ToolError("unknown profile: %s" % profile_name)
        constraints = validate_constraints(data.get("tool_versions"))
        report = verification_report(root, profile_name, constraints)
        emit_report(report, root, data.get("output"))
        return 1 if report["blockers"] else 0
    except (ToolError, OSError, ValueError) as exc:
        emit_report(error_report(str(exc), data.get("project_root", "") if "data" in locals() else ""), root)
        return 2


if __name__ == "__main__":
    sys.exit(main())
