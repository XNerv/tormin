#!/usr/bin/env python3
"""Resolve and execute a portable toolchain profile without a shell."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

from verify_tools import (  # noqa: E402
    KNOWN_TOOLS,
    PROFILE_NAMES,
    ToolError,
    confined_path,
    emit_report,
    error_report,
    input_from_args,
    load_profile,
    validate_constraints,
    validate_root,
    verification_report,
)
from install_tools import install_missing as bootstrap_missing  # noqa: E402

_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_-]*)\}")
_MAX_OUTPUT = 12000


def _clip(value: Any) -> str:
    text = "" if value is None else str(value)
    if len(text) <= _MAX_OUTPUT:
        return text
    return text[:_MAX_OUTPUT] + "\n...[truncated]"


def _substitute(value: Any, mapping: Dict[str, str], unavailable: set) -> str:
    if not isinstance(value, str):
        raise ToolError("command and path values must be strings")

    def replace(match: re.Match) -> str:
        key = match.group(1)
        if key in unavailable:
            raise ToolError("tool placeholder {%s} is unavailable" % key)
        if key not in mapping:
            raise ToolError("unknown placeholder {%s}" % key)
        return mapping[key]

    return _PLACEHOLDER.sub(replace, value)


def _definitions(data: Dict[str, Any], profile: Dict[str, Any], key: str, profile_key: str) -> List[Any]:
    value = data[key] if key in data else profile.get(profile_key, [])
    if not isinstance(value, list):
        raise ToolError("%s must be an array" % key)
    return value


def _command_mapping(
    root: Path, data: Dict[str, Any], report: Dict[str, Any]
) -> Tuple[Dict[str, str], set, Path, Path]:
    source = confined_path(root, data.get("source_dir", "."), "source_dir")
    build = confined_path(root, data.get("build_dir", ".tools/build"), "build_dir")
    if not source.is_dir():
        raise ToolError("source_dir must name an existing directory")
    if build.exists() and not build.is_dir():
        raise ToolError("build_dir must name a directory")
    mapping = {
        "project_root": str(root),
        "source_dir": str(source),
        "build_dir": str(build),
    }
    unavailable = set()
    for tool in KNOWN_TOOLS:
        path = report["tool_paths"].get(tool)
        if path:
            mapping[tool] = path
            mapping[tool.replace("-", "_")] = path
        else:
            unavailable.add(tool)
            unavailable.add(tool.replace("-", "_"))
    return mapping, unavailable, source, build


def _normalise_command(definition: Any) -> Dict[str, Any]:
    if not isinstance(definition, dict):
        raise ToolError("each command must be an object")
    name = definition.get("name")
    argv = definition.get("argv")
    if not isinstance(name, str) or not name:
        raise ToolError("each command needs a non-empty name")
    if not isinstance(argv, list) or not argv or not all(isinstance(arg, str) for arg in argv):
        raise ToolError("command %s needs a non-empty argv array of strings" % name)
    timeout = definition.get("timeout", 120)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 3600:
        raise ToolError("command %s timeout must be greater than 0 and at most 3600" % name)
    expected = definition.get("expected_returncode", 0)
    if isinstance(expected, bool) or not isinstance(expected, int):
        raise ToolError("command %s expected_returncode must be an integer" % name)
    env = definition.get("env", {})
    if not isinstance(env, dict) or not all(isinstance(k, str) and isinstance(v, (str, int, float)) for k, v in env.items()):
        raise ToolError("command %s env must be an object of scalar values" % name)
    if any(not key or "=" in key or "\x00" in key for key in env):
        raise ToolError("command %s has an invalid environment variable name" % name)
    return definition


def _run_command(
    root: Path, definition: Any, mapping: Dict[str, str], unavailable: set
) -> Tuple[Dict[str, Any], Optional[str], bool]:
    """Return (record, error, required).  No command is run through a shell."""
    try:
        definition = _normalise_command(definition)
        name = definition["name"]
        required = bool(definition.get("required", True))
        argv = [_substitute(arg, mapping, unavailable) for arg in definition["argv"]]
        cwd_value = _substitute(definition.get("cwd", "{project_root}"), mapping, unavailable)
        cwd = confined_path(root, cwd_value, "command cwd")
        if not cwd.is_dir():
            raise ToolError("command cwd is not a directory: %s" % cwd_value)
        environment = os.environ.copy()
        for key, value in definition.get("env", {}).items():
            environment[key] = _substitute(str(value), mapping, unavailable)
        started = time.monotonic()
        try:
            completed = subprocess.run(
                argv,
                cwd=str(cwd),
                env=environment,
                shell=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=float(definition.get("timeout", 120)),
                check=False,
            )
            returncode: Optional[int] = completed.returncode
            stdout = completed.stdout
            stderr = completed.stderr
            error = None
        except subprocess.TimeoutExpired as exc:
            returncode = None
            stdout = exc.stdout or ""
            stderr = _clip(exc.stderr) + "\nCommand timed out"
            error = "Command timed out: %s" % name
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            returncode = None
            stdout = ""
            stderr = str(exc)
            error = "Cannot execute command %s: %s" % (name, exc)
        expected = definition.get("expected_returncode", 0)
        passed = returncode == expected and error is None
        record = {
            "name": name,
            "argv": argv,
            "cwd": str(cwd),
            "status": "passed" if passed else "failed",
            "returncode": returncode,
            "expected_returncode": expected,
            "stdout": _clip(stdout),
            "stderr": _clip(stderr),
            "duration_seconds": round(time.monotonic() - started, 3),
        }
        return record, error, required
    except ToolError as exc:
        raw_name = definition.get("name", "unnamed") if isinstance(definition, dict) else "unnamed"
        name = raw_name if isinstance(raw_name, str) and raw_name else "unnamed"
        required = bool(definition.get("required", True)) if isinstance(definition, dict) else True
        record = {
            "name": name,
            "argv": [],
            "cwd": str(root),
            "status": "failed",
            "returncode": None,
            "expected_returncode": 0,
            "stdout": "",
            "stderr": str(exc),
            "duration_seconds": 0.0,
        }
        return record, str(exc), required


def _inspect_artifacts(
    root: Path, definitions: List[Any], mapping: Dict[str, str], unavailable: set
) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
    artifacts: List[Dict[str, Any]] = []
    blockers: List[str] = []
    warnings: List[str] = []
    for definition in definitions:
        if not isinstance(definition, dict) or not isinstance(definition.get("name"), str):
            raise ToolError("each artifact must be an object with a name")
        name = definition["name"]
        required = bool(definition.get("required", True))
        try:
            raw_path = _substitute(definition.get("path"), mapping, unavailable)
            path = confined_path(root, raw_path, "artifact %s" % name)
            exists = path.exists()
            record = {
                "name": name,
                "path": str(path),
                "exists": exists,
                "required": required,
            }
            if required and not exists:
                blockers.append("Required artifact is missing: %s (%s)" % (name, raw_path))
            elif not required and not exists:
                warnings.append("Optional artifact is missing: %s" % name)
        except ToolError as exc:
            record = {"name": name, "path": "", "exists": False, "required": required}
            blockers.append(str(exc))
        artifacts.append(record)
    return artifacts, blockers, warnings


def _test_record(name: str, command: str, result: Optional[Dict[str, Any]], expected: int) -> Dict[str, Any]:
    if result is None:
        return {
            "name": name,
            "command": command,
            "status": "blocked",
            "returncode": None,
            "expected_returncode": expected,
        }
    returncode = result.get("returncode")
    return {
        "name": name,
        "command": command,
        "status": "passed" if returncode == expected else "failed",
        "returncode": returncode,
        "expected_returncode": expected,
    }


def _preset_commands(data: Dict[str, Any], commands: List[Any]) -> List[Any]:
    configure = data.get("configure_preset")
    build = data.get("build_preset")
    if configure is None and build is None:
        return commands
    if not isinstance(configure, str) or not configure or not isinstance(build, str) or not build:
        raise ToolError("configure_preset and build_preset must be supplied together as non-empty strings")
    if "commands" in data:
        raise ToolError("commands cannot be combined with configure_preset/build_preset")
    configure_command = {
        "name": "configure",
        "argv": ["{cmake}", "--preset", configure],
        "cwd": "{project_root}",
        "required": True,
    }
    build_command = {
        "name": "build",
        "argv": ["{cmake}", "--build", "--preset", build],
        "cwd": "{project_root}",
        "required": True,
    }
    result: List[Any] = []
    has_configure = False
    has_build = False
    for command in commands:
        if not isinstance(command, dict):
            result.append(command)
            continue
        name = command.get("name")
        if name == "configure":
            result.append(configure_command)
            has_configure = True
        elif name == "build":
            result.append(build_command)
            has_build = True
        else:
            result.append(command)
    if not has_configure:
        result.insert(0, configure_command)
    if not has_build:
        index = next(
            (index for index, command in enumerate(result) if isinstance(command, dict) and command.get("name") == "test"),
            len(result),
        )
        result.insert(index, build_command)
    return result


def execute_profile(root: Path, profile_name: str, data: Dict[str, Any]) -> Dict[str, Any]:
    constraints = validate_constraints(data.get("tool_versions"))
    profile = load_profile(profile_name)
    installed_tools: List[Dict[str, str]] = []
    installation_warnings: List[str] = []
    install_requested = data.get("install_missing", False)
    if not isinstance(install_requested, bool):
        raise ToolError("install_missing must be a boolean")
    if install_requested:
        manifest = data.get("install_manifest")
        if not manifest:
            raise ToolError("install_manifest is required when install_missing is enabled")
        confirm = data.get("confirm_overwrite", False)
        if not isinstance(confirm, bool):
            raise ToolError("confirm_overwrite must be a boolean")
        installation = bootstrap_missing(root, manifest, confirm)
        installed_tools = installation["installed_tools"]
        installation_warnings = installation["warnings"]
    report = verification_report(root, profile_name, constraints)
    report["installed_tools"] = installed_tools
    report["warnings"] = installation_warnings + [
        "Optional tool not found: %s" % check["tool"]
        for check in report["tool_checks"]
        if check["status"] == "missing" and not check["required"]
    ]
    if report["blockers"]:
        report["status"] = "blocked"
        return report

    try:
        mapping, unavailable, _source, _build = _command_mapping(root, data, report)
        command_definitions = _definitions(data, profile, "commands", "commands")
        command_definitions = _preset_commands(data, command_definitions)
        artifact_definitions = _definitions(data, profile, "artifacts", "artifacts")
        test_definitions = _definitions(data, profile, "tests", "expected_tests")
    except ToolError as exc:
        report["blockers"].append(str(exc))
        report["status"] = "blocked"
        return report

    commands: List[Dict[str, Any]] = []
    results: Dict[str, Dict[str, Any]] = {}
    blockers: List[str] = []
    warnings: List[str] = list(report["warnings"])
    stopped = False
    for definition in command_definitions:
        if stopped:
            break
        record, error, required = _run_command(root, definition, mapping, unavailable)
        commands.append(record)
        if record["name"] in results:
            blockers.append("Duplicate command name: %s" % record["name"])
            stopped = True
        else:
            results[record["name"]] = record
        if error:
            blockers.append(error)
        if record["status"] != "passed":
            if required:
                blockers.append("Required command failed: %s" % record["name"])
                stopped = True
            else:
                warnings.append("Optional command failed: %s" % record["name"])

    artifacts, artifact_blockers, artifact_warnings = _inspect_artifacts(
        root, artifact_definitions, mapping, unavailable
    )
    blockers.extend(artifact_blockers)
    warnings.extend(artifact_warnings)

    tests: List[Dict[str, Any]] = []
    for definition in test_definitions:
        if not isinstance(definition, dict) or not isinstance(definition.get("name"), str):
            raise ToolError("each expected test must be an object with a name")
        name = definition["name"]
        expected = definition.get("expected_returncode", 0)
        if isinstance(expected, bool) or not isinstance(expected, int):
            raise ToolError("test %s expected_returncode must be an integer" % name)
        if "argv" in definition:
            command_definition = {
                "name": "test:" + name,
                "argv": definition["argv"],
                "cwd": definition.get("cwd", "{project_root}"),
                "env": definition.get("env", {}),
                "timeout": definition.get("timeout", 120),
                "expected_returncode": expected,
                "required": True,
            }
            result, error, _required = _run_command(root, command_definition, mapping, unavailable)
            commands.append(result)
            results[result["name"]] = result
            if error:
                blockers.append(error)
            record = _test_record(name, result["name"], result, expected)
        elif isinstance(definition.get("command"), str):
            command_name = definition["command"]
            result = results.get(command_name)
            record = _test_record(name, command_name, result, expected)
        else:
            raise ToolError("test %s needs command or argv" % name)
        tests.append(record)
        if record["status"] == "blocked":
            blockers.append("Test is blocked because its command did not run: %s" % name)
        elif record["status"] == "failed":
            blockers.append("Expected test failed: %s" % name)

    report["commands"] = commands
    report["artifacts"] = artifacts
    report["tests"] = tests
    report["blockers"] = blockers
    report["warnings"] = warnings
    report["status"] = "failed" if blockers else "passed"
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", help="JSON input file")
    parser.add_argument("--project-root", help="project directory")
    parser.add_argument("--profile", choices=PROFILE_NAMES, help="profile to execute")
    parser.add_argument("--tool-version", action="append", metavar="TOOL=CONSTRAINT")
    parser.add_argument("--configure-preset", help="CMake configure preset")
    parser.add_argument("--build-preset", help="CMake build preset")
    parser.add_argument("--install-missing", action="store_true", help="bootstrap missing local tools from the manifest")
    parser.add_argument("--manifest", help="pinned manifest inside project_root")
    parser.add_argument("--confirm-overwrite", action="store_true", help="confirm replacing a local tool")
    parser.add_argument("--output", help="optional report path inside project_root")
    args = parser.parse_args(argv)
    root: Optional[Path] = None
    try:
        data = input_from_args(args)
        for attribute, key in (
            ("configure_preset", "configure_preset"),
            ("build_preset", "build_preset"),
            ("manifest", "install_manifest"),
        ):
            value = getattr(args, attribute, None)
            if value is not None:
                data[key] = value
        if args.install_missing:
            data["install_missing"] = True
        if args.confirm_overwrite:
            data["confirm_overwrite"] = True
        root = validate_root(data.get("project_root"))
        profile_name = data.get("profile")
        if profile_name not in PROFILE_NAMES:
            raise ToolError("run_profile.py requires a valid profile")
        report = execute_profile(root, profile_name, data)
        emit_report(report, root, data.get("output"))
        return 0 if report["status"] == "passed" else 1
    except (ToolError, OSError, ValueError) as exc:
        emit_report(error_report(str(exc), data.get("project_root", "") if "data" in locals() else ""), root)
        return 2


if __name__ == "__main__":
    sys.exit(main())
