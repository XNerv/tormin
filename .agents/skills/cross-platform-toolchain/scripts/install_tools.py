#!/usr/bin/env python3
"""Opt-in, project-local installation from a pinned, checksummed manifest.

No compiler is installable.  The script never invokes a package manager,
 administrator, sudo, or shell.  All writes are confined to .tools.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

sys.dont_write_bytecode = True

from verify_tools import (  # noqa: E402
    COMPILER_TOOLS,
    INSTALLABLE_TOOLS,
    ToolError,
    _local_manifest,
    confined_path,
    emit_report,
    error_report,
    find_local_tool,
    input_from_args,
    tools_dir,
    validate_constraints,
    validate_root,
)

_MAX_DOWNLOAD = 100 * 1024 * 1024
_EXACT_VERSION = re.compile(r"^\d+(?:\.\d+){0,3}(?:[-+][0-9A-Za-z.-]+)?$")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


def _safe_relative(root: Path, value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ToolError("%s must be a non-empty relative path" % label)
    normalized = value.replace("\\", "/")
    pure = PurePosixPath(normalized)
    if pure.is_absolute() or re.match(r"^[A-Za-z]:", normalized) or ".." in pure.parts:
        raise ToolError("%s must be a safe relative path" % label)
    candidate = (root / Path(*pure.parts)).resolve(strict=False)
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        raise ToolError("%s escapes its destination" % label)
    return candidate


def _manifest(root: Path, value: Any) -> Tuple[Path, Dict[str, Any]]:
    path = confined_path(root, value, "install_manifest")
    if not path.is_file():
        raise ToolError("install manifest must be a file inside project_root")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ToolError("cannot read install manifest: %s" % exc)
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        raise ToolError("install manifest must contain a tools object")
    return path, data["tools"]


def _source(root: Path, manifest_path: Path, value: Any) -> Tuple[str, Optional[Path]]:
    if not isinstance(value, str) or not value:
        raise ToolError("each tool needs a source URL or local file")
    windows_path = re.match(r"^[A-Za-z]:[\\/]", value)
    parsed = urlparse(value) if not windows_path else None
    scheme = parsed.scheme.lower() if parsed else ""
    if scheme in ("http", "https"):
        return value, None
    if scheme and scheme != "file":
        raise ToolError("only HTTP(S), file, and local sources are supported")
    if scheme == "file":
        if parsed.netloc not in ("", "localhost"):
            raise ToolError("file URL must refer to the local machine")
        path = Path(url2pathname(unquote(parsed.path)))
    else:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = manifest_path.parent / path
    try:
        path = path.resolve(strict=True)
        path.relative_to(root)
    except (OSError, ValueError, RuntimeError):
        raise ToolError("local source must be a file inside project_root")
    if not path.is_file():
        raise ToolError("local source is not a file: %s" % value)
    return str(path), path


def _fetch(source: str, local: Optional[Path], destination: Path) -> str:
    if local is not None:
        shutil.copyfile(str(local), str(destination))
        return local.name
    parsed = urlparse(source)
    name = Path(unquote(parsed.path)).name or "download.bin"
    try:
        with urllib.request.urlopen(source, timeout=30) as response, destination.open("wb") as output:
            total = 0
            while True:
                chunk = response.read(1024 * 128)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_DOWNLOAD:
                    raise ToolError("download exceeds the 100 MiB safety limit")
                output.write(chunk)
    except ToolError:
        raise
    except Exception as exc:
        raise ToolError("cannot download source: %s" % exc)
    return name


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 128), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _extract(archive: Path, payload: Path, kind: str, source_name: str, entry: Dict[str, Any]) -> None:
    if kind == "none":
        filename = entry.get("filename", source_name)
        target = _safe_relative(payload, filename, "payload filename")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(str(archive), str(target))
        return
    if kind == "zip":
        import zipfile

        with zipfile.ZipFile(str(archive)) as bundle:
            for info in bundle.infolist():
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ToolError("symbolic links are not allowed in archives")
                target = _safe_relative(payload, info.filename, "archive member")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(info) as source, target.open("wb") as output:
                    shutil.copyfileobj(source, output)
                if os.name != "nt" and mode & 0o777:
                    os.chmod(str(target), mode & 0o777)
        return
    if kind in ("tar", "tar.gz", "tgz", "tar.bz2", "tbz2", "tar.xz", "txz"):
        import tarfile

        with tarfile.open(str(archive), mode="r:*") as bundle:
            for member in bundle.getmembers():
                if not (member.isdir() or member.isreg()):
                    raise ToolError("only regular files and directories are allowed in archives")
                target = _safe_relative(payload, member.name, "archive member")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                source = bundle.extractfile(member)
                if source is None:
                    raise ToolError("cannot read archive member: %s" % member.name)
                with source, target.open("wb") as output:
                    shutil.copyfileobj(source, output)
                if os.name != "nt":
                    os.chmod(str(target), member.mode & 0o777)
        return
    raise ToolError("unsupported archive type: %s" % kind)


def _stage(
    root: Path,
    tool: str,
    entry: Any,
    manifest_path: Path,
    temporary: Path,
) -> Tuple[Path, str, str]:
    if not isinstance(entry, dict):
        raise ToolError("manifest entry for %s must be an object" % tool)
    version = entry.get("version")
    if not isinstance(version, str) or not _EXACT_VERSION.fullmatch(version):
        raise ToolError("tool %s must have an exact pinned version" % tool)
    checksum = entry.get("sha256")
    if not isinstance(checksum, str) or not _SHA256.fullmatch(checksum):
        raise ToolError("tool %s must have a 64-character SHA-256" % tool)
    source, local = _source(root, manifest_path, entry.get("source"))
    downloaded = temporary / (tool + ".download")
    source_name = _fetch(source, local, downloaded)
    if _sha256(downloaded).lower() != checksum.lower():
        raise ToolError("SHA-256 mismatch for %s" % tool)
    payload = temporary / (tool + "-payload")
    payload.mkdir(parents=True)
    kind = entry.get("archive", "none")
    if not isinstance(kind, str):
        raise ToolError("archive must be a string")
    _extract(downloaded, payload, kind, source_name, entry)
    executable = entry.get("executable")
    executable_path = _safe_relative(payload, executable, "executable")
    if not executable_path.is_file():
        raise ToolError("declared executable is missing for %s" % tool)
    if os.name != "nt":
        executable_path.chmod(executable_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    relative = executable_path.relative_to(payload).as_posix()
    return payload, relative, version


def _remove_path(path: Path) -> None:
    if path.is_symlink() or (path.exists() and not path.is_dir()):
        path.unlink()
    elif path.exists():
        shutil.rmtree(str(path))


def _destination(directory: Path, tool: str, version: str) -> Path:
    """Resolve a destination and keep every component below .tools."""
    candidate = (directory / tool / version).resolve(strict=False)
    try:
        candidate.relative_to(directory.resolve())
    except ValueError:
        raise ToolError("installation destination escapes .tools")
    return candidate


def install_selected(
    root: Path, selected: Sequence[str], manifest_value: Any, confirm_overwrite: bool
) -> Dict[str, Any]:
    if not selected:
        raise ToolError("installation is opt-in; pass --install TOOL")
    compilers = [tool for tool in selected if tool in COMPILER_TOOLS]
    if compilers:
        raise ToolError("compilers are blockers, never installer targets: %s" % ", ".join(compilers))
    unknown = [tool for tool in selected if tool not in INSTALLABLE_TOOLS]
    if unknown:
        raise ToolError("tools are not installable by this skill: %s" % ", ".join(unknown))
    manifest_path, entries = _manifest(root, manifest_value)
    directory = tools_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    old_mapping = _local_manifest(root)
    # Preflight every destination before downloading or changing anything.
    for tool in selected:
        entry = entries.get(tool)
        if not isinstance(entry, dict):
            raise ToolError("manifest has no entry for %s" % tool)
        version = entry.get("version")
        if not isinstance(version, str) or not _EXACT_VERSION.fullmatch(version):
            raise ToolError("tool %s must have an exact pinned version" % tool)
        destination = _destination(directory, tool, version)
        if not confirm_overwrite and (
            destination.exists()
            or destination.is_symlink()
            or tool in old_mapping
            or find_local_tool(root, tool) is not None
        ):
            raise ToolError("refusing to overwrite %s; pass --confirm-overwrite" % tool)
    temporary = Path(tempfile.mkdtemp(prefix=".install-", dir=str(directory)))
    staged: Dict[str, Tuple[Path, str, str]] = {}
    committed: List[Tuple[Path, Path, bool]] = []
    created_parents: List[Path] = []
    mapping_path = directory / "tool-paths.json"
    old_mapping_bytes = mapping_path.read_bytes() if mapping_path.exists() else None
    mapping_replaced = False
    try:
        for tool in selected:
            staged[tool] = _stage(root, tool, entries[tool], manifest_path, temporary)
        new_mapping = dict(old_mapping)
        records: List[Dict[str, str]] = []
        paths: Dict[str, str] = {}
        for tool in selected:
            payload, executable_relative, version = staged[tool]
            destination = _destination(directory, tool, version)
            if not destination.parent.exists():
                created_parents.append(destination.parent)
            destination.parent.mkdir(parents=True, exist_ok=True)
            backup = temporary / ("backup-" + tool)
            existed = destination.exists() or destination.is_symlink()
            if existed:
                os.replace(str(destination), str(backup))
            committed.append((destination, backup, existed))
            os.replace(str(payload), str(destination))
            relative = (Path(tool) / version / executable_relative).as_posix()
            new_mapping[tool] = relative
            final_executable = destination / executable_relative
            records.append({"tool": tool, "version": version, "path": str(final_executable)})
            paths[tool] = str(final_executable)
        if mapping_path.is_symlink():
            raise ToolError(".tools/tool-paths.json must not be a symbolic link")
        temporary_mapping = temporary / "tool-paths.json"
        temporary_mapping.write_text(json.dumps(new_mapping, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(str(temporary_mapping), str(mapping_path))
        mapping_replaced = True
        return {
            "schema_version": "1.0",
            "status": "installed",
            "project_root": str(root),
            "profile": None,
            "tool_versions": {record["tool"]: record["version"] for record in records},
            "commands": [],
            "artifacts": [],
            "tests": [],
            "blockers": [],
            "installed_tools": records,
            "tool_paths": paths,
            "tool_checks": [],
            "warnings": [],
        }
    except Exception as exc:
        rollback_errors: List[str] = []
        for destination, backup, existed in reversed(committed):
            try:
                _remove_path(destination)
                if existed and backup.exists():
                    os.replace(str(backup), str(destination))
            except OSError as rollback_exc:
                rollback_errors.append(str(rollback_exc))
        for parent in reversed(created_parents):
            try:
                parent.rmdir()
            except OSError:
                pass
        if mapping_replaced:
            try:
                if old_mapping_bytes is None:
                    _remove_path(mapping_path)
                else:
                    mapping_path.write_bytes(old_mapping_bytes)
            except OSError as rollback_exc:
                rollback_errors.append(str(rollback_exc))
        if rollback_errors:
            raise ToolError("installation failed and rollback was incomplete: %s; %s" % (exc, "; ".join(rollback_errors)))
        if isinstance(exc, ToolError):
            raise
        raise ToolError("installation failed: %s" % exc)
    finally:
        shutil.rmtree(str(temporary), ignore_errors=True)


def _empty_install_report(root: Path, entries: Dict[str, Any]) -> Dict[str, Any]:
    paths: Dict[str, Optional[str]] = {}
    versions: Dict[str, str] = {}
    for tool, entry in entries.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("version"), str):
            raise ToolError("manifest entry for %s must contain an exact version" % tool)
        versions[tool] = entry["version"]
        path = find_local_tool(root, tool)
        paths[tool] = str(path) if path else None
    return {
        "schema_version": "1.0",
        "status": "passed",
        "project_root": str(root),
        "profile": None,
        "tool_versions": versions,
        "commands": [],
        "artifacts": [],
        "tests": [],
        "blockers": [],
        "installed_tools": [],
        "tool_paths": paths,
        "tool_checks": [],
        "warnings": ["No additional non-compiler tools need to be downloaded"],
    }


def install_missing(
    root: Path, manifest_value: Any, confirm_overwrite: bool = False
) -> Dict[str, Any]:
    """Install only manifest tools missing from the project-local directory."""
    _manifest_path, entries = _manifest(root, manifest_value)
    unknown = [
        tool
        for tool in entries
        if tool not in INSTALLABLE_TOOLS and tool not in COMPILER_TOOLS
    ]
    if unknown:
        raise ToolError("manifest contains non-installable tools: %s" % ", ".join(unknown))
    compilers = [tool for tool in entries if tool in COMPILER_TOOLS]
    for tool, entry in entries.items():
        if not isinstance(entry, dict):
            raise ToolError("manifest entry for %s must be an object" % tool)
    selected = [
        tool
        for tool in entries
        if tool in INSTALLABLE_TOOLS and find_local_tool(root, tool) is None
    ]
    if not selected:
        report = _empty_install_report(root, entries)
    else:
        report = install_selected(root, selected, manifest_value, confirm_overwrite)
    if compilers:
        report["warnings"].append(
            "Compilers are not installed by this skill: %s" % ", ".join(compilers)
        )
    if not selected:
        return report
    for tool, entry in entries.items():
        if tool not in report["tool_paths"]:
            path = find_local_tool(root, tool)
            report["tool_paths"][tool] = str(path) if path else None
        report["tool_versions"][tool] = entry["version"]
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", help="JSON input file")
    parser.add_argument("--project-root", help="project directory")
    parser.add_argument("--manifest", help="pinned manifest inside project_root")
    parser.add_argument("--install", action="append", metavar="TOOL[,TOOL...]", help="explicit opt-in")
    parser.add_argument(
        "--install-missing",
        action="store_true",
        help="download only manifest tools missing from .tools (explicit opt-in)",
    )
    parser.add_argument("--confirm-overwrite", action="store_true", help="confirm replacing a local tool")
    parser.add_argument("--output", help="optional report path inside project_root")
    args = parser.parse_args(argv)
    root: Optional[Path] = None
    try:
        data = input_from_args(args)
        root = validate_root(data.get("project_root"))
        validate_constraints(data.get("tool_versions"))
        manifest = args.manifest or data.get("install_manifest")
        if not manifest:
            raise ToolError("--manifest is required for installation")
        input_missing = data.get("install_missing", False)
        if not isinstance(input_missing, bool):
            raise ToolError("install_missing must be a boolean")
        confirm = args.confirm_overwrite or data.get("confirm_overwrite", False)
        if not isinstance(confirm, bool):
            raise ToolError("confirm_overwrite must be a boolean")
        bootstrap = args.install_missing or input_missing
        if args.install and bootstrap:
            raise ToolError("--install and --install-missing are mutually exclusive")
        if not args.install and not bootstrap:
            raise ToolError("installation is opt-in; pass --install TOOL or --install-missing")
        if bootstrap:
            report = install_missing(root, manifest, confirm)
        else:
            selected: List[str] = []
            for value in args.install or []:
                selected.extend(part.strip() for part in value.split(",") if part.strip())
            if len(selected) != len(set(selected)):
                raise ToolError("each tool may be selected only once")
            report = install_selected(root, selected, manifest, confirm)
        emit_report(report, root, data.get("output"))
        return 0
    except (ToolError, OSError, ValueError) as exc:
        emit_report(error_report(str(exc), data.get("project_root", "") if "data" in locals() else ""), root)
        return 1


if __name__ == "__main__":
    sys.exit(main())
