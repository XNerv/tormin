#!/usr/bin/env python3
"""Run the parser fuzzers with bounded, isolated execution profiles."""

import argparse
import concurrent.futures
import hashlib
import json
import os
import signal
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROFILES = ("ci", "extended", "scheduled")
ARTIFACT_PREFIXES = ("crash-", "timeout-", "oom-", "leak-")
FAILURE_MARKERS = (
    "ERROR: AddressSanitizer",
    "ERROR: LeakSanitizer",
    "ERROR: UndefinedBehaviorSanitizer",
    "SUMMARY: AddressSanitizer",
    "SUMMARY: UndefinedBehaviorSanitizer",
    "runtime error:",
    "ERROR: libFuzzer:",
)
ASAN_OPTIONS = "detect_leaks=1:halt_on_error=1:abort_on_error=1:symbolize=1"
UBSAN_OPTIONS = "halt_on_error=1:print_stacktrace=1"


@dataclass(frozen=True)
class Target:
    """Input limits and per-profile CPU seconds for one harness."""

    max_len: int
    ci_seconds: int
    extended_seconds: int
    scheduled_seconds: int
    dictionary: bool = False


TARGETS = {
    "fuzz_util": Target(1024, 1, 30, 300),
    "fuzz_consensus": Target(16384, 2, 120, 900, True),
    "fuzz_authkeys": Target(4096, 2, 120, 900, True),
    "fuzz_torcert": Target(4096, 1, 30, 300),
    "fuzz_hs_desc": Target(8192, 2, 120, 900, True),
    "fuzz_microdesc": Target(4096, 2, 60, 600, True),
}


def repo_path(value):
    """Resolve command-line paths from the repository root."""
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def seed_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.digest()


def copy_seeds(source, destination):
    """Copy unique seed files without modifying the source corpus."""
    if not source.is_dir():
        raise FileNotFoundError("missing corpus directory: %s" % source)
    destination.mkdir(parents=True, exist_ok=True)
    seen = set()
    copied = 0
    for seed in sorted(source.iterdir()):
        if not seed.is_file():
            continue
        digest = seed_digest(seed)
        if digest in seen:
            continue
        seen.add(digest)
        shutil.copy2(str(seed), str(destination / seed.name))
        copied += 1
    if not copied:
        raise ValueError("no seed files in %s" % source)
    return copied


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def execute(command, log_path, timeout):
    """Run one process with a hard outer timeout and a persistent log."""
    command = [str(part) for part in command]
    log_path.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = ASAN_OPTIONS
    env["UBSAN_OPTIONS"] = UBSAN_OPTIONS
    result = {
        "command": command,
        "returncode": 127,
        "timed_out": False,
        "error": None,
    }
    popen_options = {}
    if os.name != "nt":
        popen_options["start_new_session"] = True
    with log_path.open("wb") as log:
        log.write(("Command: " + shlex.join(command) + "\n").encode())
        log.flush()
        try:
            process = subprocess.Popen(
                command,
                stdout=log,
                stderr=subprocess.STDOUT,
                env=env,
                **popen_options,
            )
        except OSError as exc:
            result["error"] = str(exc)
            log.write(("runner: %s\n" % exc).encode())
            return result
        try:
            result["returncode"] = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            result["timed_out"] = True
            try:
                if os.name != "nt":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except ProcessLookupError:
                pass
            result["returncode"] = process.wait()
            log.write(b"runner: external timeout expired\n")
    return result


def artifact_states(directory):
    if not directory.is_dir():
        return {}
    return {
        path.name: (path.stat().st_mtime_ns, path.stat().st_size)
        for path in directory.iterdir() if path.is_file()
    }


def run_target(name, target, binary, corpus, dictionary, artifact_dir,
               profile, minimize):
    """Execute one target and record enough information to reproduce it."""
    target_dir = artifact_dir / name
    artifacts = target_dir / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    log_path = target_dir / ("merge.log" if minimize else "fuzz.log")
    if minimize:
        output = target_dir / "minimized-corpus"
        if output.exists() and any(output.iterdir()):
            raise ValueError("minimized corpus is not empty: %s" % output)
        output.mkdir(parents=True, exist_ok=True)
        command = [
            str(binary),
            "-merge=1",
            "-max_len=%d" % target.max_len,
            str(output),
            str(corpus),
        ]
        timeout = 300
    else:
        seconds = getattr(target, profile + "_seconds")
        command = [
            str(binary),
            "-max_len=%d" % target.max_len,
            "-max_total_time=%d" % seconds,
            "-timeout=10",
            "-rss_limit_mb=1024",
            "-malloc_limit_mb=256",
            "-error_exitcode=77",
            "-timeout_exitcode=70",
            "-print_final_stats=1",
            "-verbosity=%d" % (1 if profile == "ci" else 0),
            "-artifact_prefix=%s%s" % (artifacts, os.sep),
        ]
        if dictionary is not None:
            command.append("-dict=%s" % dictionary)
        command.append(str(corpus))
        timeout = seconds + 30
    artifacts_before = artifact_states(artifacts)
    result = execute(command, log_path, timeout)
    text = log_path.read_text(encoding="utf-8", errors="replace")
    sanitizer = any(marker in text for marker in FAILURE_MARKERS)
    artifacts_after = artifact_states(artifacts)
    files = [
        item for item in sorted(artifacts_after)
        if artifacts_after[item] != artifacts_before.get(item)
    ]
    failing = [item for item in files if item.startswith(ARTIFACT_PREFIXES)]
    failed = (
        result["returncode"] != 0
        or result["timed_out"]
        or result["error"] is not None
        or sanitizer
        or bool(failing)
    )
    result.update({
        "name": name,
        "status": "failed" if failed else ("minimized" if minimize else "passed"),
        "sanitizer_detected": sanitizer,
        "artifacts": files,
        "failing_artifacts": failing,
        "corpus": str(corpus),
        "log": str(log_path),
    })
    write_json(target_dir / "result.json", result)
    if failed:
        reproduction = [
            "Environment (export before reproducing):",
            "  ASAN_OPTIONS=" + ASAN_OPTIONS,
            "  UBSAN_OPTIONS=" + UBSAN_OPTIONS,
            "",
            "Original command:",
            shlex.join(result["command"]),
            "",
            "Log:",
            str(log_path),
        ]
        if failing:
            reproduction.extend(["", "Reproduce each artifact:"])
            for item in failing:
                reproduction.append(
                    shlex.join([
                        str(binary),
                        "-runs=1",
                        "-timeout=10",
                        str(artifacts / item),
                    ])
                )
        (target_dir / "reproduce.txt").write_text(
            "\n".join(reproduction) + "\n", encoding="utf-8")
    return result


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="ci")
    parser.add_argument("--build-dir", default="build/clang-fuzz")
    parser.add_argument("--artifact-dir", default="build/fuzz-artifacts")
    parser.add_argument("--corpus-root", help="persistent corpus root")
    parser.add_argument("--jobs", type=int, help="concurrent targets")
    parser.add_argument("--targets", default=",".join(TARGETS))
    parser.add_argument("--minimize", action="store_true",
                        help="merge each corpus into a minimized copy")
    args = parser.parse_args()
    names = [item.strip() for item in args.targets.split(",") if item.strip()]
    unknown = [name for name in names if name not in TARGETS]
    if not names or unknown:
        parser.error("unknown or empty target list: %s" % ",".join(unknown))
    if args.jobs is not None and args.jobs < 1:
        parser.error("--jobs must be positive")
    args.names = names
    return args

def setup_failure(name, error, artifact_dir):
    """Record a per-target setup or execution error."""
    target_dir = artifact_dir / name
    target_dir.mkdir(parents=True, exist_ok=True)
    result = {
        "name": name,
        "status": "failed",
        "error": str(error),
    }
    write_json(target_dir / "result.json", result)
    (target_dir / "reproduce.txt").write_text(
        "Target setup/execution failed:\n%s\n" % error, encoding="utf-8")
    return result


def main():
    args = parse_args()
    artifact_dir = repo_path(args.artifact_dir)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    build_dir = repo_path(args.build_dir)
    corpus_root = repo_path(args.corpus_root) if args.corpus_root else None
    jobs = args.jobs or min(2, os.cpu_count() or 1)
    results = {}
    corpora = {}
    dictionaries = {}
    binaries = {}
    try:
        with tempfile.TemporaryDirectory(prefix="tormin-fuzz-") as temporary:
            for name in args.names:
                try:
                    source = ROOT / "tests" / "fuzz" / "corpus" / name
                    corpus = (corpus_root / name if corpus_root else
                              Path(temporary) / name)
                    copy_seeds(source, corpus)
                    dictionary = (ROOT / "tests" / "fuzz" / "dictionaries" /
                                  (name + ".dict"))
                    if not TARGETS[name].dictionary:
                        dictionary = None
                    elif not dictionary.is_file():
                        raise FileNotFoundError("missing dictionary: %s" % dictionary)
                    binary = build_dir / name
                    if not binary.is_file():
                        raise FileNotFoundError("missing fuzz binary: %s" % binary)
                except Exception as exc:
                    results[name] = setup_failure(name, exc, artifact_dir)
                    print("%s: failed (setup)" % name, flush=True)
                    continue
                corpora[name] = corpus
                dictionaries[name] = dictionary
                binaries[name] = binary
                results[name] = None
            pending = [name for name in args.names if results[name] is None]
            if pending:
                with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
                    futures = {
                        pool.submit(
                            run_target,
                            name,
                            TARGETS[name],
                            binaries[name],
                            corpora[name],
                            dictionaries[name],
                            artifact_dir,
                            args.profile,
                            args.minimize,
                        ): name
                        for name in pending
                    }
                    for future in concurrent.futures.as_completed(futures):
                        name = futures[future]
                        try:
                            result = future.result()
                        except Exception as exc:
                            result = setup_failure(name, exc, artifact_dir)
                        results[name] = result
                        print("%s: %s" % (name, result["status"]), flush=True)
    except Exception as exc:
        print("fuzz runner failed: %s" % exc, file=sys.stderr)
        return 2
    ordered = [results[name] for name in args.names]
    failed = [result["name"] for result in ordered if result["status"] == "failed"]
    write_json(artifact_dir / "summary.json", {
        "profile": args.profile,
        "minimize": args.minimize,
        "jobs": jobs,
        "failed": failed,
        "results": ordered,
    })
    print("Artifacts: %s" % artifact_dir)
    if failed:
        print("Failed targets: %s" % ", ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

