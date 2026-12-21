#!/bin/sh
# tests/run_tests.sh - fixture harness for scripts/audit.sh (SEC-3).
# Creates LF fixtures in a temp dir, runs audit.sh against them, and
# asserts rule ids, severities, verdict, exit codes and --family filtering.
# Usage: sh tests/run_tests.sh   (exit 0 = all assertions pass)
# No network, no compiler needed; JSON validity checked with python if present.

set -u
LC_ALL=C
export LC_ALL

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
AUDIT="$SCRIPT_DIR/scripts/audit.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/c-audit-tests.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT

PASS=0; FAIL=0
ERR="$WORK/stderr.txt"

run_audit() { # args -> sets OUT and RC
    OUT=$("$AUDIT" "$@" 2>"$ERR"); RC=$?
}
ok()   { PASS=$((PASS+1)); printf 'ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$1"; printf '%s\n' "--- output ---"; printf '%s\n' "$OUT"; printf '%s\n' "--- stderr ---"; cat "$ERR" 2>/dev/null || true; }
expect_rc()     { [ "$RC" = "$1" ] && ok "$2 (exit $RC)" || bad "$2 (want exit $1, got $RC)"; }
expect_has()    { printf '%s\n' "$OUT" | grep -qF -- "$1" && ok "$2" || bad "$2 (missing: $1)"; }
expect_lacks() { if printf '%s\n' "$OUT" | grep -qF -- "$1"; then bad "$2 (unexpected: $1)"; else ok "$2"; fi; }
expect_json() {
    if command -v python3 >/dev/null 2>&1; then PY=python3;
    elif command -v python >/dev/null 2>&1; then PY=python; else ok "$1 (no python, JSON check skipped)"; return 0; fi
    printf '%s\n' "$OUT" | grep '^{' | "$PY" -c 'import sys,json; [json.loads(l) for l in sys.stdin if l.strip()]; print("json-ok")' >/dev/null 2>&1 && ok "$1" || bad "$1 (invalid JSON lines)"
}

# --- fixture 1: many violations, LF endings ---
mkdir -p "$WORK/f1"
cat > "$WORK/f1/bad.c" <<'EOF'
int x = atoi("5"); // exit(1) in comment
long y;
void f(void) { exit(1); }
char *p = malloc(4);
memcpy(p, "x", 1);
void g(void) { goto end; end: ; }
char buf[8]; strcpy(buf, "hi");
/* long in comment */
const char *s = "long string";
int z = strtod("1.5", 0);
char *q = realloc(q, 8);
auto int r;
EOF
printf 'int\ttabbed;\n' >> "$WORK/f1/bad.c"
run_audit "$WORK/f1"
expect_rc 1 "bad.c blocks"
expect_has '"rule":"CERT-INT32-C"' "atoi detected"
expect_has '"rule":"CERT-INT32-C"' "strtod detected (same rule)"
expect_has '"rule":"BARRC-5.2.b"' "long detected (gate 6)"
expect_has '"rule":"BARRC-8.5.b"' "exit detected (gate 6)"
expect_has '"rule":"BARRC-8.5.b","cwe":"none","severity":"low"' "exit is low"
expect_has '"rule":"CERT-MEM"' "raw malloc detected"
expect_has '"rule":"CERT-MEM35-C"' "unchecked alloc use detected"
expect_has '"rule":"PO10-FLOW-NO-GOTO"' "goto detected"
expect_has '"rule":"CERT-STR31-C"' "strcpy detected"
expect_has '"rule":"CONTROLLED-ALLOC-SELFASSIGN"' "self-assign realloc detected"
expect_has '"rule":"BARRC-1.7.a/b"' "auto detected"
expect_has '"rule":"BARRC-3.5.a"' "tab detected"
expect_has '"verdict":"pending"' "pre-pass emits verdict:pending"
expect_json "bad.c output is JSON lines"

# --- fixture 2: clean, checked allocation ---
mkdir -p "$WORK/f2/common"
cat > "$WORK/f2/common/util.c" <<'EOF'
#include <stdlib.h>
#include <string.h>
uint32_t clean_add(uint32_t a, uint32_t b) { return a + b; }
void *clean_alloc(void)
{
    void *p = malloc(16);
    if (p == NULL)
    {
        return NULL;
    }
    memset(p, 0, 16);
    return p;
}
EOF
run_audit "$WORK/f2"
expect_rc 0 "clean seam file passes"
expect_lacks 'CERT-MEM35-C' "checked alloc is not MEM35-C"
expect_lacks '"severity":"high"' "clean seam file has no high"

# --- fixture 3: bad ROOT ---
run_audit "$WORK/does-not-exist-xyz"
expect_rc 2 "bad ROOT exits 2"
[ -s "$ERR" ] && ok "bad ROOT reports on stderr" || bad "bad ROOT reports on stderr"

# --- fixture 4: --family filtering ---
run_audit --family alloc "$WORK/f1"
expect_rc 1 "family alloc blocks"
expect_has '"rule":"CERT-MEM"' "family alloc keeps CERT-MEM"
expect_lacks 'CERT-STR31-C' "family alloc drops STR31-C"
expect_lacks 'BARRC-5.2.b' "family alloc drops 5.2.b"
run_audit --family ub-flow "$WORK/f1"
expect_rc 1 "family ub-flow blocks (1.7 medium)"
expect_has '"rule":"PO10-FLOW-NO-GOTO"' "family ub-flow keeps goto"
expect_has '"rule":"BARRC-5.2.b"' "family ub-flow keeps 5.2.b"
expect_lacks 'BARRC-8.5.b' "family ub-flow drops 8.5.b"
expect_lacks '"rule":"CERT-MEM"' "family ub-flow drops CERT-MEM"
run_audit --family barr-c "$WORK/f1"
expect_rc 1 "family barr-c blocks (1.7 medium)"
expect_has '"rule":"BARRC-8.5.b"' "family barr-c keeps 8.5.b"
expect_has '"rule":"BARRC-3.5.a"' "family barr-c keeps tab"
expect_lacks '"rule":"CERT-MEM"' "family barr-c drops CERT-MEM"
run_audit --family=nope "$WORK/f1"
expect_rc 2 "bad --family exits 2"
run_audit --family=ints-parse "$WORK/f1"
expect_has 'CERT-STR31-C' "--family= form works"

# --- fixture 5: whitelist, tests/tools exemption, util.c tightening ---
mkdir -p "$WORK/f5/common" "$WORK/f5/other" "$WORK/f5/tests" "$WORK/f5/tools"
printf 'int a = atoi("1");\nchar *p = malloc(1);\n' > "$WORK/f5/common/util.c"
printf 'int a = atoi("1");\nchar *p = malloc(1);\n' > "$WORK/f5/other/util.c"
printf 'int a = atoi("1");\nchar *p = malloc(1);\n' > "$WORK/f5/tests/test_x.c"
printf 'int a = atoi("1");\nchar *p = malloc(1);\n' > "$WORK/f5/tools/tool.c"
run_audit "$WORK/f5"
expect_rc 1 "non-whitelist util.c blocks"
expect_has "$WORK/f5/other/util.c" "other/util.c flagged (only common/util.c is seam)"
expect_lacks "$WORK/f5/common/util.c" "common/util.c exempt"
expect_lacks "$WORK/f5/tests/test_x.c" "tests/ exempt from 1 and 3"
expect_lacks "$WORK/f5/tools/tool.c" "tools/ exempt from 1 and 3"

# --- fixture 6: filenames with spaces ---
mkdir -p "$WORK/f6"
printf 'int a = atoi("1");\n' > "$WORK/f6/my file.c"
run_audit "$WORK/f6"
expect_rc 1 "file with space blocks"
expect_has '"rule":"CERT-INT32-C"' "file with space scanned"

# --- fixture 7: comment/string-only hits must not fire (checks 1-5) ---
mkdir -p "$WORK/f7"
cat > "$WORK/f7/only.c" <<'EOF'
/* atoi("x") strcpy("a") malloc(1) */
// goto label; exit(1);
const char *s = "atoi( strcpy( malloc( ";
int only_clean(void) { return 0; }
EOF
run_audit "$WORK/f7"
expect_rc 0 "comment/string-only hits pass"
expect_lacks 'CERT-INT32-C' "atoi in comment/string not flagged"
expect_lacks 'CERT-STR31-C' "strcpy in comment/string not flagged"

# --- fixture 8: exit-only and goto-only are non-blocking ---
mkdir -p "$WORK/f8"
printf 'void only_exit(void) { exit(1); }\n' > "$WORK/f8/exiton.c"
run_audit "$WORK/f8"
expect_rc 0 "exit-only exits 0 (low)"
expect_has '"rule":"BARRC-8.5.b"' "exit still flagged"
mkdir -p "$WORK/f8b"
printf 'void only_goto(void) { goto end; end: ; }\n' > "$WORK/f8b/goto.c"
run_audit "$WORK/f8b"
expect_rc 0 "goto-only exits 0 (note)"

# --- fixture 9: CRLF and control character ---
mkdir -p "$WORK/f9"
printf 'int ok;\r\n' > "$WORK/f9/crlf.c"
run_audit "$WORK/f9"
expect_rc 1 "CRLF blocks"
expect_has '"rule":"BARRC-3.6.a"' "CRLF detected (line 0)"
expect_has '"line":0' "file-level finding uses line 0"
mkdir -p "$WORK/f9b"
printf 'int ok;\001\n' > "$WORK/f9b/ctrl.c"
run_audit "$WORK/f9b"
expect_rc 1 "control char blocks"
expect_has '"rule":"BARRC-3.6.b"' "control char detected"

# --- fixture 10: module-name collision (first 8 chars) ---
mkdir -p "$WORK/f10"
printf 'int a;\n' > "$WORK/f10/alphaone_a.c"
printf 'int b;\n' > "$WORK/f10/alphaone_b.c"
run_audit "$WORK/f10"
expect_has '"rule":"BARRC-4.1.b"' "8-char module collision detected"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ]
