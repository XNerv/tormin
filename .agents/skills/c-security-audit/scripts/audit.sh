#!/bin/sh
# audit.sh - deterministic, agentless pre-pass for the c-security-audit skill (POSIX mirror of audit.ps1).
# Emits one JSON finding per violation on stdout: {file,line,rule,cwe,severity,evidence}.
# Exit 0 = clean, exit 1 = blocking findings. 'note' lines never fail (the
# project's own gates decide style); high/medium findings are blocking. Dependencies: sh, find, grep -E, sed, tr, mktemp.
# Usage: audit.sh [ROOT] [WHITELIST_REGEX]
#   WHITELIST_REGEX: ERE matched against file paths for the allocator seam (default: util.c|backends)

ROOT=${1:-.}
WHITELIST=${2:-'common/util\.c|/backends/'}
TMP=$(mktemp "${TMPDIR:-/tmp}/c-audit.XXXXXX") || exit 2
trap 'rm -f "$TMP"' EXIT

emit() { # file line rule cwe severity text
    printf '{"file":"%s","line":%s,"rule":"%s","cwe":"%s","severity":"%s","evidence":"%s"}\n' \
        "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')" \
        "$2" "$3" "$4" "$5" \
        "$(printf '%s' "$6" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g')" >> "$TMP"
}

FILES=$(find "$ROOT" -type f \( -name '*.c' -o -name '*.h' \) \
    ! -path '*/third_party/*' ! -path '*/build/*' ! -path '*/.git/*' ! -path '*/.agents/*' | sort)

for f in $FILES; do
    case "$f" in *util.c|*backends/*|*/tests/*|*/tools/*) wl=1 ;; *) wl=0 ;; esac
    if [ "$wl" = 0 ] && printf '%s' "$f" | grep -Eq "$WHITELIST"; then wl=1; fi

    # 1. raw atoi/atol/atof/strtod outside the allocator seam
    if [ "$wl" = 0 ]; then
        grep -nE '\b(atoi|atol|atof|strtod)[[:space:]]*\(' "$f" 2>/dev/null \
        | grep -vE '^[0-9]+:[[:space:]]*(//|\*|/\*)' \
        | while IFS=: read -r n rest; do emit "$f" "$n" CERT-INT32-C CWE-190 high "$rest"; done
    fi

    # 2. self-assign realloc: p = realloc(p, ...) -- normalized LHS equals first argument
    grep -nE '[[:space:]]*=[[:space:]]*realloc[[:space:]]*\(' "$f" 2>/dev/null \
    | grep -vE '^[0-9]+:[[:space:]]*(//|\*|/\*)' \
    | while IFS=: read -r n rest; do
        lhs=$(printf '%s' "$rest" | sed -E 's/=.*//' | tr -d ' \t')
        arg=$(printf '%s' "$rest" | sed -E 's/.*realloc[[:space:]]*\(([^,()]*)[,)].*/\1/' | tr -d ' \t')
        if [ -n "$lhs" ] && [ "$lhs" = "$arg" ]; then
            emit "$f" "$n" CONTROLLED-ALLOC-SELFASSIGN CWE-401 high "$rest"
        fi
      done

    # 3. raw allocators outside the whitelist (free() is ownership teardown: allowed)
    if [ "$wl" = 0 ]; then
        grep -nE '\b(malloc|calloc|realloc)[[:space:]]*\(' "$f" 2>/dev/null \
        | grep -vE '^[0-9]+:[[:space:]]*(//|\*|/\*)' \
        | while IFS=: read -r n rest; do emit "$f" "$n" CONTROLLED-ALLOC CWE-401 medium "$rest"; done
    fi

    # 4. goto (style/flow; note level - the project's own gate decides)
    grep -nE '\bgoto[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[;:]' "$f" 2>/dev/null \
    | grep -vE '^[0-9]+:[[:space:]]*(//|\*|/\*)' \
    | while IFS=: read -r n rest; do emit "$f" "$n" PO10-FLOW-NO-GOTO none note "$rest"; done

    # 5. unbounded string APIs
    grep -nE '\b(strcpy|strcat|sprintf|vsprintf)[[:space:]]*\(' "$f" 2>/dev/null \
    | grep -vE '^[0-9]+:[[:space:]]*(//|\*|/\*)' \
    | while IFS=: read -r n rest; do emit "$f" "$n" CERT-STR31-C CWE-120 high "$rest"; done
done

cat "$TMP"
if grep -q '"severity":"high"\|"severity":"medium"' "$TMP"; then exit 1; fi
exit 0
