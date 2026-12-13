#!/bin/sh
# audit.sh - deterministic, agentless pre-pass for the c-security-audit skill.
# Emits one JSON finding per violation on stdout: {file,line,rule,cwe,severity,evidence}.
# Exit 0 = no blocking finding, exit 1 = high/medium findings; notes never
# block (documented deviations belong in the compliance matrix).
# Lexical gates mirror the vendored kit's check.sh (standards/barr-c-2018/),
# with two improvements over upstream, per the compliance matrix: keyword and
# API gates match comment/string-stripped code (check.sh fires on "exit (" in
# trailing comments), and tab findings stay notes (the format gate owns tabs).
# Usage: audit.sh [ROOT] [WHITELIST_REGEX]
#   ROOT defaults to the current directory. WHITELIST_REGEX: ERE for the
#   allocator seam (default: util.c|backends); tests/ and tools/ are exempt
#   from checks 1/3 only. The hatch marker is // barr-c:allow.

ROOT=${1:-.}
WHITELIST=${2:-'common/util\.c|/backends/'}
TMP=$(mktemp "${TMPDIR:-/tmp}/c-audit.XXXXXX") || exit 2
trap 'rm -f "$TMP"' EXIT

SEP=$(printf '\037')

# control-character classes built at run time so this script never contains
# a control byte itself (kit check.sh technique). Tab and form feed are
# excluded here: tabs are the separate 3.5.a note, FF is permitted by 3.6.b,
# and CR is detected separately through od (see gate 6b for why).
C_OTH=$(printf '\001\002\003\004\005\006\007\010\013\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037\177')

emit() { # file line rule cwe severity text
    printf '{"file":"%s","line":%s,"rule":"%s","cwe":"%s","severity":"%s","evidence":"%s"}\n' \
        "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')" \
        "$2" "$3" "$4" "$5" \
        "$(printf '%s' "$6" | tr -d "\000-\010\013-\037\177" \
            | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g')" >> "$TMP"
}

FILES=$(find "$ROOT" -type f \( -name '*.c' -o -name '*.h' \) \
    ! -path '*/third_party/*' ! -path '*/build/*' ! -path '*/build-audit/*' \
! -path '*/.git/*' ! -path '*/.agents/*' | sort)

for f in $FILES; do
    case "$f" in *util.c|*backends/*|*/tests/*|*/tools/*) wl=1 ;; *) wl=0 ;; esac
    if [ "$wl" = 0 ] && printf '%s' "$f" | grep -Eq "$WHITELIST"; then wl=1; fi

    # 1. raw atoi/atol/atof/strtod outside the allocator seam (CERT-INT32-C)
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
        arg=$(printf '%s' "$rest" | sed -E 's/.*realloc[[:space:]]*\(([^,()]*).*/\1/' | tr -d ' \t')
        if [ -n "$lhs" ] && [ "$lhs" = "$arg" ]; then
            emit "$f" "$n" CONTROLLED-ALLOC-SELFASSIGN CWE-401 high "$rest"
        fi
      done

    # 3. raw allocators outside the whitelist (free() is ownership teardown: allowed, ADR-014)
    if [ "$wl" = 0 ]; then
        grep -nE '\b(malloc|calloc|realloc)[[:space:]]*\(' "$f" 2>/dev/null \
        | grep -vE '^[0-9]+:[[:space:]]*(//|\*|/\*)' \
        | while IFS=: read -r n rest; do emit "$f" "$n" CONTROLLED-ALLOC CWE-401 medium "$rest"; done
    fi

    # 4. goto (PO10 note; BARR-C 1.7.c advisory)
    grep -nE '\bgoto[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[;:]' "$f" 2>/dev/null \
    | grep -vE '^[0-9]+:[[:space:]]*(//|\*|/\*)' \
    | while IFS=: read -r n rest; do emit "$f" "$n" PO10-FLOW-NO-GOTO none note "$rest"; done

    # 5. unbounded string APIs
    grep -nE '\b(strcpy|strcat|sprintf|vsprintf)[[:space:]]*\(' "$f" 2>/dev/null \
    | grep -vE '^[0-9]+:[[:space:]]*(//|\*|/\*)' \
    | while IFS=: read -r n rest; do emit "$f" "$n" CERT-STR31-C CWE-120 high "$rest"; done

    # 6. BARR-C:2018 lexical gates + tab note (kit check.sh 5.2.b/1.7/8.5/3.5
    #    ported; keyword/API matches run on code with comments and string
    #    literals stripped; whole-comment lines and // barr-c:allow skip).
    awk -v SEP="$SEP" '
      {
        raw = $0
        t = $0
        sub(/^[ \t]+/, "", t); sub(/[ \t]+$/, "", t)
        if (t ~ /^(\/\/|\*|\/\*)/) next          # whole-comment line
        if (t ~ /barr-c:allow/) next             # reviewed exception hatch
        if (raw ~ /\t/) printf "%s%s%s%s%s%s%s%s%s%s\n", NR, SEP, "BARRC-3.5.a", SEP, "none", SEP, "note", SEP, raw
        code = t
        gsub(/\/\*[^*]*\*\//, "", code)
        gsub(/\/\/.*/, "", code)
        gsub(/"[^"]*"/, "\"\"", code)
        if (code == "") next
        if (code ~ /(^|[^A-Za-z0-9_])(short|long)([^A-Za-z0-9_]|$)/)
            printf "%s%s%s%s%s%s%s%s%s%s\n", NR, SEP, "BARRC-5.2.b", SEP, "CWE-681", SEP, "note", SEP, raw
        if (code ~ /(^|[^A-Za-z0-9_])(auto|register)([^A-Za-z0-9_]|$)/)
            printf "%s%s%s%s%s%s%s%s%s%s\n", NR, SEP, "BARRC-1.7.a/b", SEP, "none", SEP, "medium", SEP, raw
        if (code ~ /(^|[^A-Za-z0-9_])(abort|exit|setjmp|longjmp)[ \t]*\(/)
            printf "%s%s%s%s%s%s%s%s%s%s\n", NR, SEP, "BARRC-8.5.b", SEP, "none", SEP, "low", SEP, raw
      }' "$f" 2>/dev/null \
    | while IFS="$SEP" read -r n rule cwe sev rest; do emit "$f" "$n" "$rule" "$cwe" "$sev" "$rest"; done

    # 6b. control characters (kit check.sh CTRL gate; no hatch - upstream is
    #     blocking here, so we block: high severity). LF ends lines and FF is
    #     the only other permitted non-printable (BARR-C 3.6.b).
    #     NOTE on CRLF: on Windows, CRT text mode makes grep/sed/awk blind to
    #     \r before \n (kit check.sh shares this blind spot), so 3.6.a is
    #     detected through od's raw byte view; 3.6.b is unaffected (other
    #     control bytes pass text mode untouched).
    crn=$(od -An -c "$f" 2>/dev/null | grep -o '\\r' | wc -l)
    if [ "$crn" -gt 0 ]; then
        emit "$f" 0 BARRC-3.6.a none high "$crn CR bytes (CRLF line endings; BARR-C 3.6.a requires LF)"
    fi
    LC_ALL=C grep -na "[$C_OTH]" "$f" 2>/dev/null \
    | while IFS=: read -r n rest; do emit "$f" "$n" BARRC-3.6.b none high "$rest"; done

    # 7. module naming (BARR-C 4.1.a/4.1.c/4.1.d), once per file
    b=$(basename "$f")
    case "$b" in *[!a-z0-9_.]*) emit "$f" 0 BARRC-4.1.a none note "$b" ;; esac
    case " assert.h complex.h ctype.h errno.h fenv.h float.h inttypes.h iso646.h limits.h locale.h math.h setjmp.h signal.h stdalign.h stdarg.h stdatomic.h stdbool.h stdckdint.h stddef.h stdint.h stdio.h stdlib.h stdnoreturn.h string.h tgmath.h threads.h time.h uchar.h wchar.h wctype.h " in
        *" $b "*) emit "$f" 0 BARRC-4.1.c none note "$b" ;;
    esac
    if grep -qE '(^|[^A-Za-z0-9_])main[[:space:]]*\(' "$f" 2>/dev/null; then
        case "$b" in *main*) : ;; *) emit "$f" 0 BARRC-4.1.d none note "$b" ;; esac
    fi
done

# 8. module-name uniqueness in first 8 chars (BARR-C 4.1.b; dedupe stems first: .c/.h = one module)
for d in $(for f in $FILES; do basename "$f" | sed 's/\.[ch]$//'; done | sort -u | cut -c1-8 | sort | uniq -d); do
    hit=$(for f in $FILES; do x=$(basename "$f" | sed 's/\.[ch]$//'); [ "$(printf '%s' "$x" | cut -c1-8)" = "$d" ] && { printf '%s' "$f"; break; }; done)
    names=$(for f in $FILES; do x=$(basename "$f" | sed 's/\.[ch]$//'); [ "$(printf '%s' "$x" | cut -c1-8)" = "$d" ] && printf '%s ' "$x"; done)
    emit "$hit" 0 BARRC-4.1.b none note "modules collide in first 8 chars: $names"
done

cat "$TMP"
if grep -q '"severity":"high"\|"severity":"medium"' "$TMP"; then exit 1; fi
exit 0
