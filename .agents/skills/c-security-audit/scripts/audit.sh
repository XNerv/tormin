#!/bin/sh
# audit.sh - deterministic, agentless pre-pass for the c-security-audit skill.
# Emits one JSON finding per violation on stdout:
#   {file,line,rule,cwe,severity,evidence,verdict}
# The pre-pass always emits verdict:"pending"; Phase 3/4 of SKILL.md
# confirms each finding (confirmed / false-positive). line:0 = file-level
# finding (no single line owns it: naming, CRLF count, module collision).
# Severity enum (see profiles/c-security.json severity_enum):
#   note < low < medium < high. Exit 0 = no high/medium finding,
#   exit 1 = at least one high/medium finding, exit 2 = usage/IO error
#   (bad ROOT, unreadable file, bad --family). low/note never block.
#
# PARTIAL PRE-PASS - not the whole profile. Script coverage (family):
#   alloc: CERT-MEM (raw malloc/calloc/realloc outside whitelist),
#     CONTROLLED-ALLOC-SELFASSIGN (p = realloc(p, ...)),
#     CERT-MEM35-C (alloc result used on the next line without a NULL check)
#   ints-parse: CERT-INT32-C (atoi/atol/atof/strtod), CERT-STR31-C
#     (strcpy/strcat/sprintf/vsprintf)
#   ub-flow: PO10-FLOW-NO-GOTO (note), BARRC-5.2.b / BARRC-1.7.a/b
#   barr-c: BARRC-3.5.a (tab note), BARRC-8.5.b (exit-class, low),
#     BARRC-3.6.a/b (control chars, high), BARRC-4.1.a-d (naming, note)
# Profile rules with no script gate (manual / compiler / absence checks,
# e.g. CERT-INT36-C, CERT-MSC32-C, Po10-bounded-loops, sanitizer/fuzz
# lanes) are Phase 3/4 work - absence of a script finding is NOT proof.
#
# Lexical gates mirror the vendored kit's check.sh
# (standards/barr-c-2018/), with two improvements over upstream, per the
# compliance matrix: keyword/API gates match comment/string-stripped
# code (check.sh fires on "exit (" in trailing comments), and tab
# findings stay notes (the format gate owns tabs). Checks 1-5 and 7 run
# on a stripped copy (// and /* */ comments, string and char literals
# removed, line numbers preserved); gate 6 strips inline and tracks
# multi-line block comments. The hatch marker is // barr-c:allow.
#
# Whitelist (allocator seam): WHITELIST_REGEX mirrors
# profiles/c-security.json dir4.12_policy.whitelist (*/common/util.c,
# **/backends/**) - override with the second positional argument or
# --family does not affect it. The seam is exempt from checks 1 and 3
# (and CERT-MEM35-C) only; checks 2, 4-8 still apply there. In
# addition, paths under tests/ and tools/ are exempt from checks 1 and
# 3 only (harness code, not shipped seams) - that exemption is local
# to this script and is not part of the profile whitelist.
#
# free() is never flagged: teardown ownership, ADR-014
# (docs/decisions/ADR-014-allocation-discipline.md:30). goto is
# advisory only (BARR-C 1.7.c). exit/abort/setjmp/longjmp (8.5.b) are
# flagged as low (non-blocking); the CLI main() seam is the documented
# exception - mark it // barr-c:allow (PROVENANCE.md, exit-only-at-CLI).
#
# Usage: audit.sh [--family FAMILY] [ROOT] [WHITELIST_REGEX]
#   FAMILY: all (default) | alloc | ints-parse | ub-flow | barr-c
#   ROOT defaults to the current directory.
LC_ALL=C
export LC_ALL

FAMILY=all
while [ $# -gt 0 ]; do
    case "$1" in
        --family) FAMILY=${2:?--family needs an argument}; shift 2 ;;
        --family=*) FAMILY=${1#--family=}; shift ;;
        -h|--help) printf '%s\n' 'usage: audit.sh [--family all|alloc|ints-parse|ub-flow|barr-c] [ROOT] [WHITELIST_REGEX]' >&2; exit 2 ;;
        --*) printf '%s: unknown option: %s\n' "$0" "$1" >&2; exit 2 ;;
        *) break ;;
    esac
done
case "$FAMILY" in all|alloc|ints-parse|ub-flow|barr-c) ;;
    *) printf '%s: bad --family: %s (all|alloc|ints-parse|ub-flow|barr-c)\n' "$0" "$FAMILY" >&2; exit 2 ;;
esac

ROOT=${1:-.}
WHITELIST=${2:-'(^|/)common/util\.c$|(^|/)backends/'}

[ -d "$ROOT" ] || { printf '%s: ROOT is not a directory: %s\n' "$0" "$ROOT" >&2; exit 2; }

TMP=$(mktemp "${TMPDIR:-/tmp}/c-audit.XXXXXX") || exit 2
STRIPPED=$(mktemp "${TMPDIR:-/tmp}/c-audit-strip.XXXXXX") || exit 2
trap 'rm -f "$TMP" "$STRIPPED"' EXIT

SEP=$(printf '\037')

# control-character classes built at run time so this script never contains
# a control byte itself (kit check.sh technique). Tab and form feed are
# excluded here: tabs are the separate 3.5.a note, FF is permitted by 3.6.b,
# and CR is detected separately through od (see gate 6b for why).
C_OTH=$(printf '\001\002\003\004\005\006\007\010\013\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037\177')

emit() { # file line rule cwe severity text
    printf '{"file":"%s","line":%s,"rule":"%s","cwe":"%s","severity":"%s","evidence":"%s","verdict":"pending"}\n' \
        "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')" \
        "$2" "$3" "$4" "$5" \
        "$(printf '%s' "$6" | tr -d "\000-\010\013-\037\177" \
            | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g')" >> "$TMP"
}

# strip_comments_strings: copy $1 to $2 with // and /* */ comments and
# string/char literals removed, one output line per input line.
strip_comments_strings() {
    awk '
      BEGIN { inblock = 0 }
      {
        out = ""; i = 1; len = length($0)
        while (i <= len) {
          c = substr($0, i, 1); nxt = substr($0, i + 1, 1)
          if (inblock) {
            if (c == "*" && nxt == "/") { inblock = 0; i += 2 } else { i++ }
            continue
          }
          if (c == "/" && nxt == "*") { inblock = 1; i += 2; continue }
          if (c == "/" && nxt == "/") { break }
          if (c == "\"" || c == "\047") {
            q = c; i++
            while (i <= len) {
              if (substr($0, i, 1) == "\\") { i += 2; continue }
              if (substr($0, i, 1) == q) { i++; break }
              i++
            }
            out = out " "; continue
          }
          out = out c; i++
        }
        print out
      }' "$1" > "$2" || exit 2
}

FILES=$(find "$ROOT" -type f \( -name '*.c' -o -name '*.h' \) \
    ! -path '*/third_party/*' ! -path '*/build/*' ! -path '*/build-audit/*' \
    ! -path '*/.git/*' ! -path '*/.agents/*') || exit 2

# newline-only word splitting so paths containing spaces survive (check.sh:13-15)
IFS='
'

for f in $FILES; do
    # wl=1: allocator-seam / tests / tools exemption - checks 1 and 3 only
    wl=0
    case "$f" in */tests/*|*/tools/*|tests/*|tools/*) wl=1 ;; esac
    if [ "$wl" = 0 ] && printf '%s' "$f" | grep -Eq "$WHITELIST"; then wl=1; fi

    strip_comments_strings "$f" "$STRIPPED"

    # 1. raw atoi/atol/atof/strtod outside the allocator seam (CERT-INT32-C)
    if [ "$FAMILY" = all -o "$FAMILY" = ints-parse ]; then
      if [ "$wl" = 0 ]; then
        grep -nE '\b(atoi|atol|atof|strtod)[[:space:]]*\(' "$STRIPPED" 2>/dev/null \
        | while IFS=: read -r n rest; do emit "$f" "$n" CERT-INT32-C CWE-190 high "$rest"; done
      fi
    fi

    # 2. self-assign realloc: p = realloc(p, ...) -- normalized LHS equals first argument
    if [ "$FAMILY" = all -o "$FAMILY" = alloc ]; then
      grep -nE '[[:space:]]*=[[:space:]]*realloc[[:space:]]*\(' "$STRIPPED" 2>/dev/null \
      | while IFS=: read -r n rest; do
          lhs=$(printf '%s' "$rest" | sed -E 's/^.*([^A-Za-z0-9_.>-]+)([A-Za-z_][A-Za-z0-9_.>-]*)[[:space:]]*=.*$/\2/')
          arg=$(printf '%s' "$rest" | sed -E 's/.*realloc[[:space:]]*\(([^,()]*).*/\1/' | tr -d ' \t')
          if [ -n "$lhs" ] && [ "$lhs" = "$arg" ]; then
              emit "$f" "$n" CONTROLLED-ALLOC-SELFASSIGN CWE-401 high "$rest"
          fi
        done
    fi

    # 3. raw allocators outside the whitelist (free() is ownership teardown: allowed, ADR-014)
    if [ "$FAMILY" = all -o "$FAMILY" = alloc ]; then
      if [ "$wl" = 0 ]; then
        grep -nE '\b(malloc|calloc|realloc)[[:space:]]*\(' "$STRIPPED" 2>/dev/null \
        | while IFS=: read -r n rest; do emit "$f" "$n" CERT-MEM CWE-401 high "$rest"; done
      fi
    fi

    # 3b. allocation result used on the next non-blank line without a NULL check (CERT-MEM35-C)
    if [ "$FAMILY" = all -o "$FAMILY" = alloc ]; then
      if [ "$wl" = 0 ]; then
        awk -v SEP="$SEP" '
          {
            if (pending && $0 ~ /^[[:space:]]*$/) next
            if (pending) {
              if ($0 ~ /(^|[^A-Za-z0-9_])(memcpy|memmove|strcpy|strcat|strncpy|memset)[[:space:]]*\(/ && $0 !~ /(^|[^A-Za-z0-9_])if[[:space:]]*\(|NULL|!/) {
                printf "%s%s%s%s%s%s%s%s%s\n", pending_n, SEP, "CERT-MEM35-C", SEP, "CWE-476", SEP, "high", SEP, $0
              }
              pending = 0
            }
            if ($0 ~ /=.*(tm_calloc|tm_malloc|calloc|malloc)[[:space:]]*\(/ && $0 ~ /;[[:space:]]*$/) {
              pending = 1; pending_n = NR
            }
          }' "$STRIPPED" \
        | while IFS="$SEP" read -r n rule cwe sev rest; do emit "$f" "$n" "$rule" "$cwe" "$sev" "$rest"; done
      fi
    fi

    # 4. goto (PO10 note; BARR-C 1.7.c advisory - never blocks)
    if [ "$FAMILY" = all -o "$FAMILY" = ub-flow ]; then
      grep -nE '\bgoto[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[;:]' "$STRIPPED" 2>/dev/null \
      | while IFS=: read -r n rest; do emit "$f" "$n" PO10-FLOW-NO-GOTO none note "$rest"; done
    fi

    # 5. unbounded string APIs
    if [ "$FAMILY" = all -o "$FAMILY" = ints-parse ]; then
      grep -nE '\b(strcpy|strcat|sprintf|vsprintf)[[:space:]]*\(' "$STRIPPED" 2>/dev/null \
      | while IFS=: read -r n rest; do emit "$f" "$n" CERT-STR31-C CWE-120 high "$rest"; done
    fi

    # 6. BARR-C:2018 lexical gates + tab note (kit check.sh 5.2.b/1.7/8.5/3.5
    #    ported; keyword/API matches run on code with comments and string
    #    literals stripped; whole-comment lines and // barr-c:allow skip).
    if [ "$FAMILY" = all -o "$FAMILY" = ub-flow -o "$FAMILY" = barr-c ]; then
      awk -v SEP="$SEP" -v FAM="$FAMILY" '
        BEGIN { inblock = 0 }
        {
          raw = $0
          t = $0
          sub(/^[ \t]+/, "", t); sub(/[ \t]+$/, "", t)
          if (inblock) {
            idx = index(t, "*/")
            if (idx == 0) { next }   /* still inside the block comment */
            t = substr(t, idx + 2); inblock = 0
            sub(/^[ \t]+/, "", t)
          }
          if (t ~ /^\/\*[^*]*\*\//) { sub(/^\/\*[^*]*\*\//, "", t) }
          # Only treat /* as a comment opener when it is outside a
          # string/char literal (odd unescaped-quote count = inside).
          idx = index(t, "/*")
          if (idx > 0) {
            seg = substr(t, 1, idx - 1); qi = 1; qc = 0
            while (qi <= length(seg)) {
              chq = substr(seg, qi, 1)
              if (chq == "\\") { qi += 2; continue }
              if (chq == "\"" || chq == "\047") qc++
              qi++
            }
            if (qc % 2 == 0) { sub(/\/\*.*/, "", t); inblock = 1 }
          }
          if (t ~ /^(\/\/|\*|\/\*)/) next          # whole-comment line
          if (t ~ /barr-c:allow/) next             # reviewed exception hatch
          if (raw ~ /\t/ && (FAM == "all" || FAM == "barr-c")) printf "%s%s%s%s%s%s%s%s%s\n", NR, SEP, "BARRC-3.5.a", SEP, "none", SEP, "note", SEP, raw
          code = t
          gsub(/\/\*[^*]*\*\//, "", code)
          gsub(/\/\/.*/, "", code)
          gsub(/"[^"]*"/, "\"\"", code)
          if (code == "") next
          if (code ~ /(^|[^A-Za-z0-9_])(short|long)([^A-Za-z0-9_]|$)/)
              printf "%s%s%s%s%s%s%s%s%s\n", NR, SEP, "BARRC-5.2.b", SEP, "CWE-681", SEP, "note", SEP, raw
          if (code ~ /(^|[^A-Za-z0-9_])(auto|register)([^A-Za-z0-9_]|$)/)
              printf "%s%s%s%s%s%s%s%s%s\n", NR, SEP, "BARRC-1.7.a/b", SEP, "none", SEP, "medium", SEP, raw
          if ((FAM == "all" || FAM == "barr-c") && code ~ /(^|[^A-Za-z0-9_])(abort|exit|setjmp|longjmp)[ \t]*\(/)
              printf "%s%s%s%s%s%s%s%s%s\n", NR, SEP, "BARRC-8.5.b", SEP, "none", SEP, "low", SEP, raw
        }' "$f" \
      | while IFS="$SEP" read -r n rule cwe sev rest; do emit "$f" "$n" "$rule" "$cwe" "$sev" "$rest"; done
    fi

    # 6b. control characters (kit check.sh CTRL gate; no hatch - upstream is
    #     blocking here, so we block: high severity). LF ends lines and FF is
    #     the only other permitted non-printable (BARR-C 3.6.b).
    #     NOTE on CRLF: on Windows, CRT text mode makes grep/sed/awk blind to
    #     \r before \n (kit check.sh shares this blind spot), so 3.6.a is
    #     detected through od's raw byte view; 3.6.b is unaffected (other
    #     control bytes pass text mode untouched).
    if [ "$FAMILY" = all -o "$FAMILY" = barr-c ]; then
      crn=$(od -An -c "$f" 2>/dev/null | grep -o '\\r' | wc -l)
      if [ "$crn" -gt 0 ]; then
          emit "$f" 0 BARRC-3.6.a none high "$crn CR bytes (CRLF line endings; BARR-C 3.6.a requires LF)"
      fi
      LC_ALL=C grep -na "[$C_OTH]" "$f" 2>/dev/null \
      | while IFS=: read -r n rest; do emit "$f" "$n" BARRC-3.6.b none high "$rest"; done
    fi

    # 7. module naming (BARR-C 4.1.a/4.1.c/4.1.d), once per file
    if [ "$FAMILY" = all -o "$FAMILY" = barr-c ]; then
      b=$(basename "$f")
      case "$b" in *[!a-z0-9_.]*) emit "$f" 0 BARRC-4.1.a none note "$b" ;; esac
      case " assert.h complex.h ctype.h errno.h fenv.h float.h inttypes.h iso646.h limits.h locale.h math.h setjmp.h signal.h stdalign.h stdarg.h stdatomic.h stdbool.h stdckdint.h stddef.h stdint.h stdio.h stdlib.h stdnoreturn.h string.h tgmath.h threads.h time.h uchar.h wchar.h wctype.h " in
          *" $b "*) emit "$f" 0 BARRC-4.1.c none note "$b" ;;
      esac
      if grep -qE '(^|[^A-Za-z0-9_])main[[:space:]]*\(' "$STRIPPED" 2>/dev/null; then
          case "$b" in *main*) : ;; *) emit "$f" 0 BARRC-4.1.d none note "$b" ;; esac
      fi
    fi
done

# 8. module-name uniqueness in first 8 chars (BARR-C 4.1.b; dedupe stems first: .c/.h = one module)
if [ "$FAMILY" = all -o "$FAMILY" = barr-c ]; then
  for d in $(for f in $FILES; do basename "$f" | sed 's/\.[ch]$//'; done | sort -u | cut -c1-8 | sort | uniq -d); do
      hit=$(for f in $FILES; do x=$(basename "$f" | sed 's/\.[ch]$//'); [ "$(printf '%s' "$x" | cut -c1-8)" = "$d" ] && { printf '%s' "$f"; break; }; done)
      names=$(for f in $FILES; do x=$(basename "$f" | sed 's/\.[ch]$//'); [ "$(printf '%s' "$x" | cut -c1-8)" = "$d" ] && printf '%s ' "$x"; done)
      emit "$hit" 0 BARRC-4.1.b none note "modules collide in first 8 chars: $names"
  done
fi

cat "$TMP"
if grep -q '"severity":"high"\|"severity":"medium"' "$TMP"; then exit 1; fi
exit 0
