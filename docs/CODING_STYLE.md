# Coding style

One standard, mechanically enforced: K&R C, 4-space indent, 96-column
limit, formatting owned by clang-format 19 with the repository's
.clang-format file. To format a file (or the tree):

    clang-format -i (Get-ChildItem sources,include -Recurse -Include *.c,*.h) include/tormin/*.h

Human rules clang-format cannot enforce:

1. One statement per line. No "tm_buf b; tm_buf_init(&b);" squeezes.
2. Braces always, even for one-liner bodies; else/case never inline.
3. Blank line between logical blocks; exactly one is allowed, never two.
4. Comments sit above the code they explain; trailing comments only for
   one-word clarifications. Spec citations keep the page on the same
   visual line (clang-format reflows prose, not links).
5. Functions: locals first (one per line, initialized), then the body;
   early-return on error before any allocation side effects; every
   allocation's failure path frees what the function already owns.
6. Declaring pointers as 'uint8_t *p' (asterisk binds to the name);
   parameters that receive buffers keep const where possible.
7. Order within a file: file banner with spec citations, includes,
   constants, types, forward declarations, static helpers, public
   functions (roughly call-graph order, top-down).
8. No goto, no labels, anywhere in the tree. Structure error paths
   instead: allocation-free check helpers with early returns, or one
   cleanup block run exactly once by a wrapper. The do{...}while(0) +
   break idiom is the standard for multi-step blocks (where break would
   exit the wrong scope - inside a loop or switch - use a local bail
   flag instead). The CI greps for goto and fails the build on a hit.
9. No tabs, no trailing whitespace, no lines over 96 columns
   (string literals that must stay long carry a trailing //ok comment
   only where splitting would change bytes).

10. Public surface is include/tormin/tormin.h alone: opaque types, C99
    stdint/stddef only, no OpenSSL, no sockets, no wire structs. New
    functionality lands behind that header; everything else stays in
    headers beside the module implementation under sources/tormin/protocol/.
    scripts/api_proof.ps1 enforces it.
