# Tor protocol implementation

This directory contains the implementation of the Tor protocols.
Each subdirectory is named after the torspec book it implements
(vendored read-only at `docs/torspec/spec/`); `common/` holds the
cross-book pieces (wire-constant registry, utilities, transport).

See `docs/spec-map.md` for the module-to-specification anchors.

The code here is pure C99: OS and crypto work happens only through the
backend interfaces declared in `include/tormin/tormin.h` section 2
(ADR-013); reference implementations live in `sources/tormin-cli/backends/`.
