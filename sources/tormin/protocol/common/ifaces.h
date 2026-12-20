/**
 * @file
 * @brief Backend interface registry: the single entry point to
 * embedder-supplied tables.
 * tm_if is the registered bundle of backend tables (transport, clock, store,
 * crypto, tls) bound by tormin_set_interfaces(); the library ships no
 * built-in OS or crypto implementation (ADR-013). Protocol code MUST refuse
 * to run while it is NULL - every dispatch site tests it before use. */
#ifndef TORMIN_IFACES_H
#define TORMIN_IFACES_H
#include "tormin/tormin.h"

/** @brief The one registered bundle of backend tables; NULL until
 * tormin_set_interfaces() accepts a complete one, and protocol code must
 * refuse to run while it is NULL. */
extern const tormin_interfaces * tm_if;

#endif
