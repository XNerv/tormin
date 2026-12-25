/**
 * @file
 * @brief Backend interface registry: the single entry point to
 * embedder-supplied tables.
 * tm_if is the registered bundle of backend tables (transport, clock, store,
 * crypto, tls) bound by tormin_set_interfaces(); the library ships no
 * built-in OS or crypto implementation (ADR-013). Protocol code MUST refuse
 * to run while it is NULL - every dispatch site tests it before use. The
 * caller retains ownership of the bundle and its tables, which must remain
 * valid while they are used.
 */
#ifndef TORMIN_IFACES_H
#define TORMIN_IFACES_H
#include "tormin/tormin.h"

/**
 * @brief The registered bundle of backend tables; initially NULL. A successful
 * tormin_set_interfaces() call validates all five required tables and stores
 * the caller's pointer; later successful calls may replace it. Protocol code
 * must refuse to run while this is NULL.
 */
extern const tormin_interfaces * tm_if;

#endif
