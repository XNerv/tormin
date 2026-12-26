/**
 * @file
 * @brief Reference backend bundle: five reference tables in one struct.
 * Aggregates the Winsock transport, Windows clock, filesystem store, and
 * OpenSSL crypto and TLS tables into the bundle the CLI passes to
 * tormin_set_interfaces().
 * @par Invariants
 * The tables and bundle are const and are initialized statically. The bundle
 * and every table it names must outlive all calls through them because
 * tormin_set_interfaces() keeps their pointers (@ref tormin_interfaces).
 */
#include "tormin/tormin.h"

/**
 * @brief The five reference tables, in field order, for the CLI.
 * All five table pointers are required and non-NULL; optional callbacks retain
 * the optionality documented on the member tables.
 */
const tormin_interfaces tormin_interfaces_reference = {
    &tormin_transport_winsock, &tormin_clock_windows, &tormin_store_fs,
    &tormin_crypto_openssl, &tormin_tls_openssl};
