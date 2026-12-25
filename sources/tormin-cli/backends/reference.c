/**
 * @file
 * @brief Reference backend bundle: five reference tables in one struct.
 * Aggregates the implementations under backends/ into the tormin_interfaces
 * that the CLI passes to tormin_set_interfaces()
 * (include/tormin/tormin.h).
 * @par Invariants
 * The tables and bundle are const and are initialized statically. The bundle
 * and every table it names must outlive all calls through them because
 * tormin_set_interfaces() keeps their pointers
 * (include/tormin/tormin.h).
 */
#include "tormin/tormin.h"

/**
 * @brief The Winsock transport table, defined by backends/transport/winsock.c.
 */
extern const tormin_transport tormin_transport_winsock;

/**
 * @brief The QueryPerformanceCounter clock, defined by backends/clock/win.c.
 */
extern const tormin_clock tormin_clock_windows;

/**
 * @brief The filesystem store, defined by backends/store/fs.c.
 */
extern const tormin_store tormin_store_fs;

/**
 * @brief The OpenSSL crypto table, defined by backends/crypto/openssl.c.
 */
extern const tormin_crypto tormin_crypto_openssl;

/**
 * @brief The OpenSSL TLS table, defined by backends/tls/openssl.c.
 */
extern const tormin_tls tormin_tls_openssl;

/**
 * @brief The five reference tables, in field order, for the CLI.
 * All five table pointers are required and non-NULL; optional callbacks retain
 * the optionality documented in include/tormin/tormin.h.
 */
const tormin_interfaces tormin_interfaces_reference = {
    &tormin_transport_winsock, &tormin_clock_windows, &tormin_store_fs,
    &tormin_crypto_openssl, &tormin_tls_openssl};
