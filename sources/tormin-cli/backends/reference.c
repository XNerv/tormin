/**
 * @file
 * @brief Reference backend bundle: the five reference tables in one struct.
 * Aggregates the implementations under backends/ into the
 * tormin_interfaces the CLI hands to tormin_set_interfaces()
 * (include/tormin/tormin.h:819-843).
 * @par Invariants
 * Everything here is const: the externs at line 7-11 name tables defined
 * in the sibling backends and the bundle at line 13-15 is filled once by
 * static initialization, so no thread ever writes it at runtime. What has
 * to hold instead is lifetime - tormin_set_interfaces() keeps the
 * pointers, so this bundle and the five tables it names must outlive
 * every call the client makes (include/tormin/tormin.h:819-823). */
#include "tormin/tormin.h"

/** @brief The Winsock transport table, defined by transport/winsock.c. */
extern const tormin_transport tormin_transport_winsock;

/** @brief The QueryPerformanceCounter clock, defined by clock/win.c. */
extern const tormin_clock tormin_clock_windows;

/** @brief The filesystem store, defined by store/fs.c. */
extern const tormin_store tormin_store_fs;

/** @brief The OpenSSL crypto table, defined by crypto/openssl.c. */
extern const tormin_crypto tormin_crypto_openssl;

/** @brief The OpenSSL TLS table, defined by tls/openssl.c. */
extern const tormin_tls tormin_tls_openssl;

/** @brief The five reference tables, in field order, for the CLI.
 * Every member is required: the client calls through each table, so none
 * of the five pointers may be NULL (include/tormin/tormin.h:819-823). */
const tormin_interfaces tormin_interfaces_reference = {
    &tormin_transport_winsock, &tormin_clock_windows, &tormin_store_fs,
    &tormin_crypto_openssl, &tormin_tls_openssl};
