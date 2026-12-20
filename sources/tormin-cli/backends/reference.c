/* tormin reference backend bundle.
 * Aggregates the reference implementations under backends/ into one
 * tormin_interfaces for tormin_set_interfaces() (see the extern declaration
 * in include/tormin/tormin.h section 2). */
#include "tormin/tormin.h"

extern const tormin_transport tormin_transport_winsock;
extern const tormin_clock     tormin_clock_windows;
extern const tormin_store     tormin_store_fs;
extern const tormin_crypto    tormin_crypto_openssl;
extern const tormin_tls       tormin_tls_openssl;

const tormin_interfaces tormin_interfaces_reference = {
    &tormin_transport_winsock, &tormin_clock_windows, &tormin_store_fs,
    &tormin_crypto_openssl, &tormin_tls_openssl};
