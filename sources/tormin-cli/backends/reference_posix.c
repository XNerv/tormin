#include "tormin/tormin.h"

const tormin_interfaces tormin_interfaces_reference = {
    &tormin_transport_posix, &tormin_clock_posix, &tormin_store_posix,
    &tormin_crypto_openssl, &tormin_tls_openssl};
