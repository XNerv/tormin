/* tormin — backend interface registry (internal).
 * tm_if is the registered table bundle (set via tormin_set_interfaces(),
 * defined in sources/tormin/tormin.c). Protocol code MUST refuse to run
 * when it is NULL: the library has no built-in OS/crypto implementation
 * (include/tormin/tormin.h section 2, ADR-013). */
#ifndef TORMIN_IFACES_H
#define TORMIN_IFACES_H
#include "tormin/tormin.h"

extern const tormin_interfaces * tm_if;

#endif
