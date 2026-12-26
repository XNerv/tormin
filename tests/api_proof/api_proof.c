#include <stdio.h>
#include "tormin/tormin.h"

int
main (void)
{
    if (printf("%s\n", tormin_version()) < 0)
        return 1;
    if (tormin_set_interfaces(&tormin_interfaces_reference))
        return 2;
    return tormin_init() ? 1 : 0;
}
