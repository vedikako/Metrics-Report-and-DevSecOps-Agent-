#ifndef METRICS_META_UNITS_H
#define METRICS_META_UNITS_H

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Writes the units object, braces included, with no trailing comma. */
int meta_write_units_object(FILE *fp);

#ifdef __cplusplus
}
#endif

#endif
