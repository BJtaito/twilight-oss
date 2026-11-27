#ifndef TWILIGHT_INTERNAL_H
#define TWILIGHT_INTERNAL_H

#include <stdio.h>

void tw_set_error(const char *message);
void tw_set_errno_error(void);
FILE *tw_open_utf8_path(const char *path_utf8);

#endif
