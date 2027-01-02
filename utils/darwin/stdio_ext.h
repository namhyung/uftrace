#ifndef UFTRACE_DARWIN_STDIO_EXT_H
#define UFTRACE_DARWIN_STDIO_EXT_H

#include <stdio.h>

/* this is just an optimization, ignore it */
#define FSETLOCKING_BYCALLER 0
#define __fsetlocking(fp, type)                                                                    \
	do {                                                                                       \
	} while (0)

#endif /* UFTRACE_DARWIN_STDIO_EXT_H */
