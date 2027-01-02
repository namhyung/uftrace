/*
 * This file is included at the beginning of every source file on macOS.
 *
 * Some system headers define macros with the same name as in uftrace.  Include
 * them first and drop the macros, then uftrace can define its own.
 */
#ifndef UFTRACE_DARWIN_COMPAT_H
#define UFTRACE_DARWIN_COMPAT_H

#include <mach/clock_types.h>
#include <sys/cdefs.h>
#include <sys/param.h>
#include <sys/queue.h>

#undef ALIGN
#undef LIST_HEAD
#undef MAX
#undef MIN
#undef NSEC_PER_MSEC
#undef NSEC_PER_SEC
#undef __used
#undef __weak

#endif /* UFTRACE_DARWIN_COMPAT_H */
