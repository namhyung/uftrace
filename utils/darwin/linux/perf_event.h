/*
 * Minimal perf event definitions to read data recorded on Linux.
 * Recording perf events is not supported on macOS.
 */
#ifndef UFTRACE_DARWIN_PERF_EVENT_H
#define UFTRACE_DARWIN_PERF_EVENT_H

#include <stdint.h>

struct perf_event_header {
	uint32_t type;
	uint16_t misc;
	uint16_t size;
};

#define PERF_RECORD_COMM 3
#define PERF_RECORD_EXIT 4
#define PERF_RECORD_FORK 7

#endif /* UFTRACE_DARWIN_PERF_EVENT_H */
