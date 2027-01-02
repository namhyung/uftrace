#ifndef UFTRACE_DARWIN_ENDIAN_H
#define UFTRACE_DARWIN_ENDIAN_H

#include <libkern/OSByteOrder.h>
#include <machine/endian.h>

#ifndef __BYTE_ORDER
#define __LITTLE_ENDIAN LITTLE_ENDIAN
#define __BIG_ENDIAN BIG_ENDIAN
#define __BYTE_ORDER BYTE_ORDER
#endif

#define htobe64(x) OSSwapHostToBigInt64(x)
#define be64toh(x) OSSwapBigToHostInt64(x)

#endif /* UFTRACE_DARWIN_ENDIAN_H */
