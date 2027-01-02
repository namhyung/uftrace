/* Minimal replacement of the glibc <link.h> for macOS. */
#ifndef UFTRACE_DARWIN_LINK_H
#define UFTRACE_DARWIN_LINK_H

#include <elf.h>
#include <stddef.h>

struct dl_phdr_info {
	Elf64_Addr dlpi_addr;
	const char *dlpi_name;
	const Elf64_Phdr *dlpi_phdr;
	Elf64_Half dlpi_phnum;
};

/* there's no ELF module in a process on macOS */
static inline int dl_iterate_phdr(int (*callback)(struct dl_phdr_info *, size_t, void *),
				  void *data)
{
	return 0;
}

#endif /* UFTRACE_DARWIN_LINK_H */
