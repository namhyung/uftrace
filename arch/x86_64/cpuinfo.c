#include <stdio.h>
#include <string.h>

#ifdef __APPLE__
#include <sys/sysctl.h>

int arch_fill_cpuinfo_model(int fd)
{
	char brand[256];
	size_t len = sizeof(brand);

	if (sysctlbyname("machdep.cpu.brand_string", brand, &len, NULL, 0) < 0)
		return -1;

	dprintf(fd, "cpuinfo:desc=%s\n", brand);
	return 0;
}
#else /* !__APPLE__ */
int arch_fill_cpuinfo_model(int fd)
{
	char buf[1024];
	FILE *fp;
	int ret = -1;

	fp = fopen("/proc/cpuinfo", "r");
	if (fp == NULL)
		return -1;

	while (fgets(buf, sizeof(buf), fp) != NULL) {
		if (!strncmp(buf, "model name\t:", 12)) {
			dprintf(fd, "cpuinfo:desc=%s", &buf[13]);
			ret = 0;
			break;
		}
	}
	fclose(fp);
	return ret;
}
#endif /* !__APPLE__ */
