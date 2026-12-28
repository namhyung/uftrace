#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char *argv[])
{
	void *handle;
	int (*sym)(int);
	int n = 1;

	if (argc > 1)
		n = atoi(argv[1]);

	/* DSO in sublib/ resolved via main executable's DT_RUNPATH ($ORIGIN/sublib) */
	handle = dlopen("libdlopen_runpath.so", RTLD_LAZY);
	if (!handle || dlerror() != NULL)
		return -1;

	sym = dlsym(handle, "load_nested");
	if (!sym)
		return -1;
	if (sym(n) < 0)
		return -1;
	dlclose(handle);

	/* resolved via $ORIGIN directly inside dlopen() filename */
	handle = dlopen("$ORIGIN/sublib/liborigin_test_lib.so", RTLD_LAZY);
	if (!handle || dlerror() != NULL)
		return -1;

	sym = dlsym(handle, "lib_a");
	if (!sym)
		return -1;
	sym(n);
	dlclose(handle);

	return 0;
}
