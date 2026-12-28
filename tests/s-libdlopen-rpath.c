#include <dlfcn.h>
#include <stddef.h>

int load_rpath_lib(int n)
{
	void *handle;
	int (*sym)(int);

	handle = dlopen("libnested_rpath_lib.so", RTLD_LAZY);
	if (!handle || dlerror() != NULL)
		return -1;

	sym = dlsym(handle, "lib_a");
	if (!sym) {
		dlclose(handle);
		return -1;
	}
	sym(n);
	dlclose(handle);

	return 0;
}
