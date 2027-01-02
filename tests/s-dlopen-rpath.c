#include <dlfcn.h>
#include <stddef.h>

extern int load_rpath_lib(int n);

int main(void)
{
	return load_rpath_lib(1);
}
