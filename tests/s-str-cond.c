#include <stddef.h>

__attribute__((noinline)) int foo(const char *s, double d)
{
	return (s ? s[0] : 0) + (int)(d * 100);
}

int main(void)
{
	int ret = 0;

	ret += foo("hello", 3.14);
	ret += foo("hi", 2.5);
	ret += foo(NULL, 1.25);

	return ret == ('h' + 314 + 'h' + 250 + 125) ? 0 : 1;
}
