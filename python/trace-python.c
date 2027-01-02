/*
 * python extension module to trace python functions for uftrace
 *
 * Copyright (C) 2023,  Namhyung Kim <namhyung@gmail.com>
 *
 * Released under the GPL v2.
 */

#undef _XOPEN_SOURCE
#undef _POSIX_C_SOURCE
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#if PY_VERSION_HEX >= 0x03090000 && PY_VERSION_HEX < 0x030B0000
#include <frameobject.h>
#endif

#include <fcntl.h>
#include <fnmatch.h>
#include <pthread.h>
#include <regex.h>
#include <stdint.h>
#include <sys/mman.h>

#include "uftrace.h"
#include "utils/arch.h"
#include "utils/filter.h"
#include "utils/list.h"
#include "utils/rbtree.h"
#include "utils/shmem.h"
#include "utils/symbol.h"
#include "utils/utils.h"

/* RB tree of python_symbol to map code object to address */
static struct rb_root code_tree = RB_ROOT;

/* protect code_tree, symtab, dbg_info, filters, and shutdown state */
static pthread_rwlock_t code_lock = PTHREAD_RWLOCK_INITIALIZER;
static bool tracing_finished;

/* name of the python script file it's running */
static char *main_file;

/* pathname where the main python script is loaded from */
static char *main_dir;

/* length of the main_dir (for comparison) */
static int main_dir_len;

/* initial size of the symbol table and unit size for increment */
#define UFTRACE_PYTHON_SYMTAB_SIZE (1 * 1024 * 1024)

/* name of the shared memory region for symbol table: /uftrace-python-PID */
static char uftrace_shmem_name[32];

/* name of the shared memory region for debug info : /uftrace-python-dbg-PID */
static char uftrace_shmem_dbg_name[32];

/* file descriptor of the symbol table in a shared memory */
static int uftrace_shmem_fd;

/* file descriptor of the debug info table in a shared memory */
static int uftrace_shmem_dbg_fd;

/* current symbol table size */
static unsigned int uftrace_symtab_size;

/* current debug info table size */
static unsigned int uftrace_dbginfo_size;

/* whether it should collect srcline info */
static bool need_dbg_info = true;

/* maintain a symbol table for .sym file */
static union uftrace_python_symtab *symtab;

/* just to maintain the same symbols for .dbg file */
static union uftrace_python_symtab *dbg_info;

/* symbol table entry to maintain mappings from code to addr */
struct uftrace_python_symbol {
	struct rb_node node;
	char *name;
	uint32_t addr;
	uint32_t flag;
};

/* struct uftrace_python_symbol flags */
#define UFT_PYSYM_F_LIBCALL (1U << 0)

/* linked list of filter names */
static LIST_HEAD(filters);

/* filter entry - currently function filters supported only */
struct uftrace_python_filter {
	struct list_head list;
	struct uftrace_pattern p;
	enum filter_mode mode;
};

/* global filter mode (read-only after init_filters) */
static enum filter_mode filter_mode;

/* per-thread filter state - depth and time filters are handled in libmcount */
static __thread int filter_count_in;
static __thread int filter_count_out;

/* control tracing of library calls (like python standard library) */
enum uftrace_python_libcall_mode {
	UFT_PY_LIBCALL_NONE,
	UFT_PY_LIBCALL_SINGLE,
	UFT_PY_LIBCALL_NESTED,
};

/* global libcall state */
static enum uftrace_python_libcall_mode libcall_mode = UFT_PY_LIBCALL_SINGLE;

/* per-thread call depth to ignore unpaired outer-frame returns */
static __thread int trace_depth;

/* functions in libmcount.so */
static void (*cygprof_enter)(unsigned long child, unsigned long parent);
static void (*cygprof_exit)(unsigned long child, unsigned long parent);

#ifndef UNIT_TEST
/* dummy arch ops just for build */
const struct uftrace_arch_ops uftrace_arch_ops = {};
#endif

/* execute compiled code object with C-level profiling enabled */
static PyObject *uftrace_run(PyObject *self, PyObject *args);

/* one-shot threading.setprofile() hook to install C-level profiler */
static PyObject *uftrace_thread_init(PyObject *self, PyObject *args);

/* install and restore _thread.start_new_thread() wrapper */
static PyObject *uftrace_hook_thread(PyObject *self, PyObject *args);
static PyObject *uftrace_unhook_thread(PyObject *self, PyObject *args);

static __attribute__((used)) PyMethodDef uftrace_py_methods[] = {
	{ "run", uftrace_run, METH_VARARGS, PyDoc_STR("run compiled python code with uftrace.") },
	{ "thread_init", uftrace_thread_init, METH_VARARGS,
	  PyDoc_STR("enable C-level uftrace profiling on a new thread.") },
	{ "hook_thread", uftrace_hook_thread, METH_NOARGS,
	  PyDoc_STR("hook _thread.start_new_thread for uftrace.") },
	{ "unhook_thread", uftrace_unhook_thread, METH_NOARGS,
	  PyDoc_STR("restore original _thread.start_new_thread.") },
	{ NULL, NULL, 0, NULL },
};

static void find_cygprof_funcs(const char *filename, unsigned long base_addr)
{
	struct uftrace_elf_data elf;
	struct uftrace_elf_iter iter;

	if (elf_init(filename, &elf) < 0)
		return;

	elf_for_each_shdr(&elf, &iter) {
		if (iter.shdr.sh_type == SHT_SYMTAB)
			break;
	}

	elf_for_each_symbol(&elf, &iter) {
		char *name = elf_get_name(&elf, &iter, iter.sym.st_name);

		if (!strcmp(name, "__cyg_profile_func_enter"))
			cygprof_enter = (void *)(intptr_t)(iter.sym.st_value + base_addr);
		if (!strcmp(name, "__cyg_profile_func_exit"))
			cygprof_exit = (void *)(intptr_t)(iter.sym.st_value + base_addr);
	}

	elf_finish(&elf);
}

static void find_libmcount_funcs(void)
{
	char *line = NULL;
	size_t len = 0;
	FILE *fp = fopen("/proc/self/maps", "r");

	if (fp == NULL)
		return;

	while (getline(&line, &len, fp) != -1) {
		unsigned long start, end;
		char prot[5];
		char path[PATH_MAX];

		if (sscanf(line, "%lx-%lx %s %*x %*x:%*x %*d %s\n", &start, &end, prot, path) != 4)
			continue;

		if (strncmp(basename(path), "libmcount", 9))
			continue;

		find_cygprof_funcs(path, start);
		break;
	}

	free(line);
	fclose(fp);
}

static void init_symtab(void)
{
	snprintf(uftrace_shmem_name, sizeof(uftrace_shmem_name), "%s%d",
		 UFTRACE_PYTHON_SHMEM_PREFIX, getpid());

	uftrace_shmem_fd = uftrace_shmem_open(uftrace_shmem_name, O_RDWR | O_CREAT | O_TRUNC,
					      UFTRACE_SHMEM_PERMISSION_MODE);
	if (uftrace_shmem_fd < 0)
		pr_err("failed to open shared memory for %s", uftrace_shmem_name);

	if (ftruncate(uftrace_shmem_fd, UFTRACE_PYTHON_SYMTAB_SIZE) < 0)
		pr_err("failed to allocate the shared memory for %s", uftrace_shmem_name);

	symtab = mmap(NULL, UFTRACE_PYTHON_SYMTAB_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED,
		      uftrace_shmem_fd, 0);
	if (symtab == MAP_FAILED)
		pr_err("failed to mmap shared memory for %s", uftrace_shmem_name);

	symtab->count = 0;
	symtab->offset = UFTRACE_PYTHON_SYMTAB_HDRSZ; /* reserve some area for the header */

	uftrace_symtab_size = UFTRACE_PYTHON_SYMTAB_SIZE;
}

static uint32_t get_new_sym_addr(const char *name, bool is_libcall)
{
	union uftrace_python_symtab old_hdr, new_hdr, tmp_hdr;
	char *data = (void *)symtab;
	int entry_size = strlen(name) + 20; /* addr(16) + spaces(2) + type(1) + newline(1) */

	old_hdr.val = symtab->val;

	/* this loop is needed to handle concurrent updates for multi-processing */
	while (true) {
		new_hdr.count = old_hdr.count + 1;
		new_hdr.offset = old_hdr.offset + entry_size;

		/* atomic update of header (count + offset) */
		tmp_hdr.val = __sync_val_compare_and_swap(&symtab->val, old_hdr.val, new_hdr.val);
		if (tmp_hdr.val == old_hdr.val)
			break;

		old_hdr.val = tmp_hdr.val;
	}

	if (new_hdr.offset >= uftrace_symtab_size) {
		unsigned new_symtab_size = uftrace_symtab_size + UFTRACE_PYTHON_SYMTAB_SIZE;

		pr_dbg("try to increase the shared memory for %s (new size=%uMB)\n",
		       uftrace_shmem_name, new_symtab_size / (1024 * 1024));

		/* increase the file size */
		if (ftruncate(uftrace_shmem_fd, new_symtab_size) < 0)
			pr_err("failed to resize the shared memory for %s", uftrace_shmem_name);

		/* remap the symbol table, this might result in a new address  */
		data = mremap(symtab, uftrace_symtab_size, new_symtab_size, MREMAP_MAYMOVE);
		if (data == MAP_FAILED)
			pr_err("failed to mmap shared memory for %s", uftrace_shmem_name);

		/* update the address and size of the symbol table */
		symtab = (void *)data;
		uftrace_symtab_size = new_symtab_size;
	}

	/* add the symbol table contents (in the old format) */
	snprintf(data + old_hdr.offset, entry_size + 1, "%016x %c %s\n", new_hdr.count,
		 is_libcall ? 'P' : 'T', name);
	return new_hdr.count;
}

static void write_symtab(const char *dirname)
{
	char *filename = NULL;
	FILE *fp;
	void *buf = (void *)symtab;
	unsigned len;

	if (symtab == NULL)
		return;

	xasprintf(&filename, "%s/%s.sym", dirname, UFTRACE_PYTHON_SYMTAB_NAME);

	fp = fopen(filename, "w");
	free(filename);
	if (fp == NULL) {
		pr_warn("writing symbol table of python program failed: %m");
		return;
	}

	pr_dbg("writing the python symbol table (count=%u)\n", symtab->count);

	/* update the header comment */
	len = fprintf(fp, "# symbols: %u\n", symtab->count);
	len += fprintf(fp, "# path name: %s\n", UFTRACE_PYTHON_SYMTAB_NAME);
	len += fprintf(fp, "#%*s\n", UFTRACE_PYTHON_SYMTAB_HDRSZ - 2 - len, "");

	if (len != UFTRACE_PYTHON_SYMTAB_HDRSZ)
		pr_warn("symbol header size should be %d: %u", UFTRACE_PYTHON_SYMTAB_HDRSZ, len);

	/* copy rest of the shmem buffer to the file */
	buf += UFTRACE_PYTHON_SYMTAB_HDRSZ;
	len = symtab->offset - UFTRACE_PYTHON_SYMTAB_HDRSZ;

	while (len) {
		int size = fwrite(buf, 1, len, fp);

		if (size < 0)
			pr_err("failed to write python symbol file");

		len -= size;
		buf += size;
	}

	/* special symbol needed for the old symbol file format */
	fprintf(fp, "%016x %c %s\n", symtab->count + 1, '?', "__sym_end");
	fclose(fp);

	munmap(symtab, uftrace_symtab_size);
	symtab = NULL;
	close(uftrace_shmem_fd);
	uftrace_shmem_unlink(uftrace_shmem_name);
}

static void init_dbginfo(void)
{
	snprintf(uftrace_shmem_dbg_name, sizeof(uftrace_shmem_dbg_name), "%s%d",
		 UFTRACE_PYTHON_SHMEM_DBG_PREFIX, getpid());

	uftrace_shmem_dbg_fd = uftrace_shmem_open(
		uftrace_shmem_dbg_name, O_RDWR | O_CREAT | O_TRUNC, UFTRACE_SHMEM_PERMISSION_MODE);
	if (uftrace_shmem_dbg_fd < 0)
		pr_err("failed to open shared memory for %s", uftrace_shmem_dbg_name);

	if (ftruncate(uftrace_shmem_dbg_fd, UFTRACE_PYTHON_SYMTAB_SIZE) < 0)
		pr_err("failed to allocate the shared memory for %s", uftrace_shmem_dbg_name);

	dbg_info = mmap(NULL, UFTRACE_PYTHON_SYMTAB_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED,
			uftrace_shmem_dbg_fd, 0);
	if (dbg_info == MAP_FAILED)
		pr_err("failed to mmap shared memory for %s", uftrace_shmem_dbg_name);

	dbg_info->count = 0;
	dbg_info->offset = UFTRACE_PYTHON_SYMTAB_HDRSZ; /* reserve some area for the header */

	uftrace_dbginfo_size = UFTRACE_PYTHON_SYMTAB_SIZE;
}

static void update_dbg_info(const char *name, uint64_t addr, const char *file, int line)
{
	union uftrace_python_symtab old_hdr, new_hdr, tmp_hdr;
	char *data = (void *)dbg_info;
	char *buf = NULL;
	int entry_size = xasprintf(&buf, "F: %" PRIx64 " %s\nL: %d %s\n", addr, name, line, file);

	old_hdr.val = dbg_info->val;

	/* this loop is needed to handle concurrent updates for multi-processing */
	while (true) {
		new_hdr.count = old_hdr.count + 1;
		new_hdr.offset = old_hdr.offset + entry_size;

		/* atomic update of header (count + offset) */
		tmp_hdr.val = __sync_val_compare_and_swap(&dbg_info->val, old_hdr.val, new_hdr.val);
		if (tmp_hdr.val == old_hdr.val)
			break;

		old_hdr.val = tmp_hdr.val;
	}

	if (new_hdr.offset >= uftrace_dbginfo_size) {
		unsigned new_dbginfo_size = uftrace_dbginfo_size + UFTRACE_PYTHON_SYMTAB_SIZE;

		pr_dbg("try to increase the shared memory for %s (new size=%uMB)\n",
		       uftrace_shmem_dbg_name, new_dbginfo_size / (1024 * 1024));

		/* increase the file size */
		if (ftruncate(uftrace_shmem_dbg_fd, new_dbginfo_size) < 0)
			pr_err("failed to resize the shared memory for %s", uftrace_shmem_dbg_name);

		/* remap the debug info, this might result in a new address  */
		data = mremap(dbg_info, uftrace_dbginfo_size, new_dbginfo_size, MREMAP_MAYMOVE);
		if (data == MAP_FAILED)
			pr_err("failed to mmap shared memory for %s", uftrace_shmem_dbg_name);

		/* update the address and size of the debug info table */
		dbg_info = (void *)data;
		uftrace_dbginfo_size = new_dbginfo_size;
	}

	/* add the debug info file contents */
	snprintf(data + old_hdr.offset, entry_size + 1, "%s", buf);
	free(buf);
}

static void write_dbginfo(const char *dirname)
{
	char *filename = NULL;
	FILE *fp;
	void *buf = (void *)dbg_info;
	unsigned len = 0;

	if (dbg_info == NULL)
		return;

	xasprintf(&filename, "%s/%s.dbg", dirname, UFTRACE_PYTHON_SYMTAB_NAME);

	fp = fopen(filename, "w");
	free(filename);
	if (fp == NULL) {
		pr_warn("writing debug info of python program failed: %m");
		return;
	}

	pr_dbg("writing the python debug info (count=%u)\n", dbg_info->count);

	/* update the header comment */
	len += fprintf(fp, "# path name: %s\n", UFTRACE_PYTHON_SYMTAB_NAME);
	len += fprintf(fp, "#%*s\n", UFTRACE_PYTHON_SYMTAB_HDRSZ - 2 - len, "");

	if (len != UFTRACE_PYTHON_SYMTAB_HDRSZ)
		pr_warn("debug info header size should be %d: %u", UFTRACE_PYTHON_SYMTAB_HDRSZ,
			len);

	/* copy rest of the shmem buffer to the file */
	buf += UFTRACE_PYTHON_SYMTAB_HDRSZ;
	len = dbg_info->offset - UFTRACE_PYTHON_SYMTAB_HDRSZ;

	while (len) {
		int size = fwrite(buf, 1, len, fp);

		if (size < 0)
			pr_err("failed to write python symbol file");

		len -= size;
		buf += size;
	}

	fclose(fp);

	munmap(dbg_info, uftrace_dbginfo_size);
	dbg_info = NULL;
	close(uftrace_shmem_dbg_fd);
	uftrace_shmem_unlink(uftrace_shmem_dbg_name);
}

static void init_filters(void)
{
	char *filter_str = getenv("UFTRACE_FILTER");
	char *pattern_str = getenv("UFTRACE_PATTERN");
	enum uftrace_pattern_type ptype = PATT_REGEX;
	struct strv fsv = STRV_INIT;
	char *str;
	int i;

	if (filter_str == NULL) {
		filter_mode = FILTER_MODE_NONE;
		return;
	}

	if (pattern_str) {
		if (!strcmp(pattern_str, "glob"))
			ptype = PATT_GLOB;
		else if (!strcmp(pattern_str, "simple"))
			ptype = PATT_SIMPLE;
	}

	filter_mode = FILTER_MODE_OUT;
	strv_split(&fsv, filter_str, ";");
	strv_for_each(&fsv, str, i) {
		struct uftrace_python_filter *filter;

		filter = xmalloc(sizeof(*filter));
		if (*str == '!') {
			filter->mode = FILTER_MODE_OUT;
			str++;
		}
		else {
			filter->mode = FILTER_MODE_IN;
			filter_mode = FILTER_MODE_IN;
		}

		if (strpbrk(str, REGEX_CHARS))
			filter->p.type = ptype;
		else
			filter->p.type = PATT_SIMPLE;

		filter->p.patt = xstrdup(str);
		if (filter->p.type == PATT_REGEX)
			regcomp(&filter->p.re, filter->p.patt, REG_NOSUB | REG_EXTENDED);

		list_add_tail(&filter->list, &filters);
	}
	strv_free(&fsv);
}

static bool match_filter(struct uftrace_python_filter *filter, const char *fname)
{
	switch (filter->p.type) {
	case PATT_SIMPLE:
		return !strcmp(filter->p.patt, fname);
	case PATT_REGEX:
		return !regexec(&filter->p.re, fname, 0, NULL, 0);
	case PATT_GLOB:
		return !fnmatch(filter->p.patt, fname, 0);
	default:
		return false;
	}
}

/* returns true if the current event should be skipped */
static bool apply_filters(bool is_entry, struct uftrace_python_symbol *sym)
{
	struct uftrace_python_filter *filter;
	int delta = is_entry ? 1 : -1;

	list_for_each_entry(filter, &filters, list) {
		if (!match_filter(filter, sym->name))
			continue;

		if (filter->mode == FILTER_MODE_IN)
			filter_count_in += delta;
		else if (filter->mode == FILTER_MODE_OUT)
			filter_count_out += delta;
		break;
	}
	if (list_no_entry(filter, &filters, list))
		filter = NULL;

	if (filter_count_out > 0)
		return true;

	if (filter && filter->mode == FILTER_MODE_OUT && !is_entry)
		return true;

	if (filter_mode == FILTER_MODE_IN) {
		if (filter_count_in > 0)
			return false;

		if (filter && filter->mode == FILTER_MODE_IN && !is_entry)
			return false;

		return true;
	}
	return false;
}

static void remove_filters(void)
{
	struct uftrace_python_filter *filter, *tmp;

	list_for_each_entry_safe(filter, tmp, &filters, list) {
		list_del(&filter->list);

		if (filter->p.type == PATT_REGEX)
			regfree(&filter->p.re);
		free(filter->p.patt);
		free(filter);
	}
}

static bool can_trace(bool caller_is_libcall, struct uftrace_python_symbol *sym)
{
	/* always trace functions in the main module */
	if ((sym->flag & UFT_PYSYM_F_LIBCALL) == 0)
		return true;

	if (libcall_mode == UFT_PY_LIBCALL_NONE)
		return false;
	if (libcall_mode == UFT_PY_LIBCALL_NESTED)
		return true;

	/* allow single-depth libcalls only (direct child of non-libcall) */
	return !caller_is_libcall;
}

static void atfork_prepare(void)
{
	pthread_rwlock_wrlock(&code_lock);
}

static void atfork_parent(void)
{
	pthread_rwlock_unlock(&code_lock);
}

static void atfork_child(void)
{
	pthread_rwlock_init(&code_lock, NULL);
}

static void register_atfork(void)
{
	pthread_atfork(atfork_prepare, atfork_parent, atfork_child);
}

static void init_uftrace(void)
{
	static pthread_once_t atfork_once = PTHREAD_ONCE_INIT;
	const char *libcall = getenv("UFTRACE_PY_LIBCALL");
	const char *pymain = getenv("UFTRACE_PYMAIN");
	char *p;

	/* check if it's loaded in a uftrace session */
	if (getenv("UFTRACE_SHMEM") == NULL)
		return;

	pthread_once(&atfork_once, register_atfork);

	if (getenv("UFTRACE_DEBUG")) {
		debug = 1;
		dbg_domain[DBG_UFTRACE] = 1;
	}

	if (getenv("UFTRACE_SRCLINE"))
		need_dbg_info = true;

	/* UFTRACE_PYMAIN was set in uftrace.py. */
	if (pymain != NULL) {
		main_file = xstrdup(pymain);
		/* main_dir keeps the dirname of the main file */
		if (main_file[0] != '/')
			main_dir = realpath(main_file, NULL);
		else
			main_dir = xstrdup(main_file);
		/* get dirname of main_file */
		p = strrchr(main_dir, '/');
		if (p && p != main_dir)
			*p = '\0';
		main_dir_len = strlen(main_dir);
		pr_dbg2("main module is loaded from: %s\n", main_dir);
	}

	if (libcall != NULL) {
		if (!strcmp(libcall, "NONE"))
			libcall_mode = UFT_PY_LIBCALL_NONE;
		if (!strcmp(libcall, "NESTED"))
			libcall_mode = UFT_PY_LIBCALL_NESTED;
	}

	init_symtab();
	if (need_dbg_info)
		init_dbginfo();

	find_libmcount_funcs();
	init_filters();
}

/* due to Python API usage, we need to exclude this part for unit testing. */
#ifndef UNIT_TEST

/* this is called during GC traversal */
static int uftrace_py_traverse(PyObject *m, visitproc visit, void *arg)
{
	/* do nothing for now */
	return 0;
}

/* this is called before the module is deallocated */
static int uftrace_py_clear(PyObject *m)
{
	/* do nothing for now */
	return 0;
}

static void uftrace_py_free(void *arg)
{
	/* do nothing for now */
}

static struct PyModuleDef uftrace_module = {
	PyModuleDef_HEAD_INIT,
	UFTRACE_PYTHON_MODULE_NAME,
	PyDoc_STR("C extension module to trace python functions with uftrace"),
	0,
	uftrace_py_methods,
	NULL, /* slots */
	uftrace_py_traverse,
	uftrace_py_clear,
	uftrace_py_free,
};

static bool is_string_type(PyObject *utf8)
{
	return PyUnicode_Check(utf8);
}

static char *get_c_string(PyObject *utf8)
{
	return (char *)PyUnicode_AsUTF8(utf8);
}

static PyObject *get_frame_code(PyFrameObject *frame)
{
#if PY_VERSION_HEX >= 0x03090000
	return (PyObject *)PyFrame_GetCode(frame);
#else
	return PyObject_GetAttrString((PyObject *)frame, "f_code");
#endif
}

static PyObject *get_frame_globals(PyFrameObject *frame)
{
#if PY_VERSION_HEX >= 0x030B0000
	return PyFrame_GetGlobals(frame);
#else
	return PyObject_GetAttrString((PyObject *)frame, "f_globals");
#endif
}

static PyFrameObject *get_frame_back(PyFrameObject *frame)
{
#if PY_VERSION_HEX >= 0x03090000
	return PyFrame_GetBack(frame);
#else
	PyObject *back = PyObject_GetAttrString((PyObject *)frame, "f_back");

	if (back == NULL) {
		PyErr_Clear();
		return NULL;
	}
	if (back == Py_None) {
		Py_DECREF(back);
		return NULL;
	}
	return (PyFrameObject *)back;
#endif
}

/* code object extra slot index for O(1) symbol lookup */
static Py_ssize_t code_extra_idx = -1;

static void init_code_extra(void)
{
	if (code_extra_idx >= 0)
		return;

#if PY_VERSION_HEX >= 0x030C0000
	code_extra_idx = PyUnstable_Eval_RequestCodeExtraIndex(NULL);
#elif PY_VERSION_HEX >= 0x03060000
	code_extra_idx = _PyEval_RequestCodeExtraIndex(NULL);
#endif
}

static struct uftrace_python_symbol *get_code_cached_sym(PyObject *code)
{
	void *extra = NULL;

	if (code_extra_idx < 0)
		return NULL;

#if PY_VERSION_HEX >= 0x030C0000
#if defined(Py_GIL_DISABLED) && PY_VERSION_HEX < 0x030F0000
	pthread_rwlock_rdlock(&code_lock);
	if (PyUnstable_Code_GetExtra(code, code_extra_idx, &extra) < 0) {
		PyErr_Clear();
		extra = NULL;
	}
	pthread_rwlock_unlock(&code_lock);
#else
	if (PyUnstable_Code_GetExtra(code, code_extra_idx, &extra) < 0) {
		PyErr_Clear();
		return NULL;
	}
#endif
#elif PY_VERSION_HEX >= 0x03060000
	if (_PyCode_GetExtra(code, code_extra_idx, &extra) < 0) {
		PyErr_Clear();
		return NULL;
	}
#endif
	return extra;
}

static void set_code_cached_sym(PyObject *code, struct uftrace_python_symbol *sym)
{
	if (code_extra_idx < 0)
		return;

#if PY_VERSION_HEX >= 0x030C0000
	if (PyUnstable_Code_SetExtra(code, code_extra_idx, sym) < 0)
		PyErr_Clear();
#elif PY_VERSION_HEX >= 0x03060000
	if (_PyCode_SetExtra(code, code_extra_idx, sym) < 0)
		PyErr_Clear();
#endif
}

static bool is_frame_libcall(PyFrameObject *frame)
{
	PyObject *code, *global, *file_obj;
	struct uftrace_python_symbol *sym;
	bool is_main = false;

	if (frame == NULL)
		return true;

	code = get_frame_code(frame);
	if (code == NULL) {
		PyErr_Clear();
		return true;
	}

	/* fast path: O(1) lookup via co_extra cache */
	sym = get_code_cached_sym(code);
	if (sym != NULL) {
		Py_DECREF(code);
		return (sym->flag & UFT_PYSYM_F_LIBCALL) != 0;
	}

	global = get_frame_globals(frame);
	if (global == NULL) {
		PyErr_Clear();
	}
	else {
		PyObject *mod = PyDict_GetItemString(global, "__name__");

		if (mod && is_string_type(mod)) {
			char *mod_str = get_c_string(mod);

			if (mod_str == NULL)
				PyErr_Clear();
			else if (!strcmp(mod_str, "__main__"))
				is_main = true;
		}
		Py_DECREF(global);
	}

	if (!is_main && PyObject_HasAttrString(code, "co_filename")) {
		file_obj = PyObject_GetAttrString(code, "co_filename");
		if (file_obj) {
			const char *file_name = get_c_string(file_obj);

			if (file_name == NULL) {
				PyErr_Clear();
			}
			else {
				pthread_rwlock_rdlock(&code_lock);
				if (!tracing_finished && main_dir &&
				    !strncmp(file_name, main_dir, main_dir_len) &&
				    file_name[main_dir_len] == '/')
					is_main = true;
				pthread_rwlock_unlock(&code_lock);
			}
			Py_DECREF(file_obj);
		}
		else {
			PyErr_Clear();
		}
	}

	Py_DECREF(code);
	return !is_main;
}

static bool is_caller_libcall(PyFrameObject *frame, bool is_pyfunc)
{
	PyFrameObject *caller;
	bool ret;

	if (frame == NULL)
		return true;

	/* for C calls, frame is already the calling Python frame */
	if (!is_pyfunc)
		return is_frame_libcall(frame);

	caller = get_frame_back(frame);
	if (caller == NULL)
		return true;

	ret = is_frame_libcall(caller);
	Py_DECREF(caller);
	return ret;
}

static bool can_trace_event(PyFrameObject *frame, struct uftrace_python_symbol *sym, bool is_pyfunc)
{
	bool caller_is_libcall = false;

	if ((sym->flag & UFT_PYSYM_F_LIBCALL) && libcall_mode == UFT_PY_LIBCALL_SINGLE)
		caller_is_libcall = is_caller_libcall(frame, is_pyfunc);

	return can_trace(caller_is_libcall, sym);
}

static void stop_profile(void)
{
#if PY_VERSION_HEX >= 0x030C0000
	PyObject *exc = PyErr_GetRaisedException();

	PyEval_SetProfile(NULL, NULL);
	PyErr_SetRaisedException(exc);
#else
	PyObject *type, *val, *tb;

	PyErr_Fetch(&type, &val, &tb);
	PyEval_SetProfile(NULL, NULL);
	PyErr_Restore(type, val, tb);
#endif
}

static void stop_profile_all(void)
{
#if PY_VERSION_HEX >= 0x030C0000
	PyObject *exc;
#endif

	__atomic_store_n(&tracing_finished, true, __ATOMIC_RELEASE);
#if PY_VERSION_HEX >= 0x030C0000
	exc = PyErr_GetRaisedException();
	PyEval_SetProfileAllThreads(NULL, NULL);
	PyErr_SetRaisedException(exc);
#else
	stop_profile();
#endif
}

/* saved original _thread.start_new_thread and C trampoline for raw threads */
static PyObject *orig_start_new_thread;
static PyObject *run_thread_func;

/* the name should be 'PyInit_' + <module name> */
PyMODINIT_FUNC PyInit_uftrace_python(void)
{
	PyObject *m;

	outfp = stdout;
	logfp = stdout;

	m = PyModule_Create(&uftrace_module);
	if (m == NULL)
		return NULL;

#ifdef Py_GIL_DISABLED
	if (PyUnstable_Module_SetGIL(m, Py_MOD_GIL_NOT_USED) < 0) {
		Py_DECREF(m);
		return NULL;
	}
#endif

	init_uftrace();
	if (symtab != NULL)
		init_code_extra();
	return m;
}

static char *get_python_funcname(PyFrameObject *frame, PyObject *code, bool *is_main)
{
	PyObject *name, *global;
	char *func_name = NULL;
	char *name_str;

	*is_main = false;

	if (PyObject_HasAttrString(code, "co_qualname"))
		name = PyObject_GetAttrString(code, "co_qualname");
	else
		name = PyObject_GetAttrString(code, "co_name");

	if (name == NULL) {
		PyErr_Clear();
		return NULL;
	}

	name_str = get_c_string(name);
	if (name_str == NULL) {
		PyErr_Clear();
		Py_DECREF(name);
		return NULL;
	}

	/* prepend module name if available */
	global = get_frame_globals(frame);
	if (global == NULL) {
		PyErr_Clear();
	}
	else {
		PyObject *mod = PyDict_GetItemString(global, "__name__");

		/* 'mod' is a borrowed reference */
		if (mod && is_string_type(mod)) {
			char *mod_str = get_c_string(mod);

			if (mod_str == NULL) {
				PyErr_Clear();
			}
			else {
				/* skip __main__. prefix for functions in the main module */
				if (!strcmp(mod_str, "__main__"))
					*is_main = true;
				if (!*is_main || !strcmp(name_str, "<module>"))
					xasprintf(&func_name, "%s.%s", mod_str, name_str);
			}
		}
		Py_DECREF(global);
	}

	if (func_name == NULL)
		func_name = xstrdup(name_str);

	Py_DECREF(name);
	return func_name;
}

static char *get_c_funcname(PyObject *code)
{
	PyObject *name, *mod;
	char *func_name = NULL;
	char *name_str;

	if (!PyCFunction_Check(code))
		return NULL;

	if (PyObject_HasAttrString(code, "__qualname__"))
		name = PyObject_GetAttrString(code, "__qualname__");
	else
		name = PyObject_GetAttrString(code, "__name__");

	if (name == NULL) {
		PyErr_Clear();
		return NULL;
	}

	name_str = get_c_string(name);
	if (name_str == NULL) {
		PyErr_Clear();
		Py_DECREF(name);
		return NULL;
	}

	/* prepend module name if available */
	mod = PyObject_GetAttrString(code, "__module__");
	if (mod == NULL)
		PyErr_Clear();

	if (mod && is_string_type(mod)) {
		char *mod_str = get_c_string(mod);

		if (mod_str != NULL)
			xasprintf(&func_name, "%s.%s", mod_str, name_str);
		else
			PyErr_Clear();
	}

	if (func_name == NULL) {
		if (strchr(name_str, '.'))
			func_name = xstrdup(name_str);
		else
			xasprintf(&func_name, "%s.%s", "builtins", name_str);
	}

	Py_XDECREF(mod);
	Py_DECREF(name);
	return func_name;
}

static struct uftrace_python_symbol *find_python_symbol(const char *func_name)
{
	struct rb_node *node = code_tree.rb_node;

	while (node) {
		struct uftrace_python_symbol *iter;
		int cmp;

		iter = rb_entry(node, struct uftrace_python_symbol, node);
		cmp = strcmp(iter->name, func_name);
		if (cmp == 0)
			return iter;
		if (cmp < 0)
			node = node->rb_left;
		else
			node = node->rb_right;
	}

	return NULL;
}

static struct uftrace_python_symbol *convert_function_addr(PyFrameObject *frame, PyObject *arg,
							   bool is_pyfunc)
{
	struct rb_node *parent = NULL;
	struct rb_node **p;
	struct uftrace_python_symbol *iter, *new_sym = NULL;
	PyObject *code, *file_obj = NULL;
	const char *file_name = NULL;
	char *func_name;
	bool is_main = false;
	bool has_line = false;
	int line = 0;
	int cmp;

	if (is_pyfunc) {
		code = get_frame_code(frame);
		if (code == NULL) {
			PyErr_Clear();
			return NULL;
		}

		new_sym = get_code_cached_sym(code);
		if (new_sym != NULL) {
			Py_DECREF(code);
			return new_sym;
		}
	}
	else {
		code = arg;
		Py_INCREF(code);
	}

	if (is_pyfunc)
		func_name = get_python_funcname(frame, code, &is_main);
	else
		func_name = get_c_funcname(code);

	if (func_name == NULL)
		goto out;

	pthread_rwlock_rdlock(&code_lock);
	if (unlikely(tracing_finished)) {
		pthread_rwlock_unlock(&code_lock);
		free(func_name);
		goto out;
	}
	iter = find_python_symbol(func_name);
	pthread_rwlock_unlock(&code_lock);

	if (iter != NULL) {
		if (is_pyfunc) {
#if defined(Py_GIL_DISABLED) && PY_VERSION_HEX < 0x030F0000
			pthread_rwlock_wrlock(&code_lock);
			set_code_cached_sym(code, iter);
			pthread_rwlock_unlock(&code_lock);
#else
			set_code_cached_sym(code, iter);
#endif
		}
		free(func_name);
		new_sym = iter;
		goto out;
	}

	if (is_pyfunc && PyObject_HasAttrString(code, "co_filename")) {
		file_obj = PyObject_GetAttrString(code, "co_filename");
		if (file_obj) {
			file_name = get_c_string(file_obj);
			if (file_name == NULL)
				PyErr_Clear();
		}
		else {
			PyErr_Clear();
		}
	}

	if (need_dbg_info && file_name && PyObject_HasAttrString(code, "co_firstlineno")) {
		PyObject *obj;

		obj = PyObject_GetAttrString(code, "co_firstlineno");
		if (obj) {
			line = PyLong_AsLong(obj);
			Py_DECREF(obj);
			if (line == -1 && PyErr_Occurred())
				PyErr_Clear();
			else
				has_line = true;
		}
		else {
			PyErr_Clear();
		}
	}

	pthread_rwlock_wrlock(&code_lock);
	if (unlikely(tracing_finished)) {
		pthread_rwlock_unlock(&code_lock);
		free(func_name);
		goto out;
	}

	p = &code_tree.rb_node;
	while (*p) {
		parent = *p;
		iter = rb_entry(parent, struct uftrace_python_symbol, node);

		/* compare func_name */
		cmp = strcmp(iter->name, func_name);
		if (cmp == 0) {
			if (is_pyfunc)
				set_code_cached_sym(code, iter);
			pthread_rwlock_unlock(&code_lock);
			free(func_name);
			new_sym = iter;
			goto out;
		}
		if (cmp < 0)
			p = &parent->rb_left;
		else
			p = &parent->rb_right;
	}

	/* check if this function is from the same directory as the main script */
	if (file_name && main_dir && !strncmp(file_name, main_dir, main_dir_len) &&
	    file_name[main_dir_len] == '/')
		is_main = true;

	new_sym = xmalloc(sizeof(*new_sym));
	new_sym->addr = get_new_sym_addr(func_name, !is_main);
	new_sym->name = func_name;
	new_sym->flag = is_main ? 0 : UFT_PYSYM_F_LIBCALL;

	if (has_line) {
		const char *dbg_file = file_name;

		if (!strcmp(dbg_file, "<string>") && main_file)
			dbg_file = main_file;
		update_dbg_info(func_name, new_sym->addr, dbg_file, line);
	}

	rb_link_node(&new_sym->node, parent, p);
	rb_insert_color(&new_sym->node, &code_tree);
	if (is_pyfunc)
		set_code_cached_sym(code, new_sym);
	pthread_rwlock_unlock(&code_lock);

out:
	Py_XDECREF(file_obj);
	Py_DECREF(code);
	return new_sym;
}

/*
 * This is the C-level profile function called directly by the Python interpreter.
 */
static int uftrace_profile_func(PyObject *obj, PyFrameObject *frame, int what, PyObject *arg)
{
	struct uftrace_python_symbol *sym;
	bool is_pyfunc, is_entry;

	if (unlikely(__atomic_load_n(&tracing_finished, __ATOMIC_ACQUIRE))) {
		stop_profile();
		return 0;
	}

	switch (what) {
	case PyTrace_CALL:
		is_pyfunc = true;
		is_entry = true;
		break;
	case PyTrace_RETURN:
		is_pyfunc = true;
		is_entry = false;
		break;
	case PyTrace_C_CALL:
		is_pyfunc = false;
		is_entry = true;
		break;
	case PyTrace_C_RETURN:
	case PyTrace_C_EXCEPTION:
		is_pyfunc = false;
		is_entry = false;
		break;
	default:
		return 0;
	}

	if (is_entry) {
		trace_depth++;
	}
	else {
		if (trace_depth == 0)
			return 0;
		trace_depth--;
	}

	sym = convert_function_addr(frame, arg, is_pyfunc);
	if (sym == NULL)
		return 0;

	if (filter_mode != FILTER_MODE_NONE) {
		bool skip;

		pthread_rwlock_rdlock(&code_lock);
		skip = tracing_finished || apply_filters(is_entry, sym);
		pthread_rwlock_unlock(&code_lock);

		if (skip)
			return 0;
	}

	if (can_trace_event(frame, sym, is_pyfunc)) {
		if (is_entry)
			cygprof_enter(sym->addr, 0);
		else
			cygprof_exit(0, 0);
	}

	return 0;
}

static PyObject *uftrace_run(PyObject *self, PyObject *args)
{
	PyObject *code, *globals, *ret;

	if (!PyArg_ParseTuple(args, "OO", &code, &globals))
		return NULL;

	if (cygprof_enter && cygprof_exit)
		PyEval_SetProfile(uftrace_profile_func, NULL);

	ret = PyEval_EvalCode(code, globals, globals);

	if (cygprof_enter && cygprof_exit)
		stop_profile_all();

	return ret;
}

static PyObject *uftrace_thread_init(PyObject *self, PyObject *args)
{
	PyObject *frame, *arg;
	const char *event;
	int what;

	if (!PyArg_ParseTuple(args, "OsO", &frame, &event, &arg))
		Py_RETURN_NONE;

	if (unlikely(__atomic_load_n(&tracing_finished, __ATOMIC_ACQUIRE))) {
		stop_profile();
		Py_RETURN_NONE;
	}

	if (!strcmp(event, "call"))
		what = PyTrace_CALL;
	else if (!strcmp(event, "return"))
		what = PyTrace_RETURN;
	else if (!strcmp(event, "c_call"))
		what = PyTrace_C_CALL;
	else if (!strcmp(event, "c_return"))
		what = PyTrace_C_RETURN;
	else if (!strcmp(event, "c_exception"))
		what = PyTrace_C_EXCEPTION;
	else
		Py_RETURN_NONE;

	if (cygprof_enter && cygprof_exit) {
		/* switch this thread immediately to the C-level profiler */
		PyEval_SetProfile(uftrace_profile_func, NULL);
		uftrace_profile_func(NULL, (PyFrameObject *)frame, what, arg);
	}

	Py_RETURN_NONE;
}

static PyObject *uftrace_run_thread(PyObject *self, PyObject *args)
{
	PyObject *func, *fargs, *fkwargs, *ret;
	bool started = false;

	if (!PyArg_ParseTuple(args, "OOO", &func, &fargs, &fkwargs))
		return NULL;

	if (cygprof_enter && cygprof_exit &&
	    !__atomic_load_n(&tracing_finished, __ATOMIC_ACQUIRE)) {
		PyEval_SetProfile(uftrace_profile_func, NULL);
		started = true;
	}

	if (fkwargs == Py_None)
		ret = PyObject_Call(func, fargs, NULL);
	else
		ret = PyObject_Call(func, fargs, fkwargs);

	if (started)
		stop_profile();

	return ret;
}

static PyObject *uftrace_start_new_thread(PyObject *self, PyObject *args)
{
	PyObject *func, *fargs, *fkwargs = Py_None;
	PyObject *orig, *trampoline;
	PyObject *wrap_args, *call_args, *ret;

	if (!PyArg_ParseTuple(args, "OO|O:start_new_thread", &func, &fargs, &fkwargs))
		return NULL;

	if (!PyCallable_Check(func)) {
		PyErr_SetString(PyExc_TypeError, "first arg must be callable");
		return NULL;
	}
	if (!PyTuple_Check(fargs)) {
		PyErr_SetString(PyExc_TypeError, "2nd arg must be a tuple");
		return NULL;
	}
	if (fkwargs != Py_None && !PyDict_Check(fkwargs)) {
		PyErr_SetString(PyExc_TypeError, "optional 3rd arg must be a dictionary");
		return NULL;
	}

	pthread_rwlock_rdlock(&code_lock);
	orig = orig_start_new_thread;
	trampoline = run_thread_func;
	Py_XINCREF(orig);
	Py_XINCREF(trampoline);
	pthread_rwlock_unlock(&code_lock);

	if (orig == NULL) {
		Py_XDECREF(trampoline);
		PyErr_SetString(PyExc_RuntimeError, "uftrace_python thread hook is not active");
		return NULL;
	}

	if (trampoline == NULL || __atomic_load_n(&tracing_finished, __ATOMIC_ACQUIRE)) {
		Py_XDECREF(trampoline);
		ret = PyObject_CallObject(orig, args);
		Py_DECREF(orig);
		return ret;
	}

	wrap_args = PyTuple_Pack(3, func, fargs, fkwargs);
	if (wrap_args == NULL) {
		Py_DECREF(trampoline);
		Py_DECREF(orig);
		return NULL;
	}

	call_args = PyTuple_Pack(2, trampoline, wrap_args);
	Py_DECREF(wrap_args);
	Py_DECREF(trampoline);
	if (call_args == NULL) {
		Py_DECREF(orig);
		return NULL;
	}

	ret = PyObject_CallObject(orig, call_args);
	Py_DECREF(call_args);
	Py_DECREF(orig);
	return ret;
}

static PyMethodDef run_thread_def = {
	"run_thread",
	uftrace_run_thread,
	METH_VARARGS,
	PyDoc_STR("run a thread target with C-level uftrace profiling."),
};

static PyMethodDef start_new_thread_def = {
	"start_new_thread",
	uftrace_start_new_thread,
	METH_VARARGS,
	PyDoc_STR("start a new thread traced by uftrace."),
};

static PyObject *uftrace_hook_thread(PyObject *self, PyObject *args)
{
	PyObject *mod, *mod_name, *hook_fn, *orig, *trampoline;

	mod = PyImport_ImportModule("_thread");
	if (mod == NULL)
		return NULL;

	orig = PyObject_GetAttrString(mod, "start_new_thread");
	if (orig == NULL) {
		Py_DECREF(mod);
		return NULL;
	}

	trampoline = PyCFunction_NewEx(&run_thread_def, NULL, NULL);
	if (trampoline == NULL) {
		Py_DECREF(orig);
		Py_DECREF(mod);
		return NULL;
	}

	mod_name = PyUnicode_FromString("_thread");
	if (mod_name == NULL) {
		Py_DECREF(trampoline);
		Py_DECREF(orig);
		Py_DECREF(mod);
		return NULL;
	}

	hook_fn = PyCFunction_NewEx(&start_new_thread_def, NULL, mod_name);
	Py_DECREF(mod_name);
	if (hook_fn == NULL) {
		Py_DECREF(trampoline);
		Py_DECREF(orig);
		Py_DECREF(mod);
		return NULL;
	}

	pthread_rwlock_wrlock(&code_lock);
	if (orig_start_new_thread != NULL) {
		pthread_rwlock_unlock(&code_lock);
		Py_DECREF(hook_fn);
		Py_DECREF(trampoline);
		Py_DECREF(orig);
		Py_DECREF(mod);
		Py_RETURN_NONE;
	}
	orig_start_new_thread = orig;
	run_thread_func = trampoline;
	pthread_rwlock_unlock(&code_lock);

	if (PyObject_SetAttrString(mod, "start_new_thread", hook_fn) < 0) {
		pthread_rwlock_wrlock(&code_lock);
		orig = orig_start_new_thread;
		trampoline = run_thread_func;
		orig_start_new_thread = NULL;
		run_thread_func = NULL;
		pthread_rwlock_unlock(&code_lock);

		Py_DECREF(hook_fn);
		Py_XDECREF(trampoline);
		Py_XDECREF(orig);
		Py_DECREF(mod);
		return NULL;
	}

	Py_DECREF(hook_fn);
	Py_DECREF(mod);
	Py_RETURN_NONE;
}

static PyObject *uftrace_unhook_thread(PyObject *self, PyObject *args)
{
	PyObject *mod, *orig, *trampoline;

	pthread_rwlock_wrlock(&code_lock);
	orig = orig_start_new_thread;
	trampoline = run_thread_func;
	orig_start_new_thread = NULL;
	run_thread_func = NULL;
	pthread_rwlock_unlock(&code_lock);

	if (orig == NULL) {
		Py_XDECREF(trampoline);
		Py_RETURN_NONE;
	}

	mod = PyImport_ImportModule("_thread");
	if (mod != NULL) {
		if (PyObject_SetAttrString(mod, "start_new_thread", orig) < 0)
			PyErr_Clear();
		Py_DECREF(mod);
	}
	else {
		PyErr_Clear();
	}

	Py_DECREF(orig);
	Py_XDECREF(trampoline);
	Py_RETURN_NONE;
}

static void __attribute__((destructor)) uftrace_trace_python_finish(void)
{
	const char *dirname;

	dirname = getenv("UFTRACE_DIR");
	if (dirname == NULL)
		dirname = UFTRACE_DIR_NAME;

	pthread_rwlock_wrlock(&code_lock);
	__atomic_store_n(&tracing_finished, true, __ATOMIC_RELEASE);

	write_symtab(dirname);

	if (need_dbg_info)
		write_dbginfo(dirname);

	remove_filters();

	free(main_file);
	main_file = NULL;
	free(main_dir);
	main_dir = NULL;

	pthread_rwlock_unlock(&code_lock);
}

#else /* UNIT_TEST */

static PyObject *uftrace_run(PyObject *self, PyObject *args)
{
	/* just to suppress compiler warnings */
	code_tree = code_tree;
	code_lock = code_lock;
	tracing_finished = false;
	trace_depth = 0;

	return NULL;
}

static PyObject *uftrace_thread_init(PyObject *self, PyObject *args)
{
	return NULL;
}

static PyObject *uftrace_hook_thread(PyObject *self, PyObject *args)
{
	return NULL;
}

static PyObject *uftrace_unhook_thread(PyObject *self, PyObject *args)
{
	return NULL;
}

TEST_CASE(python_symtab)
{
	char buf[32];

	/* should have no effect */
	init_uftrace();

	pr_dbg("initialize symbol table on a shared memory\n");
	init_symtab();
	TEST_NE(symtab, MAP_FAILED);

	TEST_EQ(get_new_sym_addr("a", true), 1);
	TEST_EQ(get_new_sym_addr("b", true), 2);
	TEST_EQ(get_new_sym_addr("c", false), 3);
	write_symtab(".");

	snprintf(buf, sizeof(buf), "%s.sym", UFTRACE_PYTHON_SYMTAB_NAME);
	unlink(buf);
	pr_dbg("unlink the symbol table: %s\n", buf);

	return TEST_OK;
}

TEST_CASE(python_dbginfo)
{
	char buf[32];

	/* should have no effect */
	init_uftrace();

	need_dbg_info = true;

	pr_dbg("initialize debug info on a shared memory\n");
	init_dbginfo();
	TEST_NE(dbg_info, MAP_FAILED);

	update_dbg_info("a", 1, __FILE__, __LINE__);
	TEST_EQ(dbg_info->count, 1);
	update_dbg_info("b", 2, __FILE__, __LINE__);
	TEST_EQ(dbg_info->count, 2);
	update_dbg_info("c", 3, __FILE__, __LINE__);
	TEST_EQ(dbg_info->count, 3);
	write_dbginfo(".");

	snprintf(buf, sizeof(buf), "%s.dbg", UFTRACE_PYTHON_SYMTAB_NAME);
	unlink(buf);
	pr_dbg("unlink the debug info: %s\n", buf);

	return TEST_OK;
}

TEST_CASE(python_filter)
{
	struct uftrace_python_symbol sym = {
		.name = "test.sym",
	};
	struct uftrace_python_symbol sym_mid = {
		.name = "mid",
	};
	struct uftrace_python_symbol sym_out = {
		.name = "mod.skip",
	};
	struct uftrace_python_filter *filter;

	setenv("UFTRACE_FILTER", "^test;!.skip", 1);

	init_filters();
	TEST_EQ(list_empty(&filters), false);
	filter = list_first_entry(&filters, struct uftrace_python_filter, list);

	pr_dbg("match filter patterns\n");
	TEST_EQ(match_filter(filter, "test.abc"), true);
	TEST_EQ(match_filter(filter, "xyz.test"), false);

	pr_dbg("apply combined -F and -N filters\n");
	TEST_EQ(apply_filters(true, &sym_mid), true);
	TEST_EQ(apply_filters(true, &sym), false);
	TEST_EQ(apply_filters(true, &sym_mid), false);
	TEST_EQ(apply_filters(true, &sym_out), true);
	TEST_EQ(apply_filters(false, &sym_out), true);
	TEST_EQ(apply_filters(false, &sym_mid), false);
	TEST_EQ(apply_filters(false, &sym), false);
	TEST_EQ(apply_filters(false, &sym_mid), true);

	remove_filters();

	return TEST_OK;
}

TEST_CASE(python_libcall)
{
	struct uftrace_python_symbol syms[] = {
		{
			.name = "foo",
		},
		{
			.name = "bar",
			.flag = UFT_PYSYM_F_LIBCALL,
		},
		{
			.name = "baz",
			.flag = UFT_PYSYM_F_LIBCALL,
		},
		{
			.name = "cb",
		},
		{
			.name = "qux",
			.flag = UFT_PYSYM_F_LIBCALL,
		},
	};
	bool caller_lib[] = { false, false, true, true, false };
	int results_none[] = { 1, 0, 0, 1, 0 };
	int results_single[] = { 1, 1, 0, 1, 1 };
	int results_nested[] = { 1, 1, 1, 1, 1 };

	pr_dbg("checking no libcall\n");
	libcall_mode = UFT_PY_LIBCALL_NONE;
	for (unsigned i = 0; i < ARRAY_SIZE(syms); i++)
		TEST_EQ(can_trace(caller_lib[i], &syms[i]), results_none[i]);

	pr_dbg("checking single libcall\n");
	libcall_mode = UFT_PY_LIBCALL_SINGLE;
	for (unsigned i = 0; i < ARRAY_SIZE(syms); i++)
		TEST_EQ(can_trace(caller_lib[i], &syms[i]), results_single[i]);
	/* top-level libcall with no user caller (e.g. thread bootstrap) is skipped */
	TEST_EQ(can_trace(true, &syms[1]), false);

	pr_dbg("checking nested libcall\n");
	libcall_mode = UFT_PY_LIBCALL_NESTED;
	for (unsigned i = 0; i < ARRAY_SIZE(syms); i++)
		TEST_EQ(can_trace(caller_lib[i], &syms[i]), results_nested[i]);

	return TEST_OK;
}

#endif /* UNIT_TEST */
