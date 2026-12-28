#include <dlfcn.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <spawn.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

/* This should be defined before #include "utils.h" */
#define PR_FMT "wrap"
#define PR_DOMAIN DBG_WRAP

#include "libmcount/dynamic.h"
#include "libmcount/internal.h"
#include "libmcount/mcount.h"
#include "utils/compiler.h"
#include "utils/utils.h"

extern struct uftrace_sym_info mcount_sym_info;

struct dlopen_base_data {
	const char *filename;
	struct mcount_thread_data *mtdp;
	struct uftrace_triggers_info *triggers;
	uint64_t timestamp;
	void *handle;
};

static void send_dlopen_msg(struct mcount_thread_data *mtdp, const char *sess_id,
			    uint64_t timestamp, uint64_t base_addr, const char *libname)
{
	struct uftrace_msg_dlopen dlop = {
		.task = {
			.time = timestamp,
			.pid = getpid(),
			.tid = mcount_gettid(mtdp),
		},
		.base_addr = base_addr,
		.namelen = strlen(libname),
	};
	struct uftrace_msg msg = {
		.magic = UFTRACE_MSG_MAGIC,
		.type = UFTRACE_MSG_DLOPEN,
		.len = sizeof(dlop) + dlop.namelen,
	};
	struct iovec iov[3] = {
		{
			.iov_base = &msg,
			.iov_len = sizeof(msg),
		},
		{
			.iov_base = &dlop,
			.iov_len = sizeof(dlop),
		},
		{
			.iov_base = (void *)libname,
			.iov_len = dlop.namelen,
		},
	};
	int len = sizeof(msg) + msg.len;

	if (mcount_pfd < 0)
		return;

	mcount_memcpy4(dlop.sid, sess_id, sizeof(dlop.sid));

	if (writev(mcount_pfd, iov, 3) != len) {
		if (!mcount_should_stop())
			pr_err("send dlopen msg failed");
	}
}

static int dlopen_base_callback(struct dl_phdr_info *info, size_t size, void *arg)
{
	struct dlopen_base_data *data = arg;
	struct uftrace_mmap *map;
	char buf[PATH_MAX];
	char *p;

	if (info->dlpi_name[0] == '\0')
		return 0;
	if (!strcmp("linux-vdso.so.1", info->dlpi_name))
		return 0;
	if (!strstr(info->dlpi_name, data->filename))
		return 0;

	p = realpath(info->dlpi_name, buf);
	if (p == NULL)
		p = buf;

	if (find_map_by_name(&mcount_sym_info, uftrace_basename(p)))
		return 0;

	/* report a library not found in the session maps */
	send_dlopen_msg(data->mtdp, mcount_session_name(), data->timestamp, info->dlpi_addr,
			info->dlpi_name);

	map = xzalloc(sizeof(*map) + strlen(p) + 1);
	map->len = strlen(p);
	strcpy(map->libname, p);
	mcount_memcpy1(map->prot, "r-xp", 4);
	map->handle = data->handle;

	for (int i = 0; i < info->dlpi_phnum; i++) {
		if (info->dlpi_phdr[i].p_type != PT_LOAD)
			continue;

		if (map->start == 0)
			map->start = info->dlpi_phdr[i].p_vaddr + info->dlpi_addr;

		if (info->dlpi_phdr[i].p_flags & PF_X) {
			map->end = info->dlpi_phdr[i].p_vaddr + info->dlpi_addr;
			map->end += info->dlpi_phdr[i].p_memsz;
			break;
		}
	}

	read_build_id(p, map->build_id, sizeof(map->build_id));
	map->mod = load_module_symtab(&mcount_sym_info, p, map->build_id);

	map->next = mcount_sym_info.maps;
	write_memory_barrier();
	mcount_sym_info.maps = map;

	mcount_dynamic_dlopen(&mcount_sym_info, info, p, map);

	data->triggers = mcount_trigger_init(&mcount_filter_setting);

	return 0;
}

void mcount_rstack_rehook_exception(struct mcount_thread_data *mtdp, unsigned long frame_addr)
{
	int idx;
	struct mcount_ret_stack *rstack;

	if (unlikely(mcount_estimate_return))
		return;

	/* it needs to find how much stack frame unwinds */
	for (idx = mtdp->idx - 1; idx >= 0; idx--) {
		rstack = &mtdp->rstack[idx];

		pr_dbg3("%s: [%d] parent at %p\n", __func__, idx, rstack->parent_loc);
		if (rstack->parent_loc == &mtdp->cygprof_dummy)
			break;

		if ((unsigned long)rstack->parent_loc > frame_addr) {
			/*
			 * there might be tail call optimizations in the
			 * middle of the exception handling path.
			 * In that case, we need to keep the original
			 * mtdp->idx but update parent address of the
			 * first rstack of the tail call chain.
			 */
			int orig_idx = idx;

			while (idx > 0) {
				struct mcount_ret_stack *tail_call;
				tail_call = &mtdp->rstack[idx - 1];

				if (rstack->parent_loc != tail_call->parent_loc)
					break;

				idx--;
				rstack = tail_call;
				pr_dbg3("%s: exception in tail call at [%d]\n", __func__, idx + 1);
			}
			idx = orig_idx;

			/* do not overwrite current return address */
			rstack->parent_ip = *rstack->parent_loc;
			break;
		}

		/* record unwound functions */
		if (!(rstack->flags & MCOUNT_FL_NORECORD))
			rstack->end_time = mcount_gettime();

		mcount_exit_filter_record(mtdp, rstack, NULL);
	}

	/* we're in ENTER state, so add 1 to the index */
	mtdp->idx = idx + 1;
	pr_dbg3("%s: exception returned to [%d]\n", __func__, mtdp->idx);

	mcount_rstack_rehook(mtdp);
}

static char **collect_uftrace_envp(void)
{
	size_t n = 0;
	size_t i, k;
	char **envp;

#define ENV(_name) "UFTRACE_" #_name

	const char *const uftrace_env[] = {
		ENV(FILTER),
		ENV(TRIGGER),
		ENV(ARGUMENT),
		ENV(RETVAL),
		ENV(AUTO_ARGS),
		ENV(DEPTH),
		ENV(DISABLED),
		ENV(PIPE),
		ENV(LOGFD),
		ENV(DEBUG),
		ENV(BUFFER),
		ENV(MAX_STACK),
		ENV(COLOR),
		ENV(THRESHOLD),
		ENV(DEMANGLE),
		ENV(PLTHOOK),
		ENV(PATCH),
		ENV(EVENT),
		ENV(SCRIPT),
		ENV(NEST_LIBCALL),
		ENV(DEBUG_DOMAIN),
		ENV(LIST_EVENT),
		ENV(DIR),
		ENV(KERNEL_PID_UPDATE),
		ENV(PATTERN),
		/* not uftrace-specific, but necessary to run */
		"LD_PRELOAD",
		"LD_LIBRARY_PATH",
	};

#undef ENV

	for (i = 0; i < ARRAY_SIZE(uftrace_env); i++) {
		if (getenv(uftrace_env[i]))
			n++;
	}

	envp = xcalloc(n + 2, sizeof(*envp));

	for (i = k = 0; i < ARRAY_SIZE(uftrace_env); i++) {
		char *env_str;
		char *env_val;

		env_val = getenv(uftrace_env[i]);
		if (env_val == NULL)
			continue;

		xasprintf(&env_str, "%s=%s", uftrace_env[i], env_val);
		envp[k++] = env_str;
	}

	return envp;
}

static int count_envp(char *const *env)
{
	int i, n = 0;

	for (i = 0; env && env[i]; i++)
		n++;

	return n;
}

static char **merge_envp(char *const *env1, char **env2)
{
	int i, n = 0;
	char **envp;

	n += count_envp(env1);
	n += count_envp(env2);

	envp = xcalloc(n + 1, sizeof(*envp));

	n = 0;
	for (i = 0; env1 && env1[i]; i++)
		envp[n++] = env1[i];
	for (i = 0; env2 && env2[i]; i++)
		envp[n++] = env2[i];

	return envp;
}

/*
 * hooking functions
 */
static int (*real_backtrace)(void **buffer, int sz);
static void (*real_cxa_throw)(void *exc, void *type, void *dest);
static void (*real_cxa_rethrow)(void);
static void *(*real_cxa_begin_catch)(void *exc);
static void (*real_cxa_end_catch)(void);
static void (*real_cxa_guard_abort)(void *guard_obj);
static void *(*real_dlopen)(const char *filename, int flags);
static int (*real_dlclose)(void *handle);
static __noreturn void (*real_pthread_exit)(void *retval);
static void (*real_unwind_resume)(void *exc);
static int (*real_posix_spawn)(pid_t *pid, const char *path,
			       const posix_spawn_file_actions_t *actions,
			       const posix_spawnattr_t *attr, char *const argv[],
			       char *const envp[]);
static int (*real_posix_spawnp)(pid_t *pid, const char *file,
				const posix_spawn_file_actions_t *actions,
				const posix_spawnattr_t *attr, char *const argv[],
				char *const envp[]);
/* TODO: support execle() */
static int (*real_execve)(const char *path, char *const argv[], char *const envp[]);
static int (*real_execvpe)(const char *file, char *const argv[], char *const envp[]);
static int (*real_fexecve)(int fd, char *const argv[], char *const envp[]);
static int (*real_close)(int fd);

static char *get_dso_search_path(const char *filename, bool *is_rpath)
{
	struct uftrace_elf_data elf;
	struct uftrace_elf_iter iter;
	char *rpath = NULL;
	char *runpath = NULL;
	bool found_dynamic = false;

	if (is_rpath)
		*is_rpath = false;

	if (elf_init(filename, &elf) < 0)
		return NULL;

	memset(&iter, 0, sizeof(iter));
	elf_for_each_shdr(&elf, &iter) {
		if (iter.shdr.sh_type == SHT_DYNAMIC) {
			found_dynamic = true;
			break;
		}
	}

	if (!found_dynamic || iter.shdr.sh_entsize == 0) {
		elf_finish(&elf);
		return NULL;
	}

	elf_for_each_dynamic(&elf, &iter) {
		const char *path;

		if (iter.dyn.d_tag == DT_RUNPATH) {
			path = elf_get_name(&elf, &iter, iter.dyn.d_un.d_ptr);
			if (path) {
				free(runpath);
				runpath = xstrdup(path);
			}
		}
		else if (iter.dyn.d_tag == DT_RPATH) {
			path = elf_get_name(&elf, &iter, iter.dyn.d_un.d_ptr);
			if (path) {
				free(rpath);
				rpath = xstrdup(path);
			}
		}
	}

	elf_finish(&elf);

	if (runpath) {
		free(rpath);
		return runpath;
	}

	if (rpath && is_rpath)
		*is_rpath = true;

	return rpath;
}

static char *get_dso_search_path_guarded(const char *filename, bool *is_rpath)
{
	struct mcount_thread_data *mtdp;
	bool guarded = false;
	char *path_list;

	mtdp = get_thread_data();
	if (!check_thread_data(mtdp) && !mcount_should_stop())
		guarded = mcount_guard_recursion(mtdp);

	path_list = get_dso_search_path(filename, is_rpath);

	if (guarded)
		mcount_unguard_recursion(mtdp);

	return path_list;
}

static size_t match_origin_token(const char *p)
{
	if (!strncmp(p, "${ORIGIN}", 9))
		return 9;
	if (!strncmp(p, "$ORIGIN", 7) && (p[7] == '\0' || p[7] == '/' || p[7] == ':'))
		return 7;
	return 0;
}

static bool has_origin_token(const char *path)
{
	const char *p;

	for (p = path; *p; p++) {
		if (*p == '$' && match_origin_token(p) > 0)
			return true;
	}
	return false;
}

static char *expand_origin_token(const char *path, const char *origin)
{
	size_t origin_len = strlen(origin);
	size_t out_len = 0;
	const char *p;
	char *expanded;
	char *dst;

	for (p = path; *p;) {
		size_t tok_len = match_origin_token(p);

		if (tok_len > 0) {
			out_len += origin_len;
			p += tok_len;
			if (origin_len == 1 && origin[0] == '/' && *p == '/')
				p++;
		}
		else {
			out_len++;
			p++;
		}
	}

	expanded = xmalloc(out_len + 1);
	dst = expanded;

	for (p = path; *p;) {
		size_t tok_len = match_origin_token(p);

		if (tok_len > 0) {
			memcpy(dst, origin, origin_len);
			dst += origin_len;
			p += tok_len;
			if (origin_len == 1 && origin[0] == '/' && *p == '/')
				p++;
		}
		else {
			*dst++ = *p++;
		}
	}
	*dst = '\0';

	return expanded;
}

static bool extract_origin_dir(char *path)
{
	char *slash = strrchr(path, '/');

	if (slash == NULL)
		return false;

	if (slash == path)
		path[1] = '\0';
	else
		*slash = '\0';

	return true;
}

static bool get_caller_path(void *caller, char *buf, size_t size)
{
	struct mcount_thread_data *mtdp;
	const char *mod_name = NULL;
	Dl_info dli;

	if (plthook_return_fn && caller == (void *)plthook_return_fn) {
		mtdp = get_thread_data();
		if (!check_thread_data(mtdp) && mtdp->idx > 0) {
			struct mcount_ret_stack *rstack = &mtdp->rstack[mtdp->idx - 1];

			if (rstack->dyn_idx != MCOUNT_INVALID_DYNIDX && rstack->pd &&
			    rstack->pd->mod_name)
				mod_name = rstack->pd->mod_name;
			else if (rstack->parent_ip && rstack->parent_ip != mcount_return_fn &&
				 rstack->parent_ip != plthook_return_fn)
				caller = (void *)rstack->parent_ip;
		}
	}
	else if (mcount_return_fn && caller == (void *)mcount_return_fn) {
		mtdp = get_thread_data();
		if (!check_thread_data(mtdp) && mtdp->idx > 0) {
			struct mcount_ret_stack *rstack = &mtdp->rstack[mtdp->idx - 1];

			if (rstack->child_ip)
				caller = (void *)rstack->child_ip;
		}
	}

	if (mod_name == NULL) {
		if (dladdr(caller, &dli) == 0)
			return false;

#ifdef LIBMCOUNT
		/* skip if called internally from libmcount itself */
		{
			Dl_info self_dli;

			if (dladdr((void *)dlopen, &self_dli) != 0 &&
			    self_dli.dli_fbase == dli.dli_fbase)
				return false;
		}
#endif

		if (mcount_sym_info.exec_map &&
		    (unsigned long)caller >= mcount_sym_info.exec_map->start &&
		    (unsigned long)caller < mcount_sym_info.exec_map->end) {
			mod_name = mcount_exename;
		}
		else if (dli.dli_fname && dli.dli_fname[0] != '\0') {
			mod_name = dli.dli_fname;
		}
	}

	if (mod_name == NULL || mod_name[0] == '\0')
		return false;

	if (realpath(mod_name, buf) != NULL)
		return true;

	/*
	 * If dladdr() returned argv[0] (e.g. executed via PATH or after
	 * chdir()), fall back to mcount_exename when caller matches the
	 * main executable.
	 */
	if (mcount_exename &&
	    !strcmp(uftrace_basename(mod_name), uftrace_basename(mcount_exename))) {
		snprintf(buf, size, "%s", mcount_exename);
		return true;
	}

	snprintf(buf, size, "%s", mod_name);
	return true;
}

static void *try_dlopen_search_path(const char *filename, int flags, char *path_list,
				    const char *origin, char **resolved_name)
{
	char *cursor = path_list;
	char *entry;
	void *ret = NULL;

	if (path_list == NULL || path_list[0] == '\0')
		return NULL;

	while ((entry = strsep(&cursor, ":")) != NULL) {
		char *expanded;
		char *pathname;
		struct stat st;
		size_t len;

		if (entry[0] == '\0')
			entry = ".";

		expanded = expand_origin_token(entry, origin);
		len = strlen(expanded);
		if (len > 0 && expanded[len - 1] == '/')
			xasprintf(&pathname, "%s%s", expanded, filename);
		else
			xasprintf(&pathname, "%s/%s", expanded, filename);
		free(expanded);

		if (stat(pathname, &st) == 0 && S_ISREG(st.st_mode)) {
			ret = real_dlopen(pathname, flags);
			if (ret) {
				*resolved_name = pathname;
				break;
			}
		}

		free(pathname);
	}

	return ret;
}

static void *retry_dlopen_with_caller_runpath(const char *filename, int flags, void *caller,
					      char **resolved_name)
{
	char caller_path[PATH_MAX];
	char *path_list = NULL;
	bool is_rpath = false;
	bool is_main_exe = false;
	bool had_path = false;
	int saved_errno = errno;
	void *ret = NULL;

	if (filename == NULL || filename[0] == '\0')
		return NULL;

	if (strchr(filename, '/')) {
		char *pathname;

		if (!has_origin_token(filename))
			return NULL;

		if (!get_caller_path(caller, caller_path, sizeof(caller_path)))
			goto out;

		if (!extract_origin_dir(caller_path))
			goto out;

		pathname = expand_origin_token(filename, caller_path);
		ret = real_dlopen(pathname, flags);
		if (ret)
			*resolved_name = pathname;
		else
			free(pathname);
		goto out;
	}

	if (!get_caller_path(caller, caller_path, sizeof(caller_path)))
		goto out;

	is_main_exe = mcount_exename && !strcmp(caller_path, mcount_exename);

	path_list = get_dso_search_path_guarded(caller_path, &is_rpath);
	if (path_list) {
		had_path = true;
		if (extract_origin_dir(caller_path))
			ret = try_dlopen_search_path(filename, flags, path_list, caller_path,
						     resolved_name);
		free(path_list);
	}

	/*
	 * Unlike DT_RUNPATH, DT_RPATH on the main executable is inherited by
	 * loaded shared libraries unless the caller defines DT_RUNPATH.
	 */
	if (ret == NULL && !is_main_exe && mcount_exename && (!had_path || is_rpath)) {
		bool exe_is_rpath = false;

		path_list = get_dso_search_path_guarded(mcount_exename, &exe_is_rpath);
		if (path_list && exe_is_rpath) {
			if (realpath(mcount_exename, caller_path) == NULL)
				snprintf(caller_path, sizeof(caller_path), "%s", mcount_exename);

			if (extract_origin_dir(caller_path))
				ret = try_dlopen_search_path(filename, flags, path_list,
							     caller_path, resolved_name);
		}
		free(path_list);
	}

out:
	if (ret == NULL)
		errno = saved_errno;
	return ret;
}

void mcount_hook_functions(void)
{
	real_backtrace = dlsym(RTLD_NEXT, "backtrace");
	real_cxa_throw = dlsym(RTLD_NEXT, "__cxa_throw");
	real_cxa_rethrow = dlsym(RTLD_NEXT, "__cxa_rethrow");
	real_cxa_begin_catch = dlsym(RTLD_NEXT, "__cxa_begin_catch");
	real_cxa_end_catch = dlsym(RTLD_NEXT, "__cxa_end_catch");
	real_cxa_guard_abort = dlsym(RTLD_NEXT, "__cxa_guard_abort");
	real_dlopen = dlsym(RTLD_NEXT, "dlopen");
	real_dlclose = dlsym(RTLD_NEXT, "dlclose");
	real_pthread_exit = dlsym(RTLD_NEXT, "pthread_exit");
	real_unwind_resume = dlsym(RTLD_NEXT, "_Unwind_Resume");
	real_posix_spawn = dlsym(RTLD_NEXT, "posix_spawn");
	real_posix_spawnp = dlsym(RTLD_NEXT, "posix_spawnp");
	real_execve = dlsym(RTLD_NEXT, "execve");
	real_execvpe = dlsym(RTLD_NEXT, "execvpe");
	real_fexecve = dlsym(RTLD_NEXT, "fexecve");
	real_close = dlsym(RTLD_NEXT, "close");
}

__visible_default int backtrace(void **buffer, int sz)
{
	int ret;
	struct mcount_thread_data *mtdp;

	if (unlikely(real_backtrace == NULL))
		mcount_hook_functions();

	mtdp = get_thread_data();
	if (!check_thread_data(mtdp)) {
		mcount_rstack_restore(mtdp);
		pr_dbg("%s is called from [%d]\n", __func__, mtdp->idx);
	}

	ret = real_backtrace(buffer, sz);

	if (!check_thread_data(mtdp))
		mcount_rstack_rehook(mtdp);

	return ret;
}

__visible_default void __cxa_throw(void *exception, void *type, void *dest)
{
	struct mcount_thread_data *mtdp;

	if (unlikely(real_cxa_throw == NULL))
		mcount_hook_functions();

	mtdp = get_thread_data();
	if (!check_thread_data(mtdp)) {
		pr_dbg2("%s: exception thrown from [%d]\n", __func__, mtdp->idx);

		mtdp->in_exception = true;

		/*
		 * restore return addresses so that it can unwind stack
		 * frames safely during the exception handling.
		 * It pairs to mcount_rstack_rehook_exception().
		 */
		mcount_rstack_restore(mtdp);
	}

	real_cxa_throw(exception, type, dest);
}

__visible_default void __cxa_rethrow(void)
{
	struct mcount_thread_data *mtdp;

	if (unlikely(real_cxa_rethrow == NULL))
		mcount_hook_functions();

	mtdp = get_thread_data();
	if (!check_thread_data(mtdp)) {
		pr_dbg2("%s: exception rethrown from [%d]\n", __func__, mtdp->idx);

		mtdp->in_exception = true;

		/*
		 * restore return addresses so that it can unwind stack
		 * frames safely during the exception handling.
		 * It pairs to mcount_rstack_rehook_exception()
		 */
		mcount_rstack_restore(mtdp);
	}

	real_cxa_rethrow();
}

__visible_default void _Unwind_Resume(void *exception)
{
	struct mcount_thread_data *mtdp;

	if (unlikely(real_unwind_resume == NULL))
		mcount_hook_functions();

	mtdp = get_thread_data();
	if (!check_thread_data(mtdp)) {
		pr_dbg2("%s: exception resumed on [%d]\n", __func__, mtdp->idx);

		mtdp->in_exception = true;

		/*
		 * restore return addresses so that it can unwind stack
		 * frames safely during the exception handling.
		 * It pairs to mcount_rstack_rehook_exception().
		 */
		mcount_rstack_restore(mtdp);
	}

	real_unwind_resume(exception);
}

__visible_default void *__cxa_begin_catch(void *exception)
{
	struct mcount_thread_data *mtdp;
	void *obj;

	if (unlikely(real_cxa_begin_catch == NULL))
		mcount_hook_functions();

	obj = real_cxa_begin_catch(exception);

	mtdp = get_thread_data();
	if (!check_thread_data(mtdp) && unlikely(mtdp->in_exception)) {
		unsigned long *frame_ptr;
		unsigned long frame_addr;

		frame_ptr = __builtin_frame_address(0);
		frame_addr = *frame_ptr; /* XXX: probably dangerous */

		/* basic sanity check */
		if (frame_addr < (unsigned long)frame_ptr)
			frame_addr = (unsigned long)frame_ptr;

		mcount_rstack_rehook_exception(mtdp, frame_addr);
		mtdp->in_exception = false;
		pr_dbg2("%s: exception caught begin on [%d]\n", __func__, mtdp->idx);
	}

	return obj;
}

__visible_default void __cxa_end_catch(void)
{
	if (unlikely(real_cxa_end_catch == NULL))
		mcount_hook_functions();

	pr_dbg2("%s: exception caught end\n", __func__);
	real_cxa_end_catch();
}

__visible_default void __cxa_guard_abort(void *guard_obj)
{
	struct mcount_thread_data *mtdp;

	if (unlikely(real_cxa_guard_abort == NULL))
		mcount_hook_functions();

	real_cxa_guard_abort(guard_obj);

	mtdp = get_thread_data();
	if (!check_thread_data(mtdp) && unlikely(mtdp->in_exception)) {
		unsigned long *frame_ptr;
		unsigned long frame_addr;
		struct mcount_ret_stack *rstack;

		frame_ptr = __builtin_frame_address(0);
		frame_addr = *frame_ptr; /* XXX: probably dangerous */

		/* basic sanity check */
		if (frame_addr < (unsigned long)frame_ptr)
			frame_addr = (unsigned long)frame_ptr;

		mcount_rstack_rehook_exception(mtdp, frame_addr);
		mtdp->in_exception = false;

		/*
		 * It seems __cxa_guard_abort() is called after the
		 * exception is thrown, so the return address was
		 * not restored, let's do that right here.
		 *
		 * The mtdp->idx should pointer the first function
		 * right after the exception frame, so it won't
		 * have tailcalls (i.e. not pointer libmcount hook).
		 */
		rstack = &mtdp->rstack[mtdp->idx];
		*rstack->parent_loc = rstack->parent_ip;
	}
}

__visible_default void *dlopen(const char *filename, int flags)
{
	struct mcount_thread_data *mtdp;
	struct dlopen_base_data data = {
		.timestamp = mcount_gettime(),
		.filename = filename,
	};
	char *resolved_name = NULL;
	void *ret;
	void *caller = __builtin_extract_return_addr(__builtin_return_address(0));

	/*
	 * get timestamp before calling dlopen() so that
	 * it can have symbols in static initializers which
	 * called during the dlopen.
	 */

	if (unlikely(real_dlopen == NULL))
		mcount_hook_functions();

	ret = real_dlopen(filename, flags);
	if (ret == NULL && filename != NULL) {
		ret = retry_dlopen_with_caller_runpath(filename, flags, caller, &resolved_name);
		if (ret) {
			/* clear error from the failed initial real_dlopen() */
			dlerror();
			data.filename = resolved_name;
		}
	}

	if (filename == NULL)
		return ret;
	pr_dbg("%s is called for '%s'\n", __func__, data.filename);

	if (ret == NULL)
		return NULL;

	mtdp = get_thread_data();
	if (unlikely(check_thread_data(mtdp))) {
		mtdp = mcount_prepare();
		if (mtdp == NULL) {
			free(resolved_name);
			return ret;
		}
	}
	else {
		if (!mcount_guard_recursion(mtdp)) {
			free(resolved_name);
			return ret;
		}
	}

	data.mtdp = mtdp;
	data.handle = ret;
	dl_iterate_phdr(dlopen_base_callback, &data);

	if (data.triggers)
		swap_triggers(&mcount_triggers, data.triggers);

	mcount_unguard_recursion(mtdp);
	free(resolved_name);
	return ret;
}

__visible_default int dlclose(void *handle)
{
	struct mcount_thread_data *mtdp;
	struct uftrace_mmap *map;
	int ret;

	if (unlikely(real_dlopen == NULL))
		mcount_hook_functions();

	ret = real_dlclose(handle);

	mtdp = get_thread_data();
	if (unlikely(check_thread_data(mtdp))) {
		mtdp = mcount_prepare();
		if (mtdp == NULL)
			return ret;
	}
	else {
		if (!mcount_guard_recursion(mtdp))
			return ret;
	}

	for_each_map(&mcount_sym_info, map) {
		if (map->mod == NULL)
			continue;

		if (map->handle == handle) {
			map->mod = NULL;
			break;
		}
	}

	mcount_unguard_recursion(mtdp);

	return ret;
}

__visible_default __noreturn void pthread_exit(void *retval)
{
	struct mcount_thread_data *mtdp;

	if (unlikely(real_pthread_exit == NULL))
		mcount_hook_functions();

	mtdp = get_thread_data();
	if (check_thread_data(mtdp))
		goto out;

	pr_dbg("%s: pthread exited on [%d]\n", __func__, mtdp->idx);

	if (!mcount_estimate_return) {
		struct mcount_ret_stack *rstack = &mtdp->rstack[mtdp->idx - 1];

		/* record the final call */
		rstack->end_time = mcount_gettime();
		mcount_exit_filter_record(mtdp, rstack, NULL);

		mcount_rstack_restore(mtdp);
		mtdp->idx--;
	}

	/* To skip duplicate mcount_rstack_restore() in mtd_dtor() */
	mtdp->exited = true;

out:
	real_pthread_exit(retval);
}

__visible_default int posix_spawn(pid_t *pid, const char *path,
				  const posix_spawn_file_actions_t *actions,
				  const posix_spawnattr_t *attr, char *const argv[],
				  char *const envp[])
{
	char **uftrace_envp;
	char **new_envp;

	if (unlikely(real_posix_spawn == NULL))
		mcount_hook_functions();

	uftrace_envp = collect_uftrace_envp();
	new_envp = merge_envp(envp, uftrace_envp);

	pr_dbg("%s is called for '%s'\n", __func__, path);
	return real_posix_spawn(pid, path, actions, attr, argv, new_envp);
}

__visible_default int posix_spawnp(pid_t *pid, const char *file,
				   const posix_spawn_file_actions_t *actions,
				   const posix_spawnattr_t *attr, char *const argv[],
				   char *const envp[])
{
	char **uftrace_envp;
	char **new_envp;

	if (unlikely(real_posix_spawnp == NULL))
		mcount_hook_functions();

	uftrace_envp = collect_uftrace_envp();
	new_envp = merge_envp(envp, uftrace_envp);

	pr_dbg("%s is called for '%s'\n", __func__, file);
	return real_posix_spawnp(pid, file, actions, attr, argv, new_envp);
}

__visible_default int execve(const char *path, char *const argv[], char *const envp[])
{
	char **uftrace_envp;
	char **new_envp;

	if (unlikely(real_execve == NULL))
		mcount_hook_functions();

	uftrace_envp = collect_uftrace_envp();
	new_envp = merge_envp(envp, uftrace_envp);

	pr_dbg("%s is called for '%s'\n", __func__, path);
	return real_execve(path, argv, new_envp);
}

__visible_default int execvpe(const char *file, char *const argv[], char *const envp[])
{
	char **uftrace_envp;
	char **new_envp;

	if (unlikely(real_execvpe == NULL))
		mcount_hook_functions();

	uftrace_envp = collect_uftrace_envp();
	new_envp = merge_envp(envp, uftrace_envp);

	pr_dbg("%s is called for '%s'\n", __func__, file);
	return real_execvpe(file, argv, new_envp);
}

__visible_default int fexecve(int fd, char *const argv[], char *const envp[])
{
	char **uftrace_envp;
	char **new_envp;

	if (unlikely(real_fexecve == NULL))
		mcount_hook_functions();

	uftrace_envp = collect_uftrace_envp();
	new_envp = merge_envp(envp, uftrace_envp);

	pr_dbg("%s is called for fd %d\n", __func__, fd);
	return real_fexecve(fd, argv, new_envp);
}

__visible_default int close(int fd)
{
	if (unlikely(real_close == NULL))
		mcount_hook_functions();

	if (unlikely(fd == mcount_pfd)) {
		return 0;
	}

	return real_close(fd);
}

#ifdef UNIT_TEST

TEST_CASE(mcount_wrap_dlopen)
{
	void *handle;

	/* In some environment, dlopen() is called already */
	if (unlikely(real_dlopen != NULL))
		real_dlopen = NULL;

	pr_dbg("calling %s (%s) should init all the wrappers\n", "dlopen",
	       "or other wrapped function");
	handle = dlopen(NULL, RTLD_LAZY);

	TEST_NE(handle, NULL);
	TEST_NE(real_dlopen, NULL);

	return TEST_OK;
}

TEST_CASE(mcount_env_check)
{
	char **uftrace_envp;
	char **new_envp;
	int old1_cnt, old2_cnt, new_cnt;
	int i;

	pr_dbg("collecting environ related to uftrace\n");
	uftrace_envp = collect_uftrace_envp();
	old1_cnt = count_envp(uftrace_envp);
	old2_cnt = count_envp(environ);

	pr_dbg("merging uftrace envp to the existing one\n");
	new_envp = merge_envp(environ, uftrace_envp);
	new_cnt = count_envp(new_envp);

	TEST_EQ(old1_cnt + old2_cnt, new_cnt);

	for (i = 0; i < old1_cnt; i++)
		free(uftrace_envp[i]);
	free(uftrace_envp);
	free(new_envp);

	return TEST_OK;
}

TEST_CASE(mcount_wrap_origin)
{
	char *res;
	char buf[64];

	pr_dbg("testing $ORIGIN and ${ORIGIN} expansion\n");

	res = expand_origin_token("$ORIGIN", "/opt/app");
	TEST_STREQ(res, "/opt/app");
	free(res);

	res = expand_origin_token("$ORIGIN/lib", "/opt/app");
	TEST_STREQ(res, "/opt/app/lib");
	free(res);

	res = expand_origin_token("${ORIGIN}/../lib", "/opt/app/bin");
	TEST_STREQ(res, "/opt/app/bin/../lib");
	free(res);

	/* $ORIGIN without braces must end at '/', ':', or NUL */
	res = expand_origin_token("/opt/$ORIGINAL/lib", "/opt/app");
	TEST_STREQ(res, "/opt/$ORIGINAL/lib");
	free(res);

	res = expand_origin_token("${ORIGIN}foo", "/opt/app");
	TEST_STREQ(res, "/opt/appfoo");
	free(res);

	res = expand_origin_token("$ORIGIN/a/$ORIGIN/b", "/opt");
	TEST_STREQ(res, "/opt/a//opt/b");
	free(res);

	res = expand_origin_token("$ORIGIN/lib", "/");
	TEST_STREQ(res, "/lib");
	free(res);

	res = expand_origin_token("$ORIGIN", "/");
	TEST_STREQ(res, "/");
	free(res);

	res = expand_origin_token("/usr/local/lib", "/opt/app");
	TEST_STREQ(res, "/usr/local/lib");
	free(res);

	TEST_EQ(has_origin_token("$ORIGIN/libfoo.so"), true);
	TEST_EQ(has_origin_token("${ORIGIN}/libfoo.so"), true);
	TEST_EQ(has_origin_token("$ORIGINAL/libfoo.so"), false);
	TEST_EQ(has_origin_token("/usr/lib/libfoo.so"), false);

	strcpy(buf, "/opt/app/libfoo.so");
	TEST_EQ(extract_origin_dir(buf), true);
	TEST_STREQ(buf, "/opt/app");

	strcpy(buf, "/libfoo.so");
	TEST_EQ(extract_origin_dir(buf), true);
	TEST_STREQ(buf, "/");

	strcpy(buf, "libfoo.so");
	TEST_EQ(extract_origin_dir(buf), false);

	return TEST_OK;
}

TEST_CASE(mcount_wrap_search_path)
{
	char *path;
	bool is_rpath = true;

	pr_dbg("testing get_dso_search_path() error and normal handling\n");

	path = get_dso_search_path("/nonexistent/uftrace/path.so", &is_rpath);
	TEST_EQ(path, NULL);
	TEST_EQ(is_rpath, false);

	path = get_dso_search_path("/proc/self/exe", &is_rpath);
	free(path);

	return TEST_OK;
}

#endif /* UNIT_TEST */
