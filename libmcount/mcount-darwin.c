/*
 * macOS support for libmcount
 *
 * Only python tracing is supported on macOS for now.  It calls the cygprof
 * functions directly, so anything depends on ELF binaries (like PLT hooking,
 * dynamic tracing and SDT events) is not available.
 */

#ifdef __APPLE__

/* This should be defined before #include "utils.h" */
#define PR_FMT "mcount"
#define PR_DOMAIN DBG_MCOUNT

#include "libmcount/dynamic.h"
#include "libmcount/internal.h"
#include "libmcount/mcount.h"
#include "utils/arch.h"
#include "utils/utils.h"

/* no function entry/exit hooks: only cygprof is used */
const struct mcount_arch_ops mcount_arch_ops = {};
const struct uftrace_arch_ops uftrace_arch_ops = {};

#ifdef HAVE_MCOUNT_ARCH_CONTEXT
void mcount_save_arch_context(struct mcount_arch_context *ctx)
{
}

void mcount_restore_arch_context(struct mcount_arch_context *ctx)
{
}
#endif

/* cygprof doesn't have register info */
void mcount_arch_get_arg(struct mcount_arg_context *ctx, struct uftrace_arg_spec *spec)
{
}

void mcount_arch_get_retval(struct mcount_arg_context *ctx, struct uftrace_arg_spec *spec)
{
}

void mcount_rstack_rehook_exception(struct mcount_thread_data *mtdp, unsigned long frame_addr)
{
}

void mcount_hook_functions(void)
{
}

void mcount_setup_plthook(char *exename, bool nest_libcall)
{
	pr_dbg("library call tracing is not supported on macOS\n");
}

void destroy_dynsym_indexes(void)
{
}

int mcount_dynamic_update(struct uftrace_sym_info *sinfo, char *patch_funcs,
			  enum uftrace_pattern_type ptype)
{
	pr_warn("dynamic tracing is not supported on macOS\n");
	return -1;
}

void mcount_dynamic_finish(void)
{
}

int mcount_setup_events(char *dirname, char *event_str, enum uftrace_pattern_type ptype)
{
	pr_warn("event tracing is not supported on macOS\n");
	return -1;
}

void mcount_list_events(void)
{
}

int read_pmu_event(struct mcount_thread_data *mtdp, enum uftrace_event_id id, void *buf)
{
	return -1;
}

void release_pmu_event(struct mcount_thread_data *mtdp, enum uftrace_event_id id)
{
}

void finish_pmu_event(struct mcount_thread_data *mtdp)
{
}

#endif /* __APPLE__ */
