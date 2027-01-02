/*
 * debug routines for uftrace
 *
 * Copyright (C) 2014-2017, LG Electronics, Namhyung Kim <namhyung@gmail.com>
 *
 * Released under the GPL v2.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>

#include "utils/utils.h"

#define TERM_COLOR_NORMAL ""
#define TERM_COLOR_RESET "\033[0m"
#define TERM_COLOR_BOLD "\033[1m"
#define TERM_COLOR_RED "\033[91m" /* bright red */
#define TERM_COLOR_GREEN "\033[32m"
#define TERM_COLOR_YELLOW "\033[33m"
#define TERM_COLOR_BLUE "\033[94m" /* bright blue */
#define TERM_COLOR_MAGENTA "\033[35m"
#define TERM_COLOR_CYAN "\033[36m"
#define TERM_COLOR_GRAY "\033[90m" /* bright black */

#define HTML_COLOR_NORMAL "<span>"
#define HTML_COLOR_RESET "</span>"
#define HTML_COLOR_BOLD "<span style='font-weight:bold'>"
#define HTML_COLOR_RED "<span style='color:red'>" /* bright red */
#define HTML_COLOR_GREEN "<span style='color:green'>"
#define HTML_COLOR_YELLOW "<span style='color:yellow'>"
#define HTML_COLOR_BLUE "<span style='color:blue'>" /* bright blue */
#define HTML_COLOR_MAGENTA "<span style='color:magenta'>"
#define HTML_COLOR_CYAN "<span style='color:cyan'>"
#define HTML_COLOR_GRAY "<span style='color:gray'>" /* bright black */

int debug;
FILE *logfp;
FILE *outfp;
enum color_setting log_color;
enum color_setting out_color;
enum format_mode format_mode;
int dbg_domain[DBG_DOMAIN_MAX];

/* colored output for argspec display */
const char *color_reset = TERM_COLOR_RESET;
const char *color_bold = TERM_COLOR_BOLD;
const char *color_string = TERM_COLOR_MAGENTA;
const char *color_symbol = TERM_COLOR_CYAN;
const char *color_struct = TERM_COLOR_CYAN;
const char *color_enum = TERM_COLOR_BLUE;
const char *color_enum_or = TERM_COLOR_RESET TERM_COLOR_BOLD "|" TERM_COLOR_RESET TERM_COLOR_BLUE;

static const struct color_code {
	char code;
	const char *color;
	const char *html_color;
} colors[] = {
	{ COLOR_CODE_NORMAL, TERM_COLOR_NORMAL, HTML_COLOR_NORMAL },
	{ COLOR_CODE_RESET, TERM_COLOR_RESET, HTML_COLOR_RESET },
	{ COLOR_CODE_RED, TERM_COLOR_RED, HTML_COLOR_RED },
	{ COLOR_CODE_GREEN, TERM_COLOR_GREEN, HTML_COLOR_GREEN },
	{ COLOR_CODE_BLUE, TERM_COLOR_BLUE, HTML_COLOR_BLUE },
	{ COLOR_CODE_YELLOW, TERM_COLOR_YELLOW, HTML_COLOR_YELLOW },
	{ COLOR_CODE_MAGENTA, TERM_COLOR_MAGENTA, HTML_COLOR_MAGENTA },
	{ COLOR_CODE_CYAN, TERM_COLOR_CYAN, HTML_COLOR_CYAN },
	{ COLOR_CODE_GRAY, TERM_COLOR_GRAY, HTML_COLOR_GRAY },
	{ COLOR_CODE_BOLD, TERM_COLOR_BOLD, HTML_COLOR_BOLD },
};

static void color(const char *code, FILE *fp)
{
	size_t len = strlen(code);

	if ((fp == logfp && log_color == COLOR_OFF) || (fp == outfp && out_color == COLOR_OFF))
		return;

	if (fwrite(code, 1, len, fp) == len)
		return; /* ok */

	/* disable color */
	log_color = COLOR_OFF;
	out_color = COLOR_OFF;

	len = sizeof(TERM_COLOR_RESET) - 1;
	if (fwrite(TERM_COLOR_RESET, 1, len, fp) != len)
		pr_dbg("resetting terminal color failed");
}

static bool check_busybox(const char *pager)
{
	struct strv path_strv = STRV_INIT;
	char buf[PATH_MAX];
	char *path;
	int i;
	bool ret = false;

	if (pager == NULL)
		return false;

	if (pager[0] == '/')
		goto check;

	/* search "PATH" env for absolute path */
	strv_split(&path_strv, getenv("PATH"), ":");
	strv_for_each(&path_strv, path, i) {
		snprintf(buf, sizeof(buf), "%s/%s", path, pager);

		if (!access(buf, X_OK)) {
			pager = buf;
			break;
		}
	}
	strv_free(&path_strv);

check:
	path = realpath(pager, NULL);
	if (path) {
		ret = !strncmp("busybox", uftrace_basename(path), 7);
		free(path);
	}

	return ret;
}

void setup_color(enum color_setting color, char *pager)
{
	if (likely(color == COLOR_AUTO)) {
		char *term = getenv("TERM");
		bool dumb = term && !strcmp(term, "dumb");
		bool busybox = false;

		out_color = COLOR_ON;
		log_color = COLOR_ON;

		if (pager) {
			/* less in the busybox doesn't support color */
			busybox = check_busybox(pager);
		}

		if (!isatty(fileno(outfp)) || dumb || busybox)
			out_color = COLOR_OFF;
		if (!isatty(fileno(logfp)) || dumb || busybox)
			log_color = COLOR_OFF;
	}
	else {
		log_color = color;
		out_color = color;
	}

	if (format_mode == FORMAT_HTML) {
		color_reset = HTML_COLOR_RESET;
		color_bold = HTML_COLOR_BOLD;
		color_string = HTML_COLOR_MAGENTA;
		color_symbol = HTML_COLOR_CYAN;
		color_struct = HTML_COLOR_CYAN;
		color_enum = HTML_COLOR_BLUE;
		color_enum_or = HTML_COLOR_RESET HTML_COLOR_BOLD
			"|" HTML_COLOR_RESET HTML_COLOR_BLUE;
	}
	if (out_color != COLOR_ON) {
		color_reset = "";
		color_bold = "";
		color_string = "";
		color_symbol = "";
		color_struct = "";
		color_enum = "";
		color_enum_or = "|";
	}
}

static const char *get_color(char code)
{
	unsigned i;

	if (out_color != COLOR_ON)
		return TERM_COLOR_NORMAL;

	for (i = 0; i < ARRAY_SIZE(colors); i++) {
		if (code == colors[i].code) {
			if (format_mode == FORMAT_HTML)
				return colors[i].html_color;
			else
				return colors[i].color;
		}
	}
	return TERM_COLOR_NORMAL;
}

#ifdef __APPLE__
/* printf() on macOS doesn't support "%m", replace it with the error message */
static void print_fmt(FILE *fp, const char *fmt, va_list ap)
{
	int saved_errno = errno;
	char errbuf[256];
	char buf[2048];
	size_t pos = 0;
	const char *p, *s;

	if (strstr(fmt, "%m") == NULL) {
		vfprintf(fp, fmt, ap);
		return;
	}

	for (p = fmt; *p && pos < sizeof(buf) - 2; p++) {
		if (*p != '%' || p[1] == '\0') {
			buf[pos++] = *p;
			continue;
		}

		p++;
		if (*p != 'm') {
			/* this also handles "%%" followed by 'm' */
			buf[pos++] = '%';
			buf[pos++] = *p;
			continue;
		}

		s = uftrace_strerror(saved_errno, errbuf, sizeof(errbuf));
		while (*s && pos < sizeof(buf) - 2) {
			if (*s == '%')
				buf[pos++] = '%';
			buf[pos++] = *s++;
		}
	}
	buf[pos] = '\0';

	vfprintf(fp, buf, ap);
}
#else
#define print_fmt(fp, fmt, ap) vfprintf(fp, fmt, ap)
#endif

void __pr_dbg(const char *fmt, ...)
{
	va_list ap;

	color(TERM_COLOR_GRAY, logfp);

	va_start(ap, fmt);
	print_fmt(logfp, fmt, ap);
	va_end(ap);

	color(TERM_COLOR_RESET, logfp);
}

void __pr_err(const char *fmt, ...)
{
	va_list ap;

	color(TERM_COLOR_RED, logfp);

	va_start(ap, fmt);
	print_fmt(logfp, fmt, ap);
	va_end(ap);

	color(TERM_COLOR_RESET, logfp);

	DTRAP();
	exit(1);
}

void __pr_err_s(const char *fmt, ...)
{
	va_list ap;
	int saved_errno = errno;
	char buf[512];

	color(TERM_COLOR_RED, logfp);

	va_start(ap, fmt);
	print_fmt(logfp, fmt, ap);
	va_end(ap);

	fprintf(logfp, ": %s\n", uftrace_strerror(saved_errno, buf, sizeof(buf)));

	color(TERM_COLOR_RESET, logfp);

	DTRAP();
	exit(1);
}

void __pr_warn(const char *fmt, ...)
{
	va_list ap;

	color(TERM_COLOR_YELLOW, logfp);

	va_start(ap, fmt);
	print_fmt(logfp, fmt, ap);
	va_end(ap);

	color(TERM_COLOR_RESET, logfp);
}

void __pr_out(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	print_fmt(outfp, fmt, ap);
	va_end(ap);
}

void __pr_color(char code, const char *fmt, ...)
{
	va_list ap;
	const char *sc = get_color(code);
	const char *ec = get_color(COLOR_CODE_RESET);

	color(sc, outfp);

	va_start(ap, fmt);
	print_fmt(outfp, fmt, ap);
	va_end(ap);

	color(ec, outfp);
}

#ifndef LIBMCOUNT
static void __print_time_unit(int64_t delta_nsec, bool needs_sign)
{
	uint64_t delta = llabs(delta_nsec);
	uint64_t delta_small = 0;
	char *units[] = {
		"us", "ms", " s", " m", " h",
	};
	char *color_units[] = {
		"us",
		TERM_COLOR_GREEN "ms" TERM_COLOR_RESET,
		TERM_COLOR_YELLOW " s" TERM_COLOR_RESET,
		TERM_COLOR_RED " m" TERM_COLOR_RESET,
		TERM_COLOR_RED " h" TERM_COLOR_RESET,
	};
	char *html_color_units[] = {
		"us",
		HTML_COLOR_GREEN "ms" HTML_COLOR_RESET,
		HTML_COLOR_YELLOW " s" HTML_COLOR_RESET,
		HTML_COLOR_RED " m" HTML_COLOR_RESET,
		HTML_COLOR_RED " h" HTML_COLOR_RESET,
	};
	char *unit;
	unsigned limit[] = {
		1000, 1000, 1000, 60, 24, INT_MAX,
	};
	unsigned idx;

	if (delta_nsec == 0UL) {
		if (needs_sign)
			pr_out(" ");
		pr_out("%7s %2s", "", "");
		return;
	}

	for (idx = 0; idx < ARRAY_SIZE(units); idx++) {
		delta_small = delta % limit[idx];
		delta = delta / limit[idx];

		if (delta < limit[idx + 1])
			break;
	}

	ASSERT(idx < ARRAY_SIZE(units));

	/* for some error cases */
	if (delta > 999)
		delta = delta_small = 999;

	if (out_color == COLOR_ON) {
		if (format_mode == FORMAT_HTML)
			unit = html_color_units[idx];
		else
			unit = color_units[idx];
	}
	else
		unit = units[idx];

	if (needs_sign) {
		const char *signs[] = { "+", "-" };
		const char *color_signs[] = {
			TERM_COLOR_RED "+",  TERM_COLOR_MAGENTA "+", TERM_COLOR_NORMAL "+",
			TERM_COLOR_BLUE "-", TERM_COLOR_CYAN "-",    TERM_COLOR_NORMAL "-",
		};
		const char *html_color_signs[] = {
			HTML_COLOR_RED "+",  HTML_COLOR_MAGENTA "+", HTML_COLOR_NORMAL "+",
			HTML_COLOR_BLUE "-", HTML_COLOR_CYAN "-",    HTML_COLOR_NORMAL "-",
		};
		int sign_idx = (delta_nsec > 0);
		int indent = (delta >= 100) ? 0 : (delta >= 10) ? 1 : 2;
		const char *sign = signs[sign_idx];
		const char *ends = TERM_COLOR_NORMAL;

		if (out_color == COLOR_ON) {
			if (delta_nsec >= 100000)
				sign_idx = 0;
			else if (delta_nsec >= 5000)
				sign_idx = 1;
			else if (delta_nsec > 0)
				sign_idx = 2;
			else if (delta_nsec <= -100000)
				sign_idx = 3;
			else if (delta_nsec <= -5000)
				sign_idx = 4;
			else
				sign_idx = 5;

			if (format_mode == FORMAT_HTML) {
				sign = html_color_signs[sign_idx];
				ends = HTML_COLOR_RESET;
			}
			else {
				sign = color_signs[sign_idx];
				ends = TERM_COLOR_RESET;
			}
		}

		pr_out("%*s%s%" PRId64 ".%03" PRIu64 "%s %s", indent, "", sign, delta, delta_small,
		       ends, unit);
	}
	else
		pr_out("%3" PRIu64 ".%03" PRIu64 " %s", delta, delta_small, unit);
}

void print_time_unit(uint64_t delta_nsec)
{
	__print_time_unit(delta_nsec, false);
}

void print_timestamp(uint64_t timestamp)
{
	uint64_t sec = timestamp / NSEC_PER_SEC;
	uint64_t nsec = timestamp % NSEC_PER_SEC;

	pr_out("%8" PRIu64 ".%09" PRIu64, sec, nsec);
}

void print_diff_percent(uint64_t base_nsec, uint64_t pair_nsec)
{
	double percent;
	const char *sc;
	const char *ec = get_color(COLOR_CODE_RESET);

	if (base_nsec == 0) {
		sc = get_color(COLOR_CODE_RED);
		pr_out("%s%7s%s ", sc, "N/A", ec);
		return;
	}
	if (pair_nsec == 0) {
		sc = get_color(COLOR_CODE_BLUE);
		pr_out("%s%7s%s ", sc, "N/A", ec);
		return;
	}

	percent = 100.0 * (int64_t)(pair_nsec - base_nsec) / base_nsec;

	/* for some error cases */
	if (percent > 999.99)
		percent = 999.99;
	else if (percent < -999.99)
		percent = -999.99;

	sc = percent > 30  ? get_color(COLOR_CODE_RED) :
	     percent > 3   ? get_color(COLOR_CODE_MAGENTA) :
	     percent < -30 ? get_color(COLOR_CODE_BLUE) :
	     percent < -3  ? get_color(COLOR_CODE_CYAN) :
			     get_color(COLOR_CODE_NORMAL);

	pr_out("%s%+7.2f%s%%", sc, percent, ec);
}

void print_diff_time_unit(uint64_t base_nsec, uint64_t pair_nsec)
{
	if (base_nsec == pair_nsec)
		pr_out("%11s", "0 us");
	else
		__print_time_unit(pair_nsec - base_nsec, true);
}

void print_diff_count(uint64_t base, uint64_t pair)
{
	char diff_colors[] = {
		COLOR_CODE_RED,
		COLOR_CODE_BLUE,
	};
	int sign_idx = (pair < base);
	int64_t diff = pair - base;
	const char *sc = get_color(diff_colors[sign_idx]);
	const char *ec = get_color(COLOR_CODE_RESET);

	if (diff != 0)
		pr_out("%s%+9" PRId64 "%s", sc, diff, ec);
	else
		pr_out("%9s", "+0");
}

void print_diff_percent_point(double base, double pair)
{
	double diff = pair - base;
	const char *sc;
	const char *ec = get_color(COLOR_CODE_RESET);

	/* for some error cases */
	if (diff > 999.99)
		diff = 999.99;
	else if (diff < -999.99)
		diff = -999.99;

	sc = diff > 30	? get_color(COLOR_CODE_RED) :
	     diff > 3	? get_color(COLOR_CODE_MAGENTA) :
	     diff < -30 ? get_color(COLOR_CODE_BLUE) :
	     diff < -3	? get_color(COLOR_CODE_CYAN) :
			  get_color(COLOR_CODE_NORMAL);

	pr_out("%s%+7.2f%%pt%s", sc, diff, ec);
}
#endif

#ifdef UNIT_TEST
TEST_CASE(debug_color)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *fp;

	pr_dbg("check setup_color with COLOR_ON and COLOR_OFF\n");
	setup_color(COLOR_ON, NULL);
	TEST_EQ(out_color, COLOR_ON);
	TEST_EQ(log_color, COLOR_ON);
	TEST_STREQ(color_reset, TERM_COLOR_RESET);

	format_mode = FORMAT_HTML;
	setup_color(COLOR_ON, NULL);
	TEST_STREQ(color_reset, HTML_COLOR_RESET);
	TEST_STREQ(color_bold, HTML_COLOR_BOLD);

	setup_color(COLOR_OFF, NULL);
	TEST_EQ(out_color, COLOR_OFF);
	TEST_STREQ(color_reset, "");
	TEST_STREQ(color_enum_or, "|");

	pr_dbg("check setup_color with COLOR_AUTO and pager\n");
	format_mode = FORMAT_NORMAL;
	setenv("TERM", "dumb", 1);
	setup_color(COLOR_AUTO, "sh");
	TEST_EQ(out_color, COLOR_OFF);
	setup_color(COLOR_AUTO, "/bin/sh");
	TEST_EQ(out_color, COLOR_OFF);

	pr_dbg("check pr_color, pr_warn, pr_dbg output\n");
	fp = open_memstream(&buf, &len);
	TEST_NE(fp, NULL);
	outfp = logfp = fp;

	setup_color(COLOR_ON, NULL);
	__pr_color(COLOR_CODE_RED, "red");
	__pr_color('?', "none");
	__pr_warn("warn");
	__pr_dbg("dbg");

	format_mode = FORMAT_HTML;
	setup_color(COLOR_ON, NULL);
	__pr_color(COLOR_CODE_GREEN, "green");

	setup_color(COLOR_OFF, NULL);
	__pr_color(COLOR_CODE_BLUE, "plain");
	__pr_out("out");

	fclose(fp);
	outfp = logfp = stdout;
	format_mode = FORMAT_NORMAL;

	TEST_NE(strstr(buf, TERM_COLOR_RED "red" TERM_COLOR_RESET), NULL);
	TEST_NE(strstr(buf, HTML_COLOR_GREEN "green" HTML_COLOR_RESET), NULL);
	TEST_NE(strstr(buf, TERM_COLOR_YELLOW "warn" TERM_COLOR_RESET), NULL);
	TEST_NE(strstr(buf, TERM_COLOR_GRAY "dbg" TERM_COLOR_RESET), NULL);
	TEST_NE(strstr(buf, "plainout"), NULL);

	free(buf);
	return TEST_OK;
}

TEST_CASE(debug_print_time)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *fp;

	pr_dbg("check print_time_unit across units and formats\n");
	fp = open_memstream(&buf, &len);
	TEST_NE(fp, NULL);
	outfp = fp;

	setup_color(COLOR_OFF, NULL);
	print_time_unit(0);
	pr_out("|");
	print_time_unit(1234);
	pr_out("|");
	print_time_unit(1234567);
	pr_out("|");
	print_time_unit(1234567890ULL);
	pr_out("|");
	print_time_unit(125000000000ULL);
	pr_out("|");
	print_time_unit(100ULL * 24 * 60 * NSEC_PER_SEC);
	pr_out("|");
	print_time_unit(2000ULL * 24 * 60 * NSEC_PER_SEC);
	pr_out("|");
	print_timestamp(12345678901ULL);

	setup_color(COLOR_ON, NULL);
	pr_out("|");
	print_time_unit(1234567);

	format_mode = FORMAT_HTML;
	setup_color(COLOR_ON, NULL);
	pr_out("|");
	print_time_unit(1234567);

	fclose(fp);
	outfp = stdout;
	format_mode = FORMAT_NORMAL;

	TEST_NE(strstr(buf,
		       "          |  1.234 us|  1.234 ms|  1.234  s|  2.005  m|100.000  h|999.999  h|      12.345678901"),
		NULL);
	TEST_NE(strstr(buf, "1.234 " TERM_COLOR_GREEN "ms" TERM_COLOR_RESET), NULL);
	TEST_NE(strstr(buf, "1.234 " HTML_COLOR_GREEN "ms" HTML_COLOR_RESET), NULL);

	free(buf);
	return TEST_OK;
}

TEST_CASE(debug_print_diff)
{
	char *buf = NULL;
	size_t len = 0;
	FILE *fp;

	pr_dbg("check print_diff_* functions\n");
	fp = open_memstream(&buf, &len);
	TEST_NE(fp, NULL);
	outfp = fp;

	setup_color(COLOR_OFF, NULL);
	print_diff_percent(0, 100);
	print_diff_percent(100, 0);
	print_diff_percent(100, 150);
	print_diff_percent(100, 105);
	print_diff_percent(100, 100);
	print_diff_percent(100, 95);
	print_diff_percent(100, 50);
	print_diff_percent(1, 10000);

	print_diff_time_unit(100, 100);
	print_diff_time_unit(1000, 2000);
	print_diff_time_unit(2000, 1000);

	setup_color(COLOR_ON, NULL);
	print_diff_time_unit(0, 200000);
	print_diff_time_unit(0, 10000);
	print_diff_time_unit(0, 1000);
	print_diff_time_unit(200000, 0);
	print_diff_time_unit(10000, 0);
	print_diff_time_unit(1000, 0);

	format_mode = FORMAT_HTML;
	setup_color(COLOR_ON, NULL);
	print_diff_time_unit(0, 200000);

	format_mode = FORMAT_NORMAL;
	setup_color(COLOR_OFF, NULL);
	print_diff_count(10, 15);
	print_diff_count(15, 10);
	print_diff_count(10, 10);

	print_diff_percent_point(10.0, 50.0);
	print_diff_percent_point(10.0, 15.0);
	print_diff_percent_point(10.0, 10.0);
	print_diff_percent_point(15.0, 10.0);
	print_diff_percent_point(50.0, 10.0);
	print_diff_percent_point(0.0, 2000.0);
	print_diff_percent_point(2000.0, 0.0);

	fclose(fp);
	outfp = stdout;

	TEST_NE(strstr(buf, "N/A"), NULL);
	TEST_NE(strstr(buf, "+50.00%"), NULL);
	TEST_NE(strstr(buf, "+999.99%"), NULL);
	TEST_NE(strstr(buf, "0 us"), NULL);
	TEST_NE(strstr(buf, TERM_COLOR_RED "+200.000" TERM_COLOR_RESET), NULL);
	TEST_NE(strstr(buf, HTML_COLOR_RED "+200.000" HTML_COLOR_RESET), NULL);
	TEST_NE(strstr(buf, "+5"), NULL);
	TEST_NE(strstr(buf, "-5"), NULL);
	TEST_NE(strstr(buf, "+0"), NULL);
	TEST_NE(strstr(buf, "+40.00%pt"), NULL);
	TEST_NE(strstr(buf, "+999.99%pt"), NULL);
	TEST_NE(strstr(buf, "-999.99%pt"), NULL);

	free(buf);
	return TEST_OK;
}
#endif /* UNIT_TEST */
