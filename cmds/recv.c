#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#ifdef __linux__
#include <sys/epoll.h>
#include <sys/signalfd.h>
#endif
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "uftrace.h"
#include "utils/list.h"
#include "utils/utils.h"

#ifndef SOL_TCP
#define SOL_TCP IPPROTO_TCP
#endif

#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 0
#endif

#ifdef __linux__
struct client_data {
	struct list_head list;
	int sock;
	char *dirname;
};

static LIST_HEAD(client_list);

static int server_socket(struct uftrace_opts *opts)
{
	int sock;
	int on = 1;
	struct sockaddr_in addr = {
		.sin_family	= AF_INET,
		.sin_addr	= {
			.s_addr	= htonl(INADDR_ANY),
		},
		.sin_port	= htons(opts->port),
	};

	sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sock < 0)
		pr_err("socket creation failed");

	if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0)
		pr_warn("socket setting failed\n");

	if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0)
		pr_err("socket bind failed (port: %d)", opts->port);

	if (listen(sock, 5) < 0)
		pr_err("socket listen failed");

	return sock;
}

static int signal_fd(struct uftrace_opts *opts)
{
	int fd;
	sigset_t mask;

	sigemptyset(&mask);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGCHLD);

	if (sigprocmask(SIG_BLOCK, &mask, NULL) < 0)
		pr_err("signal block failed");

	fd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
	if (fd < 0)
		pr_err("signalfd failed");

	return fd;
}

#endif /* __linux__ */

/* client (record) side API */
int setup_client_socket(struct uftrace_opts *opts)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(opts->port),
	};
	struct addrinfo *results, hints;
	int err;
	int sock;
	int one = 1;

	/*
	 * Comment for the migration to use getaddrinfo()
	 * in order to not use the deprecated gethostbyname():
	 *
	 * Next, we may want to loop over trying all addresses returned
	 * by getaddrinfo(). (like in the example loops linked below)
	 *
	 * After this, the code could be made IPv4/IPv6-agnostic: For this,
	 * we'd change sockaddr_in to sockaddr_storage, check ai_family,
	 * and use AF_UNSPEC in place of AF_INET which will allow getaddrinfo()
	 * to return IPv4 and IPv6 addrs. (and the server would be updated too)
	 *
	 * A very nice example is shown in the accepted answer and answer 8 here:
	 * stackoverflow.com/questions/52727565/client-in-c-use-gethostbyname-or-getaddrinfo
	 */
	memset(&hints, 0, sizeof hints);
	hints.ai_family = addr.sin_family;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_protocol = IPPROTO_TCP;

	err = getaddrinfo(opts->host, NULL, &hints, &results);
	if (err)
		pr_err_ns("Failed to resolve host %s: %s\n", opts->host, gai_strerror(err));

	addr.sin_addr = ((struct sockaddr_in *)results->ai_addr)->sin_addr;
	freeaddrinfo(results);

	sock = socket(hints.ai_family, hints.ai_socktype | SOCK_CLOEXEC, 0);
	if (sock < 0)
		pr_err("socket create failed");

	if (setsockopt(sock, SOL_TCP, TCP_NODELAY, &one, sizeof(one)) != 0)
		pr_warn("socket setting failed\n");

	if (connect(sock, (const struct sockaddr *)&addr, sizeof(addr)) < 0)
		pr_err("socket connect failed (host: %s, port: %d)", opts->host, opts->port);

	return sock;
}

void send_trace_dir_name(int sock, char *name)
{
	ssize_t len = strlen(name);
	struct uftrace_msg msg = {
		.magic = htons(UFTRACE_MSG_MAGIC),
		.type = htons(UFTRACE_MSG_SEND_DIR_NAME),
		.len = htonl(len),
	};
	struct iovec iov[] = {
		{
			.iov_base = &msg,
			.iov_len = sizeof(msg),
		},
		{
			.iov_base = name,
			.iov_len = len,
		},
	};

	pr_dbg2("send UFTRACE_MSG_SEND_HDR\n");
	if (writev_all(sock, iov, ARRAY_SIZE(iov)) < 0)
		pr_err("send header failed");
}

void send_trace_data(int sock, int tid, void *data, size_t len)
{
	int32_t msg_tid = htonl(tid);
	struct uftrace_msg msg = {
		.magic = htons(UFTRACE_MSG_MAGIC),
		.type = htons(UFTRACE_MSG_SEND_DATA),
		.len = htonl(sizeof(msg_tid) + len),
	};
	struct iovec iov[] = {
		{
			.iov_base = &msg,
			.iov_len = sizeof(msg),
		},
		{
			.iov_base = &msg_tid,
			.iov_len = sizeof(msg_tid),
		},
		{
			.iov_base = data,
			.iov_len = len,
		},
	};

	pr_dbg2("send UFTRACE_MSG_SEND_DATA\n");
	if (writev_all(sock, iov, ARRAY_SIZE(iov)) < 0)
		pr_err("send data failed");
}

void send_trace_kernel_data(int sock, int cpu, void *data, size_t len)
{
	int32_t msg_cpu = htonl(cpu);
	struct uftrace_msg msg = {
		.magic = htons(UFTRACE_MSG_MAGIC),
		.type = htons(UFTRACE_MSG_SEND_KERNEL_DATA),
		.len = htonl(sizeof(msg_cpu) + len),
	};
	struct iovec iov[] = {
		{
			.iov_base = &msg,
			.iov_len = sizeof(msg),
		},
		{
			.iov_base = &msg_cpu,
			.iov_len = sizeof(msg_cpu),
		},
		{
			.iov_base = data,
			.iov_len = len,
		},
	};

	pr_dbg2("send UFTRACE_MSG_SEND_KERNEL_DATA\n");
	if (writev_all(sock, iov, ARRAY_SIZE(iov)) < 0)
		pr_err("send kernel data failed");
}

void send_trace_perf_data(int sock, int cpu, void *data, size_t len)
{
	int32_t msg_cpu = htonl(cpu);
	struct uftrace_msg msg = {
		.magic = htons(UFTRACE_MSG_MAGIC),
		.type = htons(UFTRACE_MSG_SEND_PERF_DATA),
		.len = htonl(sizeof(msg_cpu) + len),
	};
	struct iovec iov[] = {
		{
			.iov_base = &msg,
			.iov_len = sizeof(msg),
		},
		{
			.iov_base = &msg_cpu,
			.iov_len = sizeof(msg_cpu),
		},
		{
			.iov_base = data,
			.iov_len = len,
		},
	};

	pr_dbg2("send UFTRACE_MSG_SEND_PERF_DATA\n");
	if (writev_all(sock, iov, ARRAY_SIZE(iov)) < 0)
		pr_err("send kernel data failed");
}

void send_trace_metadata(int sock, const char *dirname, char *filename)
{
	int fd;
	void *buf;
	size_t len;
	char *pathname = NULL;
	struct stat stbuf;
	int32_t namelen = strlen(filename);
	struct uftrace_msg msg = {
		.magic = htons(UFTRACE_MSG_MAGIC),
		.type = htons(UFTRACE_MSG_SEND_META_DATA),
		.len = sizeof(namelen) + namelen,
	};
	struct iovec iov[4] = {
		{
			.iov_base = &msg,
			.iov_len = sizeof(msg),
		},
		{
			.iov_base = &namelen,
			.iov_len = sizeof(namelen),
		},
		{
			.iov_base = filename,
			.iov_len = namelen,
		},
		{ /* to be filled */ },
	};

	if (dirname)
		xasprintf(&pathname, "%s/%s", dirname, filename);
	else
		pathname = xstrdup(filename);

	fd = open(pathname, O_RDONLY);
	if (fd < 0)
		pr_err("open %s failed", pathname);

	if (fstat(fd, &stbuf) < 0)
		pr_err("stat %s failed", pathname);

	len = stbuf.st_size;
	buf = xmalloc(len);

	msg.len = htonl(msg.len + len);
	iov[3].iov_base = buf;
	iov[3].iov_len = len;

	if (read_all(fd, buf, len) < 0)
		pr_err("map read failed");

	namelen = htonl(namelen);

	pr_dbg2("send UFTRACE_MSG_SEND_META_DATA: %s\n", filename);
	if (writev_all(sock, iov, ARRAY_SIZE(iov)) < 0)
		pr_err("send metadata failed");

	free(pathname);
	free(buf);
	close(fd);
}

void send_trace_info(int sock, struct uftrace_file_header *hdr, void *info, int len)
{
	struct uftrace_msg msg = {
		.magic = htons(UFTRACE_MSG_MAGIC),
		.type = htons(UFTRACE_MSG_SEND_INFO),
		.len = htonl(sizeof(*hdr) + len),
	};
	struct iovec iov[] = {
		{
			.iov_base = &msg,
			.iov_len = sizeof(msg),
		},
		{
			.iov_base = hdr,
			.iov_len = sizeof(*hdr),
		},
		{
			.iov_base = info,
			.iov_len = len,
		},
	};

	hdr->version = htonl(hdr->version);
	hdr->header_size = htons(hdr->header_size);
	hdr->feat_mask = htonq(hdr->feat_mask);
	hdr->info_mask = htonq(hdr->info_mask);
	hdr->max_stack = htons(hdr->max_stack);

	pr_dbg2("send UFTRACE_MSG_SEND_INFO\n");
	if (writev_all(sock, iov, ARRAY_SIZE(iov)) < 0)
		pr_err("send metadata failed");
}

void send_trace_end(int sock)
{
	struct uftrace_msg msg = {
		.magic = htons(UFTRACE_MSG_MAGIC),
		.type = htons(UFTRACE_MSG_SEND_END),
	};

	pr_dbg2("send UFTRACE_MSG_SEND_END\n");
	if (write_all(sock, &msg, sizeof(msg)) < 0)
		pr_err("send end failed");
}

/* server (recv) side API */
#ifdef __linux__
static struct client_data *find_client(int sock)
{
	struct client_data *c;

	list_for_each_entry(c, &client_list, list) {
		if (c->sock == sock)
			return c;
	}
	return NULL;
}

#define O_CLIENT_FLAGS (O_WRONLY | O_APPEND | O_CREAT)

static void write_client_file(struct client_data *c, char *filename, int nr, ...)
{
	int i, fd;
	va_list ap;
	struct iovec iov[nr];
	char buf[PATH_MAX];

	snprintf(buf, sizeof(buf), "%s/%s", c->dirname, filename);
	fd = open(buf, O_CLIENT_FLAGS, 0644);
	if (fd < 0)
		pr_err("file open failed: %s", buf);

	va_start(ap, nr);
	for (i = 0; i < nr; i++) {
		iov[i].iov_base = va_arg(ap, void *);
		iov[i].iov_len = va_arg(ap, int);
	}
	va_end(ap);

	if (writev_all(fd, iov, nr) < 0)
		pr_err("write client data failed on %s", buf);

	close(fd);
}

/*
 * A path component that arrives over the network must not escape the
 * directory the receiver is writing into. Reject an absolute path, an empty
 * path and any ".." component. The empty case matters because the caller
 * joins with "%s/%s": an empty directory name makes the result absolute.
 */
static bool unsafe_recv_path(const char *path)
{
	const char *p = path;

	if (*p == '/' || *p == '\0')
		return true;

	while (p != NULL) {
		if (!strncmp(p, "../", 3) || !strcmp(p, ".."))
			return true;

		p = strchr(p, '/');
		if (p != NULL)
			p++;
	}
	return false;
}

static void recv_trace_dir_name(int sock, int len)
{
	char dirname[PATH_MAX];
	struct client_data *client;

	if (len <= 0 || len >= (int)sizeof(dirname))
		pr_err_ns("invalid dir name length received\n");

	if (read_all(sock, dirname, len) < 0)
		pr_err("recv header failed");
	dirname[len] = '\0';

	if (unsafe_recv_path(dirname))
		pr_err_ns("unsafe directory name received\n");

	client = xmalloc(sizeof(*client));

	client->sock = sock;
	client->dirname = xstrdup(dirname);
	INIT_LIST_HEAD(&client->list);

	create_directory(dirname);
	pr_dbg3("create directory: %s\n", dirname);

	list_add(&client->list, &client_list);
}

static void recv_trace_data(int sock, int len)
{
	struct client_data *client;
	int32_t tid;
	char *filename = NULL;
	void *buffer;

	client = find_client(sock);
	if (client == NULL)
		pr_err_ns("no client on this socket\n");

	if (read_all(sock, &tid, sizeof(tid)) < 0)
		pr_err("recv tid failed");
	tid = ntohl(tid);

	xasprintf(&filename, "%d.dat", tid);

	len -= sizeof(tid);
	buffer = xmalloc(len);

	if (read_all(sock, buffer, len) < 0)
		pr_err("recv buffer failed");

	write_client_file(client, filename, 1, buffer, len);

	free(buffer);
	free(filename);
}

static void recv_trace_kernel_data(int sock, int len)
{
	struct client_data *client;
	int32_t cpu;
	char *filename = NULL;
	void *buffer;

	client = find_client(sock);
	if (client == NULL)
		pr_err_ns("no client on this socket\n");

	if (read_all(sock, &cpu, sizeof(cpu)) < 0)
		pr_err("recv cpu failed");
	cpu = ntohl(cpu);

	xasprintf(&filename, "kernel-cpu%d.dat", cpu);

	len -= sizeof(cpu);
	buffer = xmalloc(len);

	if (read_all(sock, buffer, len) < 0)
		pr_err("recv buffer failed");

	write_client_file(client, filename, 1, buffer, len);

	free(buffer);
	free(filename);
}

static void recv_trace_perf_data(int sock, int len)
{
	struct client_data *client;
	int32_t cpu;
	char *filename = NULL;
	void *buffer;

	client = find_client(sock);
	if (client == NULL)
		pr_err_ns("no client on this socket\n");

	if (read_all(sock, &cpu, sizeof(cpu)) < 0)
		pr_err("recv cpu failed");
	cpu = ntohl(cpu);

	xasprintf(&filename, "perf-cpu%d.dat", cpu);

	len -= sizeof(cpu);
	buffer = xmalloc(len);

	if (read_all(sock, buffer, len) < 0)
		pr_err("recv buffer failed");

	write_client_file(client, filename, 1, buffer, len);

	free(buffer);
	free(filename);
}

static void recv_trace_metadata(int sock, int len)
{
	struct client_data *client;
	int32_t namelen;
	char *filename = NULL;
	void *filedata;

	client = find_client(sock);
	if (client == NULL)
		pr_err_ns("no client on this socket\n");

	if (read_all(sock, &namelen, sizeof(namelen)) < 0)
		pr_err("recv symfile name length failed");

	namelen = ntohl(namelen);
	if (namelen > len)
		pr_err_ns("invalid namelen received");

	filename = xmalloc(namelen + 1);

	if (read_all(sock, filename, namelen) < 0)
		pr_err("recv file name failed");
	filename[namelen] = '\0';

	if (unsafe_recv_path(filename))
		pr_err_ns("unsafe metadata file name received\n");

	len -= sizeof(namelen) + namelen;
	filedata = xmalloc(len);

	pr_dbg2("reading %s (%d bytes)\n", filename, len);
	if (read_all(sock, filedata, len) < 0)
		pr_err("recv symfile failed");

	write_client_file(client, filename, 1, filedata, len);

	free(filedata);
	free(filename);
}

static void recv_trace_info(int sock, int len)
{
	struct client_data *client;
	struct uftrace_file_header hdr;
	void *info;

	client = find_client(sock);
	if (client == NULL)
		pr_err_ns("no client on this socket\n");

	if (read_all(sock, &hdr, sizeof(hdr)) < 0)
		pr_err("recv file header failed");

	hdr.version = ntohl(hdr.version);
	hdr.header_size = ntohs(hdr.header_size);
	hdr.feat_mask = ntohq(hdr.feat_mask);
	hdr.info_mask = ntohq(hdr.info_mask);
	hdr.max_stack = ntohs(hdr.max_stack);

	len -= sizeof(hdr);
	info = xmalloc(len);

	if (read_all(sock, info, len) < 0)
		pr_err("recv info failed");

	write_client_file(client, "info", 2, &hdr, sizeof(hdr), info, len);

	free(info);
}

static void recv_trace_end(int sock, int efd)
{
	struct client_data *client;

	client = find_client(sock);
	if (client) {
		list_del(&client->list);

		pr_dbg("wrote client data to %s\n", client->dirname);

		free(client->dirname);
		free(client);
	}

	if (epoll_ctl(efd, EPOLL_CTL_DEL, sock, NULL) < 0)
		pr_err("epoll del failed");

	close(sock);
}

static void execute_run_cmd(char **argv)
{
	int pid;

	if (!argv)
		return;

	pid = fork();
	if (pid < 0)
		pr_err("cannot start child process");

	if (pid == 0) {
		execvp(argv[0], argv);
		pr_err("Failed to execute '%s'", argv[0]);
	}
}

static void epoll_add(int efd, int fd, unsigned event)
{
	struct epoll_event ev = {
		.events	= event,
		.data	= {
			.fd = fd,
		},
	};

	if (epoll_ctl(efd, EPOLL_CTL_ADD, fd, &ev) < 0)
		pr_err("epoll add failed");
}

static void handle_server_sock(struct epoll_event *ev, int efd)
{
	int client;
	int sock = ev->data.fd;
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	char hbuf[NI_MAXHOST];

	client = accept4(sock, (struct sockaddr *)&addr, &len, SOCK_CLOEXEC);
	if (client < 0)
		pr_err("socket accept failed");

	getnameinfo((struct sockaddr *)&addr, len, hbuf, sizeof(hbuf), NULL, 0, NI_NUMERICHOST);

	epoll_add(efd, client, EPOLLIN);
	pr_dbg("new connection added from %s\n", hbuf);
}

static void handle_client_sock(struct epoll_event *ev, int efd, struct uftrace_opts *opts)
{
	int sock = ev->data.fd;
	struct uftrace_msg msg;

	if (ev->events & (EPOLLERR | EPOLLHUP)) {
		pr_dbg("client socket closed\n");
		recv_trace_end(sock, efd);
		return;
	}

	if (read_all(sock, &msg, sizeof(msg)) < 0)
		pr_err("message recv failed");

	msg.magic = ntohs(msg.magic);
	msg.type = ntohs(msg.type);
	msg.len = ntohl(msg.len);

	if (msg.magic != UFTRACE_MSG_MAGIC)
		pr_err_ns("invalid message\n");

	switch (msg.type) {
	case UFTRACE_MSG_SEND_DIR_NAME:
		pr_dbg2("receive UFTRACE_MSG_SEND_DIR_NAME\n");
		recv_trace_dir_name(sock, msg.len);
		break;
	case UFTRACE_MSG_SEND_DATA:
		pr_dbg2("receive UFTRACE_MSG_SEND_DATA\n");
		recv_trace_data(sock, msg.len);
		break;
	case UFTRACE_MSG_SEND_KERNEL_DATA:
		pr_dbg2("receive UFTRACE_MSG_SEND_KERNEL_DATA\n");
		recv_trace_kernel_data(sock, msg.len);
		break;
	case UFTRACE_MSG_SEND_PERF_DATA:
		pr_dbg2("receive UFTRACE_MSG_SEND_PERF_DATA\n");
		recv_trace_perf_data(sock, msg.len);
		break;
	case UFTRACE_MSG_SEND_INFO:
		pr_dbg2("receive UFTRACE_MSG_SEND_INFO\n");
		recv_trace_info(sock, msg.len);
		break;
	case UFTRACE_MSG_SEND_META_DATA:
		pr_dbg2("receive UFTRACE_MSG_SEND_META_DATA\n");
		recv_trace_metadata(sock, msg.len);
		break;
	case UFTRACE_MSG_SEND_END:
		pr_dbg2("receive UFTRACE_MSG_SEND_END\n");
		recv_trace_end(sock, efd);
		execute_run_cmd(opts->run_cmd);
		break;
	default:
		pr_dbg("unknown message: %d\n", msg.type);
		break;
	}
}

int command_recv(int argc, char *argv[], struct uftrace_opts *opts)
{
	struct signalfd_siginfo si;
	int sock;
	int sigfd;
	int efd;

	if (strcmp(opts->dirname, UFTRACE_DIR_NAME)) {
		char *dirname = "current";

		if ((mkdir(opts->dirname, 0755) == 0 || errno == EEXIST) &&
		    chdir(opts->dirname) == 0)
			dirname = opts->dirname;

		pr_dbg("saving to %s directory\n", dirname);
	}

	sock = server_socket(opts);
	sigfd = signal_fd(opts);

	efd = epoll_create1(EPOLL_CLOEXEC);
	if (efd < 0)
		pr_err("epoll create failed");

	epoll_add(efd, sock, EPOLLIN);
	epoll_add(efd, sigfd, EPOLLIN);

	while (!uftrace_done) {
		struct epoll_event ev[10];
		int i, len;

		len = epoll_wait(efd, ev, 10, -1);
		if (len < 0)
			pr_err("epoll wait failed");

		for (i = 0; i < len; i++) {
			if (ev[i].data.fd == sigfd) {
				int nr = read(sigfd, &si, sizeof si);
				if (nr > 0 && si.ssi_signo == SIGCHLD)
					waitpid(-1, NULL, WNOHANG);
				else
					uftrace_done = true;
			}
			else if (ev[i].data.fd == sock)
				handle_server_sock(&ev[i], efd);
			else
				handle_client_sock(&ev[i], efd, opts);
		}
	}

	close(efd);
	close(sigfd);
	close(sock);
	return 0;
}
#else /* !__linux__ */
int command_recv(int argc, char *argv[], struct uftrace_opts *opts)
{
	pr_warn("recv command is only supported on Linux\n");
	return -1;
}
#endif /* __linux__ */

#if defined(UNIT_TEST) && defined(__linux__)
static int read_file_content(const char *path, void *buf, size_t len)
{
	int fd = open(path, O_RDONLY);
	int ret;

	if (fd < 0)
		return -1;
	ret = read_all(fd, buf, len);
	close(fd);
	return ret;
}

TEST_CASE(recv_command)
{
	struct uftrace_opts opts = {};
	struct epoll_event ev;
	struct uftrace_file_header hdr = {
		.magic = UFTRACE_MAGIC_STR,
		.version = UFTRACE_FILE_VERSION,
		.header_size = sizeof(hdr),
		.feat_mask = TASK_SESSION,
		.info_mask = 0x1234,
		.max_stack = 1024,
	};
	struct uftrace_file_header recv_hdr;
	char tdata[] = "trace-data";
	char kdata[] = "kernel-data";
	char pdata[] = "perf-data";
	char mdata[] = "meta-data";
	char idata[] = "info-data";
	char buf[64];
	int fds[2], efd, fd;

	TEST_EQ(create_directory("recv-src-test"), 0);
	fd = open("recv-src-test/meta.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	TEST_GE(fd, 0);
	TEST_EQ(write_all(fd, mdata, sizeof(mdata)), 0);
	close(fd);

	TEST_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
	efd = epoll_create1(EPOLL_CLOEXEC);
	TEST_GE(efd, 0);
	epoll_add(efd, fds[1], EPOLLIN);

	ev.events = EPOLLIN;
	ev.data.fd = fds[1];

	pr_dbg("send and receive dir name, trace, kernel, perf, metadata, and info\n");
	send_trace_dir_name(fds[0], "recv-dst-test");
	handle_client_sock(&ev, efd, &opts);

	send_trace_data(fds[0], 1234, tdata, sizeof(tdata));
	handle_client_sock(&ev, efd, &opts);

	send_trace_kernel_data(fds[0], 0, kdata, sizeof(kdata));
	handle_client_sock(&ev, efd, &opts);

	send_trace_perf_data(fds[0], 1, pdata, sizeof(pdata));
	handle_client_sock(&ev, efd, &opts);

	send_trace_metadata(fds[0], "recv-src-test", "meta.txt");
	handle_client_sock(&ev, efd, &opts);

	send_trace_info(fds[0], &hdr, idata, sizeof(idata));
	handle_client_sock(&ev, efd, &opts);

	send_trace_end(fds[0]);
	handle_client_sock(&ev, efd, &opts);
	TEST_EQ(read(fds[0], buf, 1), 0);
	close(fds[0]);

	pr_dbg("verify received files and contents\n");
	TEST_EQ(read_file_content("recv-dst-test/1234.dat", buf, sizeof(tdata)), 0);
	TEST_MEMEQ(buf, tdata, sizeof(tdata));

	TEST_EQ(read_file_content("recv-dst-test/kernel-cpu0.dat", buf, sizeof(kdata)), 0);
	TEST_MEMEQ(buf, kdata, sizeof(kdata));

	TEST_EQ(read_file_content("recv-dst-test/perf-cpu1.dat", buf, sizeof(pdata)), 0);
	TEST_MEMEQ(buf, pdata, sizeof(pdata));

	TEST_EQ(read_file_content("recv-dst-test/meta.txt", buf, sizeof(mdata)), 0);
	TEST_MEMEQ(buf, mdata, sizeof(mdata));

	fd = open("recv-dst-test/info", O_RDONLY);
	TEST_GE(fd, 0);
	TEST_EQ(read_all(fd, &recv_hdr, sizeof(recv_hdr)), 0);
	TEST_EQ(read_all(fd, buf, sizeof(idata)), 0);
	close(fd);
	TEST_EQ(recv_hdr.version, UFTRACE_FILE_VERSION);
	TEST_EQ(recv_hdr.header_size, sizeof(recv_hdr));
	TEST_EQ(recv_hdr.feat_mask, TASK_SESSION);
	TEST_EQ(recv_hdr.info_mask, 0x1234);
	TEST_EQ(recv_hdr.max_stack, 1024);
	TEST_MEMEQ(buf, idata, sizeof(idata));

	pr_dbg("check client disconnect handling\n");
	TEST_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
	epoll_add(efd, fds[1], EPOLLIN);
	ev.events = EPOLLHUP;
	ev.data.fd = fds[1];
	handle_client_sock(&ev, efd, &opts);
	close(fds[0]);

	close(efd);
	remove_directory("recv-src-test");
	remove_directory("recv-dst-test");
	return TEST_OK;
}
#endif /* UNIT_TEST */
