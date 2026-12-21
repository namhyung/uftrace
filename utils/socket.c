#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "uftrace.h"
#include "utils/socket.h"
#include "utils/utils.h"

/* Unlink socket file if it exists */
void socket_unlink(struct sockaddr_un *addr)
{
	if (unlink(addr->sun_path) == -1) {
		if (errno != ENOENT)
			pr_dbg("cannot unlink socket '%s'\n", addr->sun_path);
	}
}

/* Create socket for communication between the client and the agent */
int agent_socket_create(struct sockaddr_un *addr, pid_t pid)
{
	int fd;
	char *channel = NULL;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd == -1) {
		pr_warn("socket creation failed: %s\n", strerror(errno));
		return fd;
	}
	memset(addr, 0, sizeof(struct sockaddr_un));
	xasprintf(&channel, "%s/%d.socket", MCOUNT_AGENT_SOCKET_DIR, pid);
	addr->sun_family = AF_UNIX;
	strncpy(addr->sun_path, channel, sizeof(addr->sun_path) - 1);
	free(channel);
	return fd;
}

/* Setup socket on agent side so it can accept client connection */
int agent_listen(int fd, struct sockaddr_un *addr)
{
	if (bind(fd, (struct sockaddr *)addr, sizeof(struct sockaddr_un)) == -1) {
		pr_warn("cannot bind to socket '%s': %s\n", addr->sun_path, strerror(errno));
		return -1;
	}

	if (listen(fd, 1) == -1) {
		pr_warn("cannot listen to socket '%s': %s\n", addr->sun_path, strerror(errno));
		return -1;
	}

	return 0;
}

/* Client side: connect to an agent socket */
int agent_connect(int fd, struct sockaddr_un *addr)
{
	if (connect(fd, (struct sockaddr *)addr, sizeof(struct sockaddr_un)) == -1) {
		pr_warn("cannot connect to socket '%s': %s\n", addr->sun_path, strerror(errno));
		return -1;
	}

	return 0;
}

/* Agent side: accept incoming client connection */
int agent_accept(int fd)
{
	return accept(fd, NULL, NULL);
}

/**
 * agent_message_send - send a message through the agent socket
 * @fd     - socket file descriptor
 * @type   - type of message to send
 * @data   - data load
 * @size   - size of @data
 * @return - status code, negative for error
 */
int agent_message_send(int fd, int type, void *data, size_t size)
{
	struct uftrace_msg msg = {
		.magic = UFTRACE_MSG_MAGIC,
		.type = type,
		.len = size,
	};
	struct iovec iov[2] = {
		{
			.iov_base = &msg,
			.iov_len = sizeof(msg),
		},
		{
			.iov_base = data,
			.iov_len = size,
		},
	};

	pr_dbg4("send agent message [%d] (size=%d)\n", type, size);
	if (writev_all(fd, iov, ARRAY_SIZE(iov)) < 0) {
		pr_dbg3("error writing message to agent socket\n");
		return -1;
	}

	return 0;
}

/**
 * agent_message_read_head - read message header from the agent socket
 *
 * Fetch the message type and size so the data load can be read somewhere else.
 *
 * @fd     - socket file descriptor
 * @msg    - received message head
 * @return - status code, negative for error
 */
int agent_message_read_head(int fd, struct uftrace_msg *msg)
{
	if (read_all(fd, msg, sizeof(*msg)) < 0) {
		pr_dbg4("error reading agent message header\n");
		return -1;
	}

	if (msg->magic != UFTRACE_MSG_MAGIC) {
		pr_dbg4("invalid agent message received\n");
		return -1;
	}

	return 0;
}

/**
 * agent_message_read_response - read agent ack
 * @fd - socket file descriptor
 * @response - ack from agent
 * @return - status: data or error code, negative on error
 */
int agent_message_read_response(int fd, struct uftrace_msg *response)
{
	int status = 0;

	if (agent_message_read_head(fd, response) < 0)
		return -1;

	if (response->len > sizeof(status))
		return -1;

	if (read_all(fd, &status, response->len) < 0) {
		pr_dbg3("error reading agent socket\n");
		return -1;
	}
	pr_dbg4("read agent response [%d] (size=%d)\n", response->type, response->len);

	return status;
}

#ifdef UNIT_TEST
#include <sys/stat.h>

TEST_CASE(agent_socket)
{
	struct sockaddr_un srv_addr, cli_addr, bad_addr;
	struct uftrace_msg msg;
	int srv_fd, cli_fd, acc_fd;
	int val = 42, status = 0;
	char big[16] = {};
	pid_t pid = getpid();
	bool created_dir = false;
	FILE *dev_null;

	if (mkdir(MCOUNT_AGENT_SOCKET_DIR, 0775) == 0)
		created_dir = true;
	else
		TEST_EQ(errno, EEXIST);

	pr_dbg("create and listen on agent socket\n");
	srv_fd = agent_socket_create(&srv_addr, pid);
	TEST_GE(srv_fd, 0);
	socket_unlink(&srv_addr);
	TEST_EQ(agent_listen(srv_fd, &srv_addr), 0);

	pr_dbg("connect and accept on agent socket\n");
	cli_fd = agent_socket_create(&cli_addr, pid);
	TEST_GE(cli_fd, 0);
	TEST_EQ(agent_connect(cli_fd, &cli_addr), 0);

	acc_fd = agent_accept(srv_fd);
	TEST_GE(acc_fd, 0);

	pr_dbg("send and read agent message and response\n");
	TEST_EQ(agent_message_send(cli_fd, UFTRACE_MSG_AGENT_SET_OPT, &val, sizeof(val)), 0);
	TEST_EQ(agent_message_read_head(acc_fd, &msg), 0);
	TEST_EQ(msg.type, UFTRACE_MSG_AGENT_SET_OPT);
	TEST_EQ(msg.len, sizeof(val));
	TEST_EQ(read_all(acc_fd, &status, sizeof(status)), 0);
	TEST_EQ(status, val);

	TEST_EQ(agent_message_send(acc_fd, UFTRACE_MSG_AGENT_OK, &val, sizeof(val)), 0);
	TEST_EQ(agent_message_read_response(cli_fd, &msg), val);

	pr_dbg("check error paths on invalid magic and oversized response\n");
	TEST_EQ(agent_message_send(acc_fd, UFTRACE_MSG_AGENT_OK, big, sizeof(big)), 0);
	TEST_EQ(agent_message_read_response(cli_fd, &msg), -1);
	TEST_EQ(read_all(cli_fd, big, sizeof(big)), 0);

	memset(&msg, 0, sizeof(msg));
	TEST_EQ(write_all(acc_fd, &msg, sizeof(msg)), 0);
	TEST_EQ(agent_message_read_response(cli_fd, &msg), -1);

	dev_null = fopen("/dev/null", "w");
	TEST_NE(dev_null, NULL);
	logfp = dev_null;

	memset(&bad_addr, 0, sizeof(bad_addr));
	bad_addr.sun_family = AF_UNIX;
	strncpy(bad_addr.sun_path, "/nonexistent_dir_uftrace/test.sock",
		sizeof(bad_addr.sun_path) - 1);
	TEST_EQ(agent_listen(cli_fd, &bad_addr), -1);
	TEST_EQ(agent_connect(cli_fd, &bad_addr), -1);

	logfp = stdout;
	fclose(dev_null);

	close(acc_fd);
	close(cli_fd);
	close(srv_fd);
	socket_unlink(&srv_addr);
	if (created_dir)
		TEST_EQ(rmdir(MCOUNT_AGENT_SOCKET_DIR), 0);

	return TEST_OK;
}
#endif /* UNIT_TEST */
