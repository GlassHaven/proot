/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * Per-distro network policy extension for PRoot (#838):
 *   --net-policy=lockdown;allow=<ip>:<port>;dns=<ip>:<port>
 *
 * Enforces fail-closed AF_INET/AF_INET6 egress at the syscall boundary
 * (connect, sendto, sendmsg, sendmmsg, socketcall, and raw/ICMP socket
 * creation) and redirects port-53 queries for custom ip:port DNS resolvers
 * (restoring source port 53 on recvfrom/recvmsg/recvmmsg/getpeername).
 */

#include <arpa/inet.h>
#include <errno.h>
#include <linux/net.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <talloc.h>

#include "arch.h"
#include "cli/note.h"
#include "compat.h"
#include "extension/extension.h"
#include "syscall/seccomp.h"
#include "syscall/sysnum.h"
#include "tracee/abi.h"
#include "tracee/mem.h"
#include "tracee/reg.h"
#include "tracee/tracee.h"

#ifndef AF_PACKET
#define AF_PACKET 17
#endif

#define MAX_ALLOW_ENDPOINTS 16
#define MAX_DNS_ENDPOINTS   8
#define MAX_REDIRECTED_FDS  64

typedef struct {
	sa_family_t family; /* AF_INET or AF_INET6 */
	uint16_t port;      /* host byte order; 0 = any port */
	union {
		struct in_addr v4;
		struct in6_addr v6;
	} addr;
} Endpoint;

typedef struct {
	const void *fs_key;
	int fd;
	Endpoint target;
} RedirectedFd;

typedef struct {
	bool lockdown;
	size_t allow_count;
	Endpoint allow[MAX_ALLOW_ENDPOINTS];
	size_t dns_count;
	Endpoint dns[MAX_DNS_ENDPOINTS];
	size_t next_fd_slot;
	RedirectedFd redirected_fds[MAX_REDIRECTED_FDS];
} NetPolicyConfig;

static FilteredSysnum filtered_sysnums_lockdown[] = {
	{ PR_socket,     0 },
	{ PR_connect,    0 },
	{ PR_sendto,     0 },
	{ PR_sendmsg,    0 },
	{ PR_sendmmsg,   0 },
	{ PR_socketcall, 0 },
	FILTERED_SYSNUM_END
};

static FilteredSysnum filtered_sysnums_with_dns[] = {
	{ PR_socket,      0 },
	{ PR_connect,     0 },
	{ PR_sendto,      0 },
	{ PR_sendmsg,     0 },
	{ PR_sendmmsg,    0 },
	{ PR_close,       0 },
	{ PR_recvfrom,    FILTER_SYSEXIT },
	{ PR_recvmsg,     FILTER_SYSEXIT },
	{ PR_recvmmsg,    FILTER_SYSEXIT },
	{ PR_getpeername, FILTER_SYSEXIT },
	{ PR_socketcall,  FILTER_SYSEXIT },
	FILTERED_SYSNUM_END
};

static bool endpoint_ip_equals(const Endpoint *a, const Endpoint *b)
{
	if (a->family != b->family)
		return false;
	if (a->family == AF_INET)
		return a->addr.v4.s_addr == b->addr.v4.s_addr;
	if (a->family == AF_INET6)
		return memcmp(&a->addr.v6, &b->addr.v6, sizeof(struct in6_addr)) == 0;
	return false;
}

static bool is_loopback_endpoint(const Endpoint *ep)
{
	if (ep->family == AF_INET) {
		uint32_t host = ntohl(ep->addr.v4.s_addr);
		return (host & 0xFF000000U) == 0x7F000000U || host == 0U;
	}
	if (ep->family == AF_INET6) {
		return IN6_IS_ADDR_LOOPBACK(&ep->addr.v6)
		    || IN6_IS_ADDR_UNSPECIFIED(&ep->addr.v6);
	}
	return false;
}

static bool parse_port(const char *s, bool allow_zero, uint16_t *out)
{
	char *end = NULL;
	unsigned long val;

	if (s == NULL || *s == '\0')
		return false;
	if (allow_zero && strcmp(s, "*") == 0) {
		*out = 0;
		return true;
	}
	val = strtoul(s, &end, 10);
	if (end == NULL || *end != '\0' || val > 65535UL)
		return false;
	if (!allow_zero && val == 0UL)
		return false;
	*out = (uint16_t) val;
	return true;
}

static bool parse_endpoint(const char *spec, bool allow_zero_port, Endpoint *out)
{
	char host_buf[INET6_ADDRSTRLEN + 4];
	const char *port_str;

	memset(out, 0, sizeof(*out));
	if (spec == NULL || *spec == '\0')
		return false;

	if (spec[0] == '[') {
		const char *close = strchr(spec + 1, ']');
		size_t host_len;

		if (close == NULL || close[1] != ':')
			return false;
		host_len = (size_t)(close - (spec + 1));
		if (host_len == 0 || host_len >= sizeof(host_buf))
			return false;
		memcpy(host_buf, spec + 1, host_len);
		host_buf[host_len] = '\0';
		port_str = close + 2;

		if (inet_pton(AF_INET6, host_buf, &out->addr.v6) != 1)
			return false;
		if (!parse_port(port_str, allow_zero_port, &out->port))
			return false;

		if (IN6_IS_ADDR_V4MAPPED(&out->addr.v6)) {
			struct in_addr v4;
			memcpy(&v4, &out->addr.v6.s6_addr[12], sizeof(v4));
			out->family = AF_INET;
			out->addr.v4 = v4;
		} else {
			out->family = AF_INET6;
		}
		return true;
	} else {
		const char *colon = strrchr(spec, ':');
		size_t host_len;

		if (colon == NULL || strchr(spec, ':') != colon)
			return false;
		host_len = (size_t)(colon - spec);
		if (host_len == 0 || host_len >= sizeof(host_buf))
			return false;
		memcpy(host_buf, spec, host_len);
		host_buf[host_len] = '\0';
		port_str = colon + 1;

		if (inet_pton(AF_INET, host_buf, &out->addr.v4) != 1)
			return false;
		if (!parse_port(port_str, allow_zero_port, &out->port))
			return false;
		out->family = AF_INET;
		return true;
	}
}

static int parse_policy_cli(TALLOC_CTX *ctx, const char *cli, NetPolicyConfig *cfg)
{
	char *copy;
	char *saveptr = NULL;
	char *tok;
	size_t i;

	for (i = 0; i < MAX_REDIRECTED_FDS; i++)
		cfg->redirected_fds[i].fd = -1;

	if (cli == NULL || *cli == '\0')
		return -EINVAL;

	copy = talloc_strdup(ctx, cli);
	if (copy == NULL)
		return -ENOMEM;

	for (tok = strtok_r(copy, ";,", &saveptr);
	     tok != NULL;
	     tok = strtok_r(NULL, ";,", &saveptr)) {
		if (*tok == '\0')
			continue;
		if (strcmp(tok, "lockdown") == 0) {
			cfg->lockdown = true;
		} else if (strncmp(tok, "allow=", 6) == 0) {
			Endpoint ep;
			if (cfg->allow_count >= MAX_ALLOW_ENDPOINTS)
				return -E2BIG;
			if (!parse_endpoint(tok + 6, true, &ep))
				return -EINVAL;
			cfg->allow[cfg->allow_count++] = ep;
		} else if (strncmp(tok, "dns=", 4) == 0) {
			Endpoint ep;
			if (cfg->dns_count >= MAX_DNS_ENDPOINTS)
				return -E2BIG;
			if (!parse_endpoint(tok + 4, false, &ep))
				return -EINVAL;
			if (ep.port != 53)
				cfg->dns[cfg->dns_count++] = ep;
		} else {
			return -EINVAL;
		}
	}

	TALLOC_FREE(copy);
	return 0;
}

static word_t np_get_word(const Tracee *tracee, const uint8_t *data)
{
	uint32_t v32;
	word_t v;

	if (sizeof_word(tracee) == sizeof(v32)) {
		memcpy(&v32, data, sizeof(v32));
		return v32;
	}
	memcpy(&v, data, sizeof(v));
	return v;
}

static void np_set_word(const Tracee *tracee, uint8_t *data, word_t value)
{
	uint32_t v32 = (uint32_t) value;

	if (sizeof_word(tracee) == sizeof(v32))
		memcpy(data, &v32, sizeof(v32));
	else
		memcpy(data, &value, sizeof(value));
}

static int np_push_data(Tracee *tracee, const void *data, size_t size, word_t *address)
{
	*address = alloc_mem(tracee, size);
	if (*address == 0)
		return -EFAULT;
	return write_data(tracee, *address, data, size);
}

static void mark_pushed_args(Tracee *tracee)
{
	tracee->sysexit_pending = true;
	tracee->restart_how = PTRACE_SYSCALL;
}

static void record_redirected_fd(NetPolicyConfig *cfg, const Tracee *tracee,
				 int fd, const Endpoint *target)
{
	size_t i;

	if (fd < 0)
		return;
	for (i = 0; i < MAX_REDIRECTED_FDS; i++) {
		if (cfg->redirected_fds[i].fd == fd
		    && cfg->redirected_fds[i].fs_key == (const void *) tracee->fs) {
			cfg->redirected_fds[i].target = *target;
			return;
		}
	}
	cfg->redirected_fds[cfg->next_fd_slot].fs_key = (const void *) tracee->fs;
	cfg->redirected_fds[cfg->next_fd_slot].fd = fd;
	cfg->redirected_fds[cfg->next_fd_slot].target = *target;
	cfg->next_fd_slot = (cfg->next_fd_slot + 1) % MAX_REDIRECTED_FDS;
}

static void clear_redirected_fd(NetPolicyConfig *cfg, const Tracee *tracee, int fd)
{
	size_t i;

	if (fd < 0)
		return;
	for (i = 0; i < MAX_REDIRECTED_FDS; i++) {
		if (cfg->redirected_fds[i].fd == fd
		    && cfg->redirected_fds[i].fs_key == (const void *) tracee->fs) {
			cfg->redirected_fds[i].fd = -1;
			cfg->redirected_fds[i].fs_key = NULL;
		}
	}
}

static bool is_redirected_fd_target(const NetPolicyConfig *cfg, const Tracee *tracee,
				    int fd, const Endpoint *src)
{
	size_t i;

	if (fd < 0)
		return false;
	for (i = 0; i < MAX_REDIRECTED_FDS; i++) {
		const RedirectedFd *slot = &cfg->redirected_fds[i];
		if (slot->fd == fd
		    && slot->fs_key == (const void *) tracee->fs
		    && endpoint_ip_equals(&slot->target, src)
		    && slot->target.port == src->port)
			return true;
	}
	return false;
}

static int extract_endpoint(const struct sockaddr_storage *ss, size_t len, Endpoint *ep)
{
	memset(ep, 0, sizeof(*ep));
	if (len < sizeof(sa_family_t))
		return 0;

	if (ss->ss_family == AF_INET) {
		const struct sockaddr_in *in = (const struct sockaddr_in *) ss;
		if (len < sizeof(struct sockaddr_in))
			return -EINVAL;
		ep->family = AF_INET;
		ep->addr.v4 = in->sin_addr;
		ep->port = ntohs(in->sin_port);
		return 1;
	}

	if (ss->ss_family == AF_INET6) {
		const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) ss;
		if (len < sizeof(struct sockaddr_in6))
			return -EINVAL;
		if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
			ep->family = AF_INET;
			memcpy(&ep->addr.v4, &in6->sin6_addr.s6_addr[12], sizeof(ep->addr.v4));
		} else {
			ep->family = AF_INET6;
			ep->addr.v6 = in6->sin6_addr;
		}
		ep->port = ntohs(in6->sin6_port);
		return 1;
	}

	return 0;
}

static bool is_endpoint_allowed(const NetPolicyConfig *cfg, const Endpoint *ep)
{
	size_t i;

	if (!cfg->lockdown)
		return true;
	if (is_loopback_endpoint(ep))
		return true;

	for (i = 0; i < cfg->allow_count; i++) {
		const Endpoint *rule = &cfg->allow[i];
		if (endpoint_ip_equals(rule, ep)
		    && (rule->port == 0 || rule->port == ep->port))
			return true;
	}

	return false;
}

/**
 * Inspect and optionally rewrite the destination sockaddr at @addr_ptr
 * (@addr_len bytes) for @fd.
 * Returns:
 *   < 0 : deny syscall with -errno (e.g. -EACCES)
 *     0 : allowed as-is, @addr_ptr unchanged
 *     1 : allowed and rewritten (new tracee address in *@addr_ptr, length in *@addr_len)
 */
static int filter_dest_sockaddr(Tracee *tracee, NetPolicyConfig *cfg, int fd,
				word_t *addr_ptr, int *addr_len)
{
	struct sockaddr_storage ss;
	Endpoint ep;
	size_t copy_len;
	bool rewritten = false;
	size_t i;
	int status;

	if (*addr_ptr == 0 || *addr_len <= 0)
		return 0;

	copy_len = MIN((size_t) *addr_len, sizeof(ss));
	memset(&ss, 0, sizeof(ss));
	status = read_data(tracee, &ss, *addr_ptr, copy_len);
	if (status < 0)
		return 0; /* let the kernel report EFAULT */

	status = extract_endpoint(&ss, copy_len, &ep);
	if (status == 0)
		return 0; /* non-IP family (AF_UNIX, AF_NETLINK, ...) */
	if (status < 0)
		return cfg->lockdown ? -EACCES : 0;

	if (ep.port == 53) {
		for (i = 0; i < cfg->dns_count; i++) {
			const Endpoint *dns = &cfg->dns[i];
			if (endpoint_ip_equals(dns, &ep)) {
				ep.port = dns->port;
				if (ss.ss_family == AF_INET) {
					((struct sockaddr_in *) &ss)->sin_port = htons(dns->port);
					copy_len = sizeof(struct sockaddr_in);
				} else if (ss.ss_family == AF_INET6) {
					((struct sockaddr_in6 *) &ss)->sin6_port = htons(dns->port);
					copy_len = sizeof(struct sockaddr_in6);
				}
				rewritten = true;
				record_redirected_fd(cfg, tracee, fd, dns);
				break;
			}
		}
	}

	if (!is_endpoint_allowed(cfg, &ep))
		return -EACCES;

	if (!rewritten)
		return 0;

	status = np_push_data(tracee, &ss, copy_len, addr_ptr);
	if (status < 0)
		return status;
	*addr_len = (int) copy_len;
	return 1;
}

static int filter_msghdr(Tracee *tracee, NetPolicyConfig *cfg, int fd, uint8_t *msghdr)
{
	const size_t w = sizeof_word(tracee);
	int32_t namelen;
	word_t name;
	int status;

	name = np_get_word(tracee, msghdr);
	memcpy(&namelen, msghdr + w, sizeof(namelen));
	if (name == 0 || namelen <= 0)
		return 0;

	status = filter_dest_sockaddr(tracee, cfg, fd, &name, &namelen);
	if (status <= 0)
		return status;

	np_set_word(tracee, msghdr, name);
	memcpy(msghdr + w, &namelen, sizeof(namelen));
	return 1;
}

static int filter_sendmsg_enter(Tracee *tracee, NetPolicyConfig *cfg, int fd, word_t *msghdr_addr)
{
	uint8_t msghdr[7 * sizeof(word_t)];
	const size_t size = 7 * sizeof_word(tracee);
	int status;

	if (*msghdr_addr == 0)
		return 0;
	status = read_data(tracee, msghdr, *msghdr_addr, size);
	if (status < 0)
		return 0;

	status = filter_msghdr(tracee, cfg, fd, msghdr);
	if (status <= 0)
		return status;

	status = np_push_data(tracee, msghdr, size, msghdr_addr);
	if (status < 0)
		return status;
	return 1;
}

static int filter_sendmmsg_enter(Tracee *tracee, NetPolicyConfig *cfg, int fd,
				 word_t *vec_addr, word_t *vlen)
{
	const size_t elem_size = 8 * sizeof_word(tracee);
	bool rewritten = false;
	uint8_t *vector;
	word_t count;
	word_t i;
	int status = 0;

	if (*vec_addr == 0 || *vlen == 0)
		return 0;

	count = MIN(*vlen, UIO_MAXIOV);
	vector = talloc_size(tracee->ctx, count * elem_size);
	if (vector == NULL)
		return -ENOMEM;

	status = read_data(tracee, vector, *vec_addr, count * elem_size);
	if (status < 0)
		return 0;

	for (i = 0; i < count; i++) {
		status = filter_msghdr(tracee, cfg, fd, vector + i * elem_size);
		if (status < 0)
			return status;
		if (status > 0)
			rewritten = true;
	}

	if (!rewritten)
		return 0;

	status = np_push_data(tracee, vector, count * elem_size, vec_addr);
	if (status < 0)
		return status;
	return 1;
}

static int check_socket_creation(const NetPolicyConfig *cfg, word_t domain,
				 word_t type, word_t protocol)
{
	word_t base_type;

	if (!cfg->lockdown)
		return 0;
	if (domain == AF_PACKET)
		return -EACCES;
	if (domain == AF_INET || domain == AF_INET6) {
		base_type = type & ~(word_t)(SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (base_type == SOCK_RAW
		    || protocol == IPPROTO_ICMP
		    || protocol == IPPROTO_ICMPV6)
			return -EACCES;
	}
	return 0;
}

static void restore_source_port_if_needed(Tracee *tracee, const NetPolicyConfig *cfg,
					  int fd, word_t addr_ptr, int32_t addr_len)
{
	struct sockaddr_storage ss;
	Endpoint src;
	size_t copy_len;

	if (addr_ptr == 0 || addr_len < (int32_t) sizeof(sa_family_t))
		return;

	copy_len = MIN((size_t) addr_len, sizeof(ss));
	memset(&ss, 0, sizeof(ss));
	if (read_data(tracee, &ss, addr_ptr, copy_len) < 0)
		return;
	if (extract_endpoint(&ss, copy_len, &src) <= 0)
		return;
	if (!is_redirected_fd_target(cfg, tracee, fd, &src))
		return;

	if (ss.ss_family == AF_INET && copy_len >= offsetof(struct sockaddr_in, sin_port) + 2) {
		uint16_t p53 = htons(53);
		(void) write_data(tracee, addr_ptr + offsetof(struct sockaddr_in, sin_port),
				  &p53, sizeof(p53));
	} else if (ss.ss_family == AF_INET6
		   && copy_len >= offsetof(struct sockaddr_in6, sin6_port) + 2) {
		uint16_t p53 = htons(53);
		(void) write_data(tracee, addr_ptr + offsetof(struct sockaddr_in6, sin6_port),
				  &p53, sizeof(p53));
	}
}

static void restore_msghdr_port_if_needed(Tracee *tracee, const NetPolicyConfig *cfg,
					  int fd, word_t msghdr_addr)
{
	uint8_t msghdr[7 * sizeof(word_t)];
	const size_t w = sizeof_word(tracee);
	const size_t size = 7 * w;
	int32_t namelen;
	word_t name;

	if (msghdr_addr == 0)
		return;
	if (read_data(tracee, msghdr, msghdr_addr, size) < 0)
		return;
	name = np_get_word(tracee, msghdr);
	memcpy(&namelen, msghdr + w, sizeof(namelen));
	restore_source_port_if_needed(tracee, cfg, fd, name, namelen);
}

static int handle_sysenter_start(Tracee *tracee, NetPolicyConfig *cfg)
{
	switch (get_sysnum(tracee, ORIGINAL)) {
	case PR_socket:
		return check_socket_creation(cfg,
					     peek_reg(tracee, CURRENT, SYSARG_1),
					     peek_reg(tracee, CURRENT, SYSARG_2),
					     peek_reg(tracee, CURRENT, SYSARG_3));

	case PR_close:
		if (cfg->dns_count > 0)
			clear_redirected_fd(cfg, tracee, (int) peek_reg(tracee, CURRENT, SYSARG_1));
		return 0;

	case PR_connect: {
		int fd = (int) peek_reg(tracee, CURRENT, SYSARG_1);
		word_t addr = peek_reg(tracee, CURRENT, SYSARG_2);
		int len = (int) peek_reg(tracee, CURRENT, SYSARG_3);
		int status = filter_dest_sockaddr(tracee, cfg, fd, &addr, &len);
		if (status <= 0)
			return status;
		poke_reg(tracee, SYSARG_2, addr);
		poke_reg(tracee, SYSARG_3, (word_t) len);
		mark_pushed_args(tracee);
		return 1;
	}

	case PR_sendto: {
		int fd = (int) peek_reg(tracee, CURRENT, SYSARG_1);
		word_t addr = peek_reg(tracee, CURRENT, SYSARG_5);
		int len = (int) peek_reg(tracee, CURRENT, SYSARG_6);
		int status;
		if (addr == 0)
			return 0;
		status = filter_dest_sockaddr(tracee, cfg, fd, &addr, &len);
		if (status <= 0)
			return status;
		poke_reg(tracee, SYSARG_5, addr);
		poke_reg(tracee, SYSARG_6, (word_t) len);
		mark_pushed_args(tracee);
		return 1;
	}

	case PR_sendmsg: {
		int fd = (int) peek_reg(tracee, CURRENT, SYSARG_1);
		word_t msghdr_addr = peek_reg(tracee, CURRENT, SYSARG_2);
		int status = filter_sendmsg_enter(tracee, cfg, fd, &msghdr_addr);
		if (status <= 0)
			return status;
		poke_reg(tracee, SYSARG_2, msghdr_addr);
		mark_pushed_args(tracee);
		return 1;
	}

	case PR_sendmmsg: {
		int fd = (int) peek_reg(tracee, CURRENT, SYSARG_1);
		word_t vec = peek_reg(tracee, CURRENT, SYSARG_2);
		word_t vlen = (unsigned int) peek_reg(tracee, CURRENT, SYSARG_3);
		int status = filter_sendmmsg_enter(tracee, cfg, fd, &vec, &vlen);
		if (status <= 0)
			return status;
		poke_reg(tracee, SYSARG_2, vec);
		poke_reg(tracee, SYSARG_3, vlen);
		mark_pushed_args(tracee);
		return 1;
	}

	case PR_socketcall: {
		const size_t w = sizeof_word(tracee);
		word_t call = peek_reg(tracee, CURRENT, SYSARG_1);
		word_t args_addr = peek_reg(tracee, CURRENT, SYSARG_2);
		uint8_t args[6 * sizeof(word_t)];
		int status;

		if (args_addr == 0)
			return 0;

		switch (call) {
		case SYS_SOCKET:
			if (read_data(tracee, args, args_addr, 3 * w) < 0)
				return 0;
			return check_socket_creation(cfg,
						     np_get_word(tracee, args + 0 * w),
						     np_get_word(tracee, args + 1 * w),
						     np_get_word(tracee, args + 2 * w));

		case SYS_CONNECT: {
			int fd;
			word_t addr, orig_addr;
			int len, orig_len;
			if (read_data(tracee, args, args_addr, 3 * w) < 0)
				return 0;
			fd = (int) np_get_word(tracee, args + 0 * w);
			addr = np_get_word(tracee, args + 1 * w);
			len = (int) np_get_word(tracee, args + 2 * w);
			orig_addr = addr;
			orig_len = len;
			status = filter_dest_sockaddr(tracee, cfg, fd, &addr, &len);
			if (status <= 0)
				return status;
			np_set_word(tracee, args + 1 * w, addr);
			np_set_word(tracee, args + 2 * w, (word_t) len);
			status = np_push_data(tracee, args, 3 * w, &args_addr);
			if (status < 0)
				return status;
			poke_reg(tracee, SYSARG_2, args_addr);
			poke_reg(tracee, SYSARG_5, orig_addr);
			poke_reg(tracee, SYSARG_6, (word_t) orig_len);
			mark_pushed_args(tracee);
			return 1;
		}

		case SYS_SENDTO: {
			int fd;
			word_t addr;
			int len;
			if (read_data(tracee, args, args_addr, 6 * w) < 0)
				return 0;
			fd = (int) np_get_word(tracee, args + 0 * w);
			addr = np_get_word(tracee, args + 4 * w);
			len = (int) np_get_word(tracee, args + 5 * w);
			if (addr == 0)
				return 0;
			status = filter_dest_sockaddr(tracee, cfg, fd, &addr, &len);
			if (status <= 0)
				return status;
			np_set_word(tracee, args + 4 * w, addr);
			np_set_word(tracee, args + 5 * w, (word_t) len);
			status = np_push_data(tracee, args, 6 * w, &args_addr);
			if (status < 0)
				return status;
			poke_reg(tracee, SYSARG_2, args_addr);
			mark_pushed_args(tracee);
			return 1;
		}

		case SYS_SENDMSG: {
			int fd;
			word_t msghdr_addr;
			if (read_data(tracee, args, args_addr, 3 * w) < 0)
				return 0;
			fd = (int) np_get_word(tracee, args + 0 * w);
			msghdr_addr = np_get_word(tracee, args + 1 * w);
			status = filter_sendmsg_enter(tracee, cfg, fd, &msghdr_addr);
			if (status <= 0)
				return status;
			np_set_word(tracee, args + 1 * w, msghdr_addr);
			status = np_push_data(tracee, args, 3 * w, &args_addr);
			if (status < 0)
				return status;
			poke_reg(tracee, SYSARG_2, args_addr);
			mark_pushed_args(tracee);
			return 1;
		}

		case SYS_SENDMMSG: {
			int fd;
			word_t vec;
			word_t vlen;
			if (read_data(tracee, args, args_addr, 4 * w) < 0)
				return 0;
			fd = (int) np_get_word(tracee, args + 0 * w);
			vec = np_get_word(tracee, args + 1 * w);
			vlen = (unsigned int) np_get_word(tracee, args + 2 * w);
			status = filter_sendmmsg_enter(tracee, cfg, fd, &vec, &vlen);
			if (status <= 0)
				return status;
			np_set_word(tracee, args + 1 * w, vec);
			np_set_word(tracee, args + 2 * w, vlen);
			status = np_push_data(tracee, args, 4 * w, &args_addr);
			if (status < 0)
				return status;
			poke_reg(tracee, SYSARG_2, args_addr);
			mark_pushed_args(tracee);
			return 1;
		}

		default:
			return 0;
		}
	}

	default:
		return 0;
	}
}

static void handle_sysexit_end(Tracee *tracee, const NetPolicyConfig *cfg)
{
	int result;

	if (cfg->dns_count == 0)
		return;

	result = (int) peek_reg(tracee, CURRENT, SYSARG_RESULT);
	if (result < 0)
		return;

	switch (get_sysnum(tracee, ORIGINAL)) {
	case PR_recvfrom: {
		int fd = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
		word_t addr_ptr = peek_reg(tracee, ORIGINAL, SYSARG_5);
		word_t len_ptr = peek_reg(tracee, ORIGINAL, SYSARG_6);
		int32_t out_len;
		if (addr_ptr == 0 || len_ptr == 0)
			return;
		out_len = peek_int32(tracee, len_ptr);
		if (errno != 0) {
			errno = 0;
			return;
		}
		restore_source_port_if_needed(tracee, cfg, fd, addr_ptr, out_len);
		return;
	}

	case PR_getpeername: {
		int fd = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
		word_t addr_ptr = peek_reg(tracee, ORIGINAL, SYSARG_2);
		word_t len_ptr = peek_reg(tracee, ORIGINAL, SYSARG_3);
		int32_t out_len;
		if (addr_ptr == 0 || len_ptr == 0)
			return;
		out_len = peek_int32(tracee, len_ptr);
		if (errno != 0) {
			errno = 0;
			return;
		}
		restore_source_port_if_needed(tracee, cfg, fd, addr_ptr, out_len);
		return;
	}

	case PR_recvmsg: {
		int fd = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
		word_t msghdr_addr = peek_reg(tracee, ORIGINAL, SYSARG_2);
		restore_msghdr_port_if_needed(tracee, cfg, fd, msghdr_addr);
		return;
	}

	case PR_recvmmsg: {
		int fd = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
		word_t vec_addr = peek_reg(tracee, ORIGINAL, SYSARG_2);
		size_t elem_size = 8 * sizeof_word(tracee);
		int count = MIN(result, UIO_MAXIOV);
		int i;
		for (i = 0; i < count; i++)
			restore_msghdr_port_if_needed(tracee, cfg, fd, vec_addr + (word_t)(i * elem_size));
		return;
	}

	case PR_socketcall: {
		const size_t w = sizeof_word(tracee);
		word_t call = peek_reg(tracee, ORIGINAL, SYSARG_1);
		word_t args_addr = peek_reg(tracee, ORIGINAL, SYSARG_2);
		uint8_t args[6 * sizeof(word_t)];

		if (args_addr == 0)
			return;
		switch (call) {
		case SYS_RECVFROM: {
			int fd;
			word_t addr_ptr, len_ptr;
			int32_t out_len;
			if (read_data(tracee, args, args_addr, 6 * w) < 0)
				return;
			fd = (int) np_get_word(tracee, args + 0 * w);
			addr_ptr = np_get_word(tracee, args + 4 * w);
			len_ptr = np_get_word(tracee, args + 5 * w);
			if (addr_ptr == 0 || len_ptr == 0)
				return;
			out_len = peek_int32(tracee, len_ptr);
			if (errno != 0) {
				errno = 0;
				return;
			}
			restore_source_port_if_needed(tracee, cfg, fd, addr_ptr, out_len);
			return;
		}
		case SYS_GETPEERNAME: {
			int fd;
			word_t addr_ptr, len_ptr;
			int32_t out_len;
			if (read_data(tracee, args, args_addr, 3 * w) < 0)
				return;
			fd = (int) np_get_word(tracee, args + 0 * w);
			addr_ptr = np_get_word(tracee, args + 1 * w);
			len_ptr = np_get_word(tracee, args + 2 * w);
			if (addr_ptr == 0 || len_ptr == 0)
				return;
			out_len = peek_int32(tracee, len_ptr);
			if (errno != 0) {
				errno = 0;
				return;
			}
			restore_source_port_if_needed(tracee, cfg, fd, addr_ptr, out_len);
			return;
		}
		case SYS_RECVMSG: {
			int fd;
			word_t msghdr_addr;
			if (read_data(tracee, args, args_addr, 3 * w) < 0)
				return;
			fd = (int) np_get_word(tracee, args + 0 * w);
			msghdr_addr = np_get_word(tracee, args + 1 * w);
			restore_msghdr_port_if_needed(tracee, cfg, fd, msghdr_addr);
			return;
		}
		case SYS_RECVMMSG: {
			int fd, i;
			word_t vec_addr;
			size_t elem_size = 8 * w;
			int count = MIN(result, UIO_MAXIOV);
			if (read_data(tracee, args, args_addr, 4 * w) < 0)
				return;
			fd = (int) np_get_word(tracee, args + 0 * w);
			vec_addr = np_get_word(tracee, args + 1 * w);
			for (i = 0; i < count; i++)
				restore_msghdr_port_if_needed(tracee, cfg, fd, vec_addr + (word_t)(i * elem_size));
			return;
		}
		default:
			return;
		}
	}

	default:
		return;
	}
}

int net_policy_callback(Extension *extension, ExtensionEvent event,
			intptr_t data1, intptr_t data2 UNUSED)
{
	switch (event) {
	case INITIALIZATION: {
		const char *cli = (const char *) data1;
		NetPolicyConfig *cfg;
		int status;

		cfg = talloc_zero(extension, NetPolicyConfig);
		if (cfg == NULL)
			return -ENOMEM;

		status = parse_policy_cli(extension, cli, cfg);
		if (status < 0) {
			note(TRACEE(extension), ERROR, USER,
			     "invalid --net-policy specification '%s'", cli ? cli : "");
			return status;
		}

		extension->config = cfg;
		extension->filtered_sysnums = (cfg->dns_count > 0)
			? filtered_sysnums_with_dns
			: filtered_sysnums_lockdown;
		return 0;
	}

	case INHERIT_PARENT:
		return 1;

	case INHERIT_CHILD: {
		Extension *parent = (Extension *) data1;
		extension->config = talloc_reference(extension, parent->config);
		extension->filtered_sysnums = parent->filtered_sysnums;
		return 0;
	}

	case SYSCALL_ENTER_START: {
		Tracee *tracee = TRACEE(extension);
		NetPolicyConfig *cfg = talloc_get_type_abort(extension->config, NetPolicyConfig);
		return handle_sysenter_start(tracee, cfg);
	}

	case SYSCALL_EXIT_END: {
		Tracee *tracee = TRACEE(extension);
		NetPolicyConfig *cfg = talloc_get_type_abort(extension->config, NetPolicyConfig);
		handle_sysexit_end(tracee, cfg);
		return 0;
	}

	default:
		return 0;
	}
}
