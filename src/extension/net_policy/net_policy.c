/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * Per-distro network policy extension for PRoot (#838):
 *   --net-policy=lockdown;allow=<ip>:<port>;dns=<ip>:<port>;dns_proxy=<ip>:<port>;dns_proxy6=[<v6>]:<port>
 *
 * Enforces fail-closed AF_INET/AF_INET6 egress at the syscall boundary
 * (connect, sendto, sendmsg, sendmmsg, socketcall, and raw/ICMP socket
 * creation), redirects custom ip:port DNS resolvers, and redirects external
 * port-53 UDP/TCP queries to Haven's loopback DNS-over-proxy bridge (attaching
 * an optional 28-byte HVNDNS01 original-destination trailer on UDP sends and
 * restoring original resolver IP + port 53 on recvfrom/recvmsg/recvmmsg/
 * getpeername).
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
#include <sys/types.h>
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

#define MAX_ALLOW_ENDPOINTS   16
#define MAX_DNS_ENDPOINTS      8
#define MAX_REDIRECTED_FDS    64
#define MAX_DGRAM_FDS        128
#define MAX_PENDING_TRIMS     32
#define DNS_PROXY_TRAILER_LEN 28
#define MIN_DNS_WIRE_LEN      12
#define MAX_UDP_PAYLOAD_LEN   (65507 - DNS_PROXY_TRAILER_LEN)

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
	Endpoint orig_dest;
	Endpoint target;
	bool is_dns_proxy;
} RedirectedFd;

typedef struct {
	const void *fs_key;
	int fd;
} DgramFd;

typedef struct {
	pid_t pid;
	int trim_bytes;
} PendingTrim;

typedef struct {
	bool lockdown;
	size_t allow_count;
	Endpoint allow[MAX_ALLOW_ENDPOINTS];
	size_t dns_count;
	Endpoint dns[MAX_DNS_ENDPOINTS];
	bool has_dns_proxy4;
	Endpoint dns_proxy4;
	bool has_dns_proxy6;
	Endpoint dns_proxy6;
	size_t next_fd_slot;
	RedirectedFd redirected_fds[MAX_REDIRECTED_FDS];
	size_t next_dgram_slot;
	DgramFd dgram_fds[MAX_DGRAM_FDS];
	size_t next_trim_slot;
	PendingTrim pending_trims[MAX_PENDING_TRIMS];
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
	{ PR_socket,      FILTER_SYSEXIT },
	{ PR_connect,     0 },
	{ PR_sendto,      FILTER_SYSEXIT },
	{ PR_sendmsg,     FILTER_SYSEXIT },
	{ PR_sendmmsg,    FILTER_SYSEXIT },
	{ PR_close,       0 },
	{ PR_recvfrom,    FILTER_SYSEXIT },
	{ PR_recvmsg,     FILTER_SYSEXIT },
	{ PR_recvmmsg,    FILTER_SYSEXIT },
	{ PR_getpeername, FILTER_SYSEXIT },
	{ PR_socketcall,  FILTER_SYSEXIT },
	FILTERED_SYSNUM_END
};

static bool has_any_dns_redirect(const NetPolicyConfig *cfg)
{
	return cfg->dns_count > 0 || cfg->has_dns_proxy4 || cfg->has_dns_proxy6;
}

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

static void make_v4mapped_in6(const struct in_addr *v4, struct in6_addr *out)
{
	memset(out, 0, sizeof(*out));
	out->s6_addr[10] = 0xff;
	out->s6_addr[11] = 0xff;
	memcpy(&out->s6_addr[12], v4, sizeof(*v4));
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
	for (i = 0; i < MAX_DGRAM_FDS; i++)
		cfg->dgram_fds[i].fd = -1;
	for (i = 0; i < MAX_PENDING_TRIMS; i++)
		cfg->pending_trims[i].pid = 0;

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
		} else if (strncmp(tok, "dns_proxy=", 10) == 0) {
			Endpoint ep;
			if (!parse_endpoint(tok + 10, false, &ep) || ep.family != AF_INET)
				return -EINVAL;
			cfg->dns_proxy4 = ep;
			cfg->has_dns_proxy4 = true;
		} else if (strncmp(tok, "dns_proxy6=", 11) == 0) {
			Endpoint ep;
			if (!parse_endpoint(tok + 11, false, &ep) || ep.family != AF_INET6)
				return -EINVAL;
			cfg->dns_proxy6 = ep;
			cfg->has_dns_proxy6 = true;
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

static void set_dgram_fd(NetPolicyConfig *cfg, const Tracee *tracee, int fd, bool is_dgram)
{
	size_t i;

	if (fd < 0)
		return;
	for (i = 0; i < MAX_DGRAM_FDS; i++) {
		if (cfg->dgram_fds[i].fd == fd
		    && cfg->dgram_fds[i].fs_key == (const void *) tracee->fs) {
			if (!is_dgram) {
				cfg->dgram_fds[i].fd = -1;
				cfg->dgram_fds[i].fs_key = NULL;
			}
			return;
		}
	}
	if (!is_dgram)
		return;
	cfg->dgram_fds[cfg->next_dgram_slot].fs_key = (const void *) tracee->fs;
	cfg->dgram_fds[cfg->next_dgram_slot].fd = fd;
	cfg->next_dgram_slot = (cfg->next_dgram_slot + 1) % MAX_DGRAM_FDS;
}

static bool is_dgram_fd(const NetPolicyConfig *cfg, const Tracee *tracee, int fd)
{
	size_t i;

	if (fd < 0)
		return false;
	for (i = 0; i < MAX_DGRAM_FDS; i++) {
		if (cfg->dgram_fds[i].fd == fd
		    && cfg->dgram_fds[i].fs_key == (const void *) tracee->fs)
			return true;
	}
	return false;
}

static void record_pending_trim(NetPolicyConfig *cfg, pid_t pid, int trim_bytes)
{
	size_t i;

	if (pid <= 0 || trim_bytes <= 0)
		return;
	for (i = 0; i < MAX_PENDING_TRIMS; i++) {
		if (cfg->pending_trims[i].pid == pid) {
			cfg->pending_trims[i].trim_bytes = trim_bytes;
			return;
		}
	}
	cfg->pending_trims[cfg->next_trim_slot].pid = pid;
	cfg->pending_trims[cfg->next_trim_slot].trim_bytes = trim_bytes;
	cfg->next_trim_slot = (cfg->next_trim_slot + 1) % MAX_PENDING_TRIMS;
}

static int consume_pending_trim(NetPolicyConfig *cfg, pid_t pid)
{
	size_t i;

	if (pid <= 0)
		return 0;
	for (i = 0; i < MAX_PENDING_TRIMS; i++) {
		if (cfg->pending_trims[i].pid == pid) {
			int trim = cfg->pending_trims[i].trim_bytes;
			cfg->pending_trims[i].pid = 0;
			cfg->pending_trims[i].trim_bytes = 0;
			return trim;
		}
	}
	return 0;
}

static void record_redirected_fd(NetPolicyConfig *cfg, const Tracee *tracee,
				 int fd, const Endpoint *orig_dest,
				 const Endpoint *target, bool is_dns_proxy)
{
	size_t i;

	if (fd < 0)
		return;
	for (i = 0; i < MAX_REDIRECTED_FDS; i++) {
		if (cfg->redirected_fds[i].fd == fd
		    && cfg->redirected_fds[i].fs_key == (const void *) tracee->fs) {
			cfg->redirected_fds[i].orig_dest = *orig_dest;
			cfg->redirected_fds[i].target = *target;
			cfg->redirected_fds[i].is_dns_proxy = is_dns_proxy;
			return;
		}
	}
	cfg->redirected_fds[cfg->next_fd_slot].fs_key = (const void *) tracee->fs;
	cfg->redirected_fds[cfg->next_fd_slot].fd = fd;
	cfg->redirected_fds[cfg->next_fd_slot].orig_dest = *orig_dest;
	cfg->redirected_fds[cfg->next_fd_slot].target = *target;
	cfg->redirected_fds[cfg->next_fd_slot].is_dns_proxy = is_dns_proxy;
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
			cfg->redirected_fds[i].is_dns_proxy = false;
		}
	}
	set_dgram_fd(cfg, tracee, fd, false);
}

static const RedirectedFd *find_redirected_fd(const NetPolicyConfig *cfg,
					      const Tracee *tracee, int fd)
{
	size_t i;

	if (fd < 0)
		return NULL;
	for (i = 0; i < MAX_REDIRECTED_FDS; i++) {
		const RedirectedFd *slot = &cfg->redirected_fds[i];
		if (slot->fd == fd && slot->fs_key == (const void *) tracee->fs)
			return slot;
	}
	return NULL;
}

static const RedirectedFd *find_redirected_fd_target(const NetPolicyConfig *cfg,
						     const Tracee *tracee,
						     int fd, const Endpoint *src)
{
	size_t i;

	if (fd < 0)
		return NULL;
	for (i = 0; i < MAX_REDIRECTED_FDS; i++) {
		const RedirectedFd *slot = &cfg->redirected_fds[i];
		if (slot->fd == fd
		    && slot->fs_key == (const void *) tracee->fs
		    && endpoint_ip_equals(&slot->target, src)
		    && slot->target.port == src->port)
			return slot;
	}
	return NULL;
}

static void build_dns_proxy_trailer(const Endpoint *orig, uint8_t out[DNS_PROXY_TRAILER_LEN])
{
	uint16_t net_port = htons(orig->port ? orig->port : 53);

	memset(out, 0, DNS_PROXY_TRAILER_LEN);
	memcpy(out, "HVNDNS01", 8);
	memcpy(out + 10, &net_port, sizeof(net_port));
	if (orig->family == AF_INET) {
		out[8] = 4;
		memcpy(out + 12, &orig->addr.v4, sizeof(orig->addr.v4));
	} else if (orig->family == AF_INET6) {
		out[8] = 6;
		memcpy(out + 12, &orig->addr.v6, sizeof(orig->addr.v6));
	}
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
				word_t *addr_ptr, int *addr_len,
				Endpoint *out_orig, bool *out_used_dns_proxy)
{
	struct sockaddr_storage ss;
	Endpoint ep;
	size_t copy_len;
	bool rewritten = false;
	size_t i;
	int status;

	if (out_orig != NULL)
		memset(out_orig, 0, sizeof(*out_orig));
	if (out_used_dns_proxy != NULL)
		*out_used_dns_proxy = false;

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
				Endpoint orig_ep = ep;
				ep.port = dns->port;
				if (ss.ss_family == AF_INET) {
					((struct sockaddr_in *) &ss)->sin_port = htons(dns->port);
					copy_len = sizeof(struct sockaddr_in);
				} else if (ss.ss_family == AF_INET6) {
					((struct sockaddr_in6 *) &ss)->sin6_port = htons(dns->port);
					copy_len = sizeof(struct sockaddr_in6);
				}
				rewritten = true;
				record_redirected_fd(cfg, tracee, fd, &orig_ep, dns, false);
				if (out_orig != NULL)
					*out_orig = orig_ep;
				break;
			}
		}

		if (!rewritten && !is_loopback_endpoint(&ep)) {
			if (ep.family == AF_INET && cfg->has_dns_proxy4) {
				Endpoint orig_ep = ep;
				ep = cfg->dns_proxy4;
				if (ss.ss_family == AF_INET) {
					struct sockaddr_in *in = (struct sockaddr_in *) &ss;
					in->sin_addr = cfg->dns_proxy4.addr.v4;
					in->sin_port = htons(cfg->dns_proxy4.port);
					copy_len = sizeof(struct sockaddr_in);
				} else if (ss.ss_family == AF_INET6) {
					struct sockaddr_in6 *in6 = (struct sockaddr_in6 *) &ss;
					make_v4mapped_in6(&cfg->dns_proxy4.addr.v4, &in6->sin6_addr);
					in6->sin6_port = htons(cfg->dns_proxy4.port);
					in6->sin6_scope_id = 0;
					copy_len = sizeof(struct sockaddr_in6);
				}
				rewritten = true;
				record_redirected_fd(cfg, tracee, fd, &orig_ep, &cfg->dns_proxy4, true);
				if (out_orig != NULL)
					*out_orig = orig_ep;
				if (out_used_dns_proxy != NULL)
					*out_used_dns_proxy = true;
			} else if (ep.family == AF_INET6 && cfg->has_dns_proxy6 && ss.ss_family == AF_INET6) {
				Endpoint orig_ep = ep;
				struct sockaddr_in6 *in6 = (struct sockaddr_in6 *) &ss;
				ep = cfg->dns_proxy6;
				in6->sin6_addr = cfg->dns_proxy6.addr.v6;
				in6->sin6_port = htons(cfg->dns_proxy6.port);
				in6->sin6_scope_id = 0;
				copy_len = sizeof(struct sockaddr_in6);
				rewritten = true;
				record_redirected_fd(cfg, tracee, fd, &orig_ep, &cfg->dns_proxy6, true);
				if (out_orig != NULL)
					*out_orig = orig_ep;
				if (out_used_dns_proxy != NULL)
					*out_used_dns_proxy = true;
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

static int push_sendto_with_trailer(Tracee *tracee, word_t buf_addr, word_t buf_len,
				    const Endpoint *orig_ep,
				    word_t *out_buf_addr, word_t *out_buf_len)
{
	uint8_t *combined;
	int status;

	if (buf_addr == 0 || buf_len < MIN_DNS_WIRE_LEN || buf_len > MAX_UDP_PAYLOAD_LEN)
		return 0;

	combined = talloc_size(tracee->ctx, (size_t) buf_len + DNS_PROXY_TRAILER_LEN);
	if (combined == NULL)
		return 0;

	if (read_data(tracee, combined, buf_addr, (size_t) buf_len) < 0)
		return 0;

	build_dns_proxy_trailer(orig_ep, combined + (size_t) buf_len);
	status = np_push_data(tracee, combined, (size_t) buf_len + DNS_PROXY_TRAILER_LEN, out_buf_addr);
	if (status < 0)
		return status;

	*out_buf_len = buf_len + DNS_PROXY_TRAILER_LEN;
	return 1;
}

static int append_msghdr_trailer_iov(Tracee *tracee, uint8_t *msghdr, const Endpoint *orig_ep)
{
	const size_t w = sizeof_word(tracee);
	const size_t iov_elem = 2 * w;
	word_t iov_addr;
	word_t iov_len;
	uint8_t *iov_buf;
	uint8_t trailer[DNS_PROXY_TRAILER_LEN];
	word_t trailer_addr = 0;
	word_t new_iov_addr = 0;
	size_t total = 0;
	word_t i;

	iov_addr = np_get_word(tracee, msghdr + 2 * w);
	iov_len = np_get_word(tracee, msghdr + 3 * w);
	if (iov_addr == 0 || iov_len == 0 || iov_len >= UIO_MAXIOV)
		return 0;

	iov_buf = talloc_size(tracee->ctx, (size_t)(iov_len + 1) * iov_elem);
	if (iov_buf == NULL)
		return 0;

	if (read_data(tracee, iov_buf, iov_addr, (size_t) iov_len * iov_elem) < 0)
		return 0;

	for (i = 0; i < iov_len; i++) {
		word_t seg_len = np_get_word(tracee, iov_buf + (size_t) i * iov_elem + w);
		if (seg_len > MAX_UDP_PAYLOAD_LEN || total + (size_t) seg_len > MAX_UDP_PAYLOAD_LEN)
			return 0;
		total += (size_t) seg_len;
	}
	if (total < MIN_DNS_WIRE_LEN)
		return 0;

	build_dns_proxy_trailer(orig_ep, trailer);
	if (np_push_data(tracee, trailer, sizeof(trailer), &trailer_addr) < 0)
		return 0;

	np_set_word(tracee, iov_buf + (size_t) iov_len * iov_elem, trailer_addr);
	np_set_word(tracee, iov_buf + (size_t) iov_len * iov_elem + w, DNS_PROXY_TRAILER_LEN);

	if (np_push_data(tracee, iov_buf, (size_t)(iov_len + 1) * iov_elem, &new_iov_addr) < 0)
		return 0;

	np_set_word(tracee, msghdr + 2 * w, new_iov_addr);
	np_set_word(tracee, msghdr + 3 * w, iov_len + 1);
	return 1;
}

static int filter_msghdr(Tracee *tracee, NetPolicyConfig *cfg, int fd,
			 uint8_t *msghdr, bool allow_trailer, bool *out_trailer_added)
{
	const size_t w = sizeof_word(tracee);
	Endpoint orig_ep;
	bool used_dns_proxy = false;
	bool dirty = false;
	int32_t namelen;
	word_t name;
	int status;

	if (out_trailer_added != NULL)
		*out_trailer_added = false;

	name = np_get_word(tracee, msghdr);
	memcpy(&namelen, msghdr + w, sizeof(namelen));
	if (name != 0 && namelen > 0) {
		status = filter_dest_sockaddr(tracee, cfg, fd, &name, &namelen,
					      &orig_ep, &used_dns_proxy);
		if (status < 0)
			return status;
		if (status > 0) {
			np_set_word(tracee, msghdr, name);
			memcpy(msghdr + w, &namelen, sizeof(namelen));
			dirty = true;
		}
	} else {
		const RedirectedFd *slot = find_redirected_fd(cfg, tracee, fd);
		if (slot != NULL && slot->is_dns_proxy) {
			orig_ep = slot->orig_dest;
			used_dns_proxy = true;
		}
	}

	if (allow_trailer && used_dns_proxy && is_dgram_fd(cfg, tracee, fd)) {
		if (append_msghdr_trailer_iov(tracee, msghdr, &orig_ep) > 0) {
			dirty = true;
			if (out_trailer_added != NULL)
				*out_trailer_added = true;
		}
	}

	return dirty ? 1 : 0;
}

static int filter_sendmsg_enter(Tracee *tracee, NetPolicyConfig *cfg, int fd, word_t *msghdr_addr)
{
	uint8_t msghdr[7 * sizeof(word_t)];
	const size_t size = 7 * sizeof_word(tracee);
	bool trailer_added = false;
	int status;

	if (*msghdr_addr == 0)
		return 0;
	status = read_data(tracee, msghdr, *msghdr_addr, size);
	if (status < 0)
		return 0;

	status = filter_msghdr(tracee, cfg, fd, msghdr, true, &trailer_added);
	if (status <= 0)
		return status;

	status = np_push_data(tracee, msghdr, size, msghdr_addr);
	if (status < 0)
		return status;
	if (trailer_added)
		record_pending_trim(cfg, tracee->pid, DNS_PROXY_TRAILER_LEN);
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
		/* Avoid altering per-message msg_len return counters in mmsghdr;
		 * ProotDnsProxyBridge falls back to configured upstream DNS when
		 * no trailer is present. */
		status = filter_msghdr(tracee, cfg, fd, vector + i * elem_size, false, NULL);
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

static void record_socket_exit(NetPolicyConfig *cfg, const Tracee *tracee,
			       int fd, word_t domain, word_t type)
{
	word_t base_type = type & ~(word_t)(SOCK_NONBLOCK | SOCK_CLOEXEC);
	bool is_ip_dgram = (domain == AF_INET || domain == AF_INET6) && base_type == SOCK_DGRAM;
	set_dgram_fd(cfg, tracee, fd, is_ip_dgram);
}

static void restore_source_endpoint_if_needed(Tracee *tracee, const NetPolicyConfig *cfg,
					      int fd, word_t addr_ptr, int32_t addr_len)
{
	struct sockaddr_storage ss;
	const RedirectedFd *slot;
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
	slot = find_redirected_fd_target(cfg, tracee, fd, &src);
	if (slot == NULL)
		return;

	if (ss.ss_family == AF_INET) {
		uint16_t orig_port = htons(slot->orig_dest.port ? slot->orig_dest.port : 53);
		if (copy_len >= offsetof(struct sockaddr_in, sin_port) + sizeof(orig_port)) {
			(void) write_data(tracee,
					  addr_ptr + offsetof(struct sockaddr_in, sin_port),
					  &orig_port, sizeof(orig_port));
		}
		if (slot->orig_dest.family == AF_INET
		    && copy_len >= offsetof(struct sockaddr_in, sin_addr) + sizeof(struct in_addr)) {
			(void) write_data(tracee,
					  addr_ptr + offsetof(struct sockaddr_in, sin_addr),
					  &slot->orig_dest.addr.v4,
					  sizeof(struct in_addr));
		}
	} else if (ss.ss_family == AF_INET6) {
		uint16_t orig_port = htons(slot->orig_dest.port ? slot->orig_dest.port : 53);
		if (copy_len >= offsetof(struct sockaddr_in6, sin6_port) + sizeof(orig_port)) {
			(void) write_data(tracee,
					  addr_ptr + offsetof(struct sockaddr_in6, sin6_port),
					  &orig_port, sizeof(orig_port));
		}
		if (copy_len >= offsetof(struct sockaddr_in6, sin6_addr) + sizeof(struct in6_addr)) {
			if (slot->orig_dest.family == AF_INET6) {
				(void) write_data(tracee,
						  addr_ptr + offsetof(struct sockaddr_in6, sin6_addr),
						  &slot->orig_dest.addr.v6,
						  sizeof(struct in6_addr));
			} else if (slot->orig_dest.family == AF_INET) {
				struct in6_addr mapped;
				make_v4mapped_in6(&slot->orig_dest.addr.v4, &mapped);
				(void) write_data(tracee,
						  addr_ptr + offsetof(struct sockaddr_in6, sin6_addr),
						  &mapped, sizeof(mapped));
			}
		}
	}
}

static void restore_msghdr_endpoint_if_needed(Tracee *tracee, const NetPolicyConfig *cfg,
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
	restore_source_endpoint_if_needed(tracee, cfg, fd, name, namelen);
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
		if (has_any_dns_redirect(cfg))
			clear_redirected_fd(cfg, tracee, (int) peek_reg(tracee, CURRENT, SYSARG_1));
		return 0;

	case PR_connect: {
		int fd = (int) peek_reg(tracee, CURRENT, SYSARG_1);
		word_t addr = peek_reg(tracee, CURRENT, SYSARG_2);
		int len = (int) peek_reg(tracee, CURRENT, SYSARG_3);
		int status = filter_dest_sockaddr(tracee, cfg, fd, &addr, &len, NULL, NULL);
		if (status <= 0)
			return status;
		poke_reg(tracee, SYSARG_2, addr);
		poke_reg(tracee, SYSARG_3, (word_t) len);
		mark_pushed_args(tracee);
		return 1;
	}

	case PR_sendto: {
		int fd = (int) peek_reg(tracee, CURRENT, SYSARG_1);
		word_t buf = peek_reg(tracee, CURRENT, SYSARG_2);
		word_t buf_len = peek_reg(tracee, CURRENT, SYSARG_3);
		word_t addr = peek_reg(tracee, CURRENT, SYSARG_5);
		int len = (int) peek_reg(tracee, CURRENT, SYSARG_6);
		Endpoint orig_ep;
		bool used_dns_proxy = false;
		bool pushed = false;
		int status;

		if (addr != 0) {
			status = filter_dest_sockaddr(tracee, cfg, fd, &addr, &len,
						      &orig_ep, &used_dns_proxy);
			if (status < 0)
				return status;
			if (status > 0) {
				poke_reg(tracee, SYSARG_5, addr);
				poke_reg(tracee, SYSARG_6, (word_t) len);
				pushed = true;
			}
		} else {
			const RedirectedFd *slot = find_redirected_fd(cfg, tracee, fd);
			if (slot != NULL && slot->is_dns_proxy) {
				orig_ep = slot->orig_dest;
				used_dns_proxy = true;
			}
		}

		if (used_dns_proxy && is_dgram_fd(cfg, tracee, fd)) {
			word_t new_buf = 0;
			word_t new_len = 0;
			if (push_sendto_with_trailer(tracee, buf, buf_len, &orig_ep,
						     &new_buf, &new_len) > 0) {
				poke_reg(tracee, SYSARG_2, new_buf);
				poke_reg(tracee, SYSARG_3, new_len);
				record_pending_trim(cfg, tracee->pid, DNS_PROXY_TRAILER_LEN);
				pushed = true;
			}
		}

		if (!pushed)
			return 0;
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
			status = filter_dest_sockaddr(tracee, cfg, fd, &addr, &len, NULL, NULL);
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
			word_t buf, buf_len, addr;
			int len;
			Endpoint orig_ep;
			bool used_dns_proxy = false;
			bool pushed = false;
			if (read_data(tracee, args, args_addr, 6 * w) < 0)
				return 0;
			fd = (int) np_get_word(tracee, args + 0 * w);
			buf = np_get_word(tracee, args + 1 * w);
			buf_len = np_get_word(tracee, args + 2 * w);
			addr = np_get_word(tracee, args + 4 * w);
			len = (int) np_get_word(tracee, args + 5 * w);
			if (addr != 0) {
				status = filter_dest_sockaddr(tracee, cfg, fd, &addr, &len,
							      &orig_ep, &used_dns_proxy);
				if (status < 0)
					return status;
				if (status > 0) {
					np_set_word(tracee, args + 4 * w, addr);
					np_set_word(tracee, args + 5 * w, (word_t) len);
					pushed = true;
				}
			} else {
				const RedirectedFd *slot = find_redirected_fd(cfg, tracee, fd);
				if (slot != NULL && slot->is_dns_proxy) {
					orig_ep = slot->orig_dest;
					used_dns_proxy = true;
				}
			}
			if (used_dns_proxy && is_dgram_fd(cfg, tracee, fd)) {
				word_t new_buf = 0;
				word_t new_len = 0;
				if (push_sendto_with_trailer(tracee, buf, buf_len, &orig_ep,
							     &new_buf, &new_len) > 0) {
					np_set_word(tracee, args + 1 * w, new_buf);
					np_set_word(tracee, args + 2 * w, new_len);
					record_pending_trim(cfg, tracee->pid, DNS_PROXY_TRAILER_LEN);
					pushed = true;
				}
			}
			if (!pushed)
				return 0;
			status = np_push_data(tracee, args, 6 * w, &args_addr);
			if (status < 0)
				return status;
			poke_reg(tracee, SYSARG_2, args_addr);
			mark_pushed_args(tracee);
			return 1;
		}

		case SYS_SEND: {
			int fd;
			word_t buf, buf_len;
			const RedirectedFd *slot;
			word_t new_buf = 0, new_len = 0;
			if (read_data(tracee, args, args_addr, 4 * w) < 0)
				return 0;
			fd = (int) np_get_word(tracee, args + 0 * w);
			buf = np_get_word(tracee, args + 1 * w);
			buf_len = np_get_word(tracee, args + 2 * w);
			slot = find_redirected_fd(cfg, tracee, fd);
			if (slot == NULL || !slot->is_dns_proxy || !is_dgram_fd(cfg, tracee, fd))
				return 0;
			if (push_sendto_with_trailer(tracee, buf, buf_len, &slot->orig_dest,
						     &new_buf, &new_len) <= 0)
				return 0;
			np_set_word(tracee, args + 1 * w, new_buf);
			np_set_word(tracee, args + 2 * w, new_len);
			status = np_push_data(tracee, args, 4 * w, &args_addr);
			if (status < 0)
				return status;
			poke_reg(tracee, SYSARG_2, args_addr);
			record_pending_trim(cfg, tracee->pid, DNS_PROXY_TRAILER_LEN);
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

static void handle_sysexit_end(Tracee *tracee, NetPolicyConfig *cfg)
{
	int trim;
	int result;

	if (!has_any_dns_redirect(cfg))
		return;

	trim = consume_pending_trim(cfg, tracee->pid);
	result = (int) peek_reg(tracee, CURRENT, SYSARG_RESULT);
	if (result < 0)
		return;
	if (trim > 0 && result >= trim) {
		result -= trim;
		poke_reg(tracee, SYSARG_RESULT, (word_t) result);
	}

	switch (get_sysnum(tracee, ORIGINAL)) {
	case PR_socket:
		record_socket_exit(cfg, tracee, result,
				   peek_reg(tracee, ORIGINAL, SYSARG_1),
				   peek_reg(tracee, ORIGINAL, SYSARG_2));
		return;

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
		restore_source_endpoint_if_needed(tracee, cfg, fd, addr_ptr, out_len);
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
		restore_source_endpoint_if_needed(tracee, cfg, fd, addr_ptr, out_len);
		return;
	}

	case PR_recvmsg: {
		int fd = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
		word_t msghdr_addr = peek_reg(tracee, ORIGINAL, SYSARG_2);
		restore_msghdr_endpoint_if_needed(tracee, cfg, fd, msghdr_addr);
		return;
	}

	case PR_recvmmsg: {
		int fd = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
		word_t vec_addr = peek_reg(tracee, ORIGINAL, SYSARG_2);
		size_t elem_size = 8 * sizeof_word(tracee);
		int count = MIN(result, UIO_MAXIOV);
		int i;
		for (i = 0; i < count; i++)
			restore_msghdr_endpoint_if_needed(tracee, cfg, fd, vec_addr + (word_t)(i * elem_size));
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
		case SYS_SOCKET:
			if (read_data(tracee, args, args_addr, 3 * w) < 0)
				return;
			record_socket_exit(cfg, tracee, result,
					   np_get_word(tracee, args + 0 * w),
					   np_get_word(tracee, args + 1 * w));
			return;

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
			restore_source_endpoint_if_needed(tracee, cfg, fd, addr_ptr, out_len);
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
			restore_source_endpoint_if_needed(tracee, cfg, fd, addr_ptr, out_len);
			return;
		}
		case SYS_RECVMSG: {
			int fd;
			word_t msghdr_addr;
			if (read_data(tracee, args, args_addr, 3 * w) < 0)
				return;
			fd = (int) np_get_word(tracee, args + 0 * w);
			msghdr_addr = np_get_word(tracee, args + 1 * w);
			restore_msghdr_endpoint_if_needed(tracee, cfg, fd, msghdr_addr);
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
				restore_msghdr_endpoint_if_needed(tracee, cfg, fd, vec_addr + (word_t)(i * elem_size));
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
		extension->filtered_sysnums = has_any_dns_redirect(cfg)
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
