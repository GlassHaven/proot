#!/bin/sh
# Verify --net-policy fail-closed egress (lockdown + allow=<ip>:<port>)
# and custom DNS ip:port redirection (dns=<ip>:<port> with recvfrom/recvmsg/
# getpeername source-port restoration and close() fd state cleanup).

set -eu

if [ -z "${PROOT:-}" ]; then
    echo "PROOT env var must point to proot binary" >&2
    exit 1
fi

command -v python3 >/dev/null 2>&1 || exit 125

TMPDIR_TEST="$(mktemp -d)"
cleanup() {
    if [ -n "${HARNESS_PID:-}" ]; then
        kill "$HARNESS_PID" 2>/dev/null || true
        wait "$HARNESS_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT

PORTS_FILE="$TMPDIR_TEST/ports.env"

python3 - "$PORTS_FILE" <<'PY' &
import os
import select
import socket
import sys
import time

ports_file = sys.argv[1]

# Discover a non-loopback host IP (fallback to 127.0.0.2 if offline).
lan_ip = "127.0.0.2"
try:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.connect(("198.51.100.1", 80))
    cand = probe.getsockname()[0]
    probe.close()
    if not cand.startswith("127."):
        lan_ip = cand
except OSError:
    pass

tcp_loop = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_loop.bind(("127.0.0.1", 0))
tcp_loop.listen(8)

tcp_allow = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_allow.bind((lan_ip, 0))
tcp_allow.listen(8)

tcp_block = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_block.bind((lan_ip, 0))
tcp_block.listen(8)

udp_dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_dns.bind(("127.0.0.1", 0))

udp_dns_proxy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp_dns_proxy.bind(("127.0.0.1", 0))

tcp_dns_proxy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp_dns_proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tcp_dns_proxy.bind(("127.0.0.1", udp_dns_proxy.getsockname()[1]))
tcp_dns_proxy.listen(8)

udp_dns_proxy6 = None
try:
    udp_dns_proxy6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    udp_dns_proxy6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    udp_dns_proxy6.bind(("::1", 0))
except OSError:
    if udp_dns_proxy6 is not None:
        udp_dns_proxy6.close()
        udp_dns_proxy6 = None

def handle_proxy_dgram(sock):
    data, peer = sock.recvfrom(4096)
    if len(data) >= 12 + 28 and data[-28:-20] == b"HVNDNS01":
        trailer = data[-28:]
        payload = data[:-28]
        atype = trailer[8]
        orig_port = (trailer[10] << 8) | trailer[11]
        if atype == 4:
            orig_ip = socket.inet_ntop(socket.AF_INET, trailer[12:16])
        elif atype == 6:
            orig_ip = socket.inet_ntop(socket.AF_INET6, trailer[12:28])
        else:
            orig_ip = "unknown"
        sock.sendto(f"PXY:{orig_ip}:{orig_port}:".encode("ascii") + payload, peer)
    else:
        sock.sendto(b"PXY_NOTRAILER:" + data, peer)

with open(ports_file + ".tmp", "w", encoding="utf-8") as fh:
    fh.write(f"LAN_IP={lan_ip}\n")
    fh.write(f"LOOP_PORT={tcp_loop.getsockname()[1]}\n")
    fh.write(f"ALLOW_PORT={tcp_allow.getsockname()[1]}\n")
    fh.write(f"BLOCK_PORT={tcp_block.getsockname()[1]}\n")
    fh.write(f"DNS_PORT={udp_dns.getsockname()[1]}\n")
    fh.write(f"DNS_PROXY_PORT={udp_dns_proxy.getsockname()[1]}\n")
    fh.write(f"DNS_PROXY6_PORT={udp_dns_proxy6.getsockname()[1] if udp_dns_proxy6 else 0}\n")
os.replace(ports_file + ".tmp", ports_file)

deadline = time.monotonic() + 30.0
socks = [tcp_loop, tcp_allow, tcp_block, udp_dns, udp_dns_proxy, tcp_dns_proxy]
if udp_dns_proxy6 is not None:
    socks.append(udp_dns_proxy6)
while time.monotonic() < deadline:
    r, _, _ = select.select(socks, [], [], 0.5)
    for s in r:
        if s is udp_dns:
            data, peer = udp_dns.recvfrom(512)
            udp_dns.sendto(b"ANS:" + data, peer)
        elif s is udp_dns_proxy or s is udp_dns_proxy6:
            handle_proxy_dgram(s)
        elif s is tcp_dns_proxy:
            conn, _ = tcp_dns_proxy.accept()
            hdr = conn.recv(2)
            if len(hdr) == 2:
                qlen = (hdr[0] << 8) | hdr[1]
                qbody = b""
                while len(qbody) < qlen:
                    chunk = conn.recv(qlen - len(qbody))
                    if not chunk:
                        break
                    qbody += chunk
                resp = b"TCPPXY:" + qbody
                conn.sendall(bytes([(len(resp) >> 8) & 0xFF, len(resp) & 0xFF]) + resp)
            conn.close()
        else:
            conn, _ = s.accept()
            msg = conn.recv(64)
            conn.sendall(b"OK:" + msg)
            conn.close()
PY
HARNESS_PID=$!

for _ in $(seq 1 50); do
    [ -f "$PORTS_FILE" ] && break
    sleep 0.05
done
[ -f "$PORTS_FILE" ]
. "$PORTS_FILE"

POLICY="lockdown;allow=${LAN_IP}:${ALLOW_PORT};dns=127.0.0.1:${DNS_PORT};dns=1.1.1.1:5353"

"$PROOT" -0 --net-policy="$POLICY" python3 - "$LAN_IP" "$LOOP_PORT" "$ALLOW_PORT" "$BLOCK_PORT" "$DNS_PORT" <<'PY'
import errno
import socket
import sys

lan_ip = sys.argv[1]
loop_port = int(sys.argv[2])
allow_port = int(sys.argv[3])
block_port = int(sys.argv[4])
dns_port = int(sys.argv[5])

def expect_eacces(label, fn):
    try:
        fn()
    except OSError as exc:
        if exc.errno != errno.EACCES:
            raise AssertionError(f"{label}: expected EACCES, got errno={exc.errno} ({exc})")
        return
    raise AssertionError(f"{label}: unexpectedly succeeded")

# 1. Direct UDP sendto & sendmsg to external resolver 1.1.1.1:53 (even with dns=1.1.1.1:5353) must fail-close (EACCES).
u4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
expect_eacces("udp4 sendto 1.1.1.1:53", lambda: u4.sendto(b"leak", ("1.1.1.1", 53)))
expect_eacces("udp4 sendto 1.1.1.1:5353", lambda: u4.sendto(b"leak", ("1.1.1.1", 5353)))
expect_eacces("udp4 sendmsg 1.1.1.1:53", lambda: u4.sendmsg([b"leak"], [], 0, ("1.1.1.1", 53)))
u4.close()

# 2. Dual-stack IPv4-mapped IPv6 ::ffff:1.1.1.1:53 must also fail-close (EACCES).
try:
    u6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        u6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        expect_eacces("udp6 v4mapped sendto", lambda: u6.sendto(b"leak", ("::ffff:1.1.1.1", 53)))
    finally:
        u6.close()
except OSError as exc:
    if exc.errno not in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
        raise

# 3. Direct TCP connect to external IP & non-allowed port on LAN_IP must fail-close,
#    while loopback and allow=<LAN_IP>:<ALLOW_PORT> must succeed.
t_ext = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
expect_eacces("tcp connect 1.1.1.1:443", lambda: t_ext.connect(("1.1.1.1", 443)))
t_ext.close()

if not lan_ip.startswith("127."):
    t_blk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    expect_eacces("tcp connect lan blocked port", lambda: t_blk.connect((lan_ip, block_port)))
    t_blk.close()

with socket.create_connection(("127.0.0.1", loop_port), timeout=3.0) as c_loop:
    c_loop.sendall(b"loop")
    assert c_loop.recv(64) == b"OK:loop"

with socket.create_connection((lan_ip, allow_port), timeout=3.0) as c_allow:
    c_allow.sendall(b"proxy")
    assert c_allow.recv(64) == b"OK:proxy"

# 4. Raw / ICMP sockets must be blocked even under -0 fake-root.
expect_eacces("sock_raw icmp", lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
expect_eacces("sock_dgram icmp", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP))

# 5. Custom DNS ip:port redirection (127.0.0.1:53 -> 127.0.0.1:dns_port) and
#    source-port restoration on recvfrom, recvmsg, and connected getpeername.
d1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
d1.settimeout(3.0)
d1_fd = d1.fileno()
d1.sendto(b"q1", ("127.0.0.1", 53))
payload1, src1 = d1.recvfrom(512)
assert payload1 == b"ANS:q1", f"unexpected payload1: {payload1!r}"
assert src1 == ("127.0.0.1", 53), f"recvfrom source port not restored: {src1!r}"
d1.close()

# Reusing a closed fd for a direct query to dns_port must NOT rewrite source port to 53.
d_direct = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
d_direct.settimeout(3.0)
d_direct.sendto(b"q_direct", ("127.0.0.1", dns_port))
payload_dir, src_dir = d_direct.recvfrom(512)
assert payload_dir == b"ANS:q_direct"
assert src_dir == ("127.0.0.1", dns_port), f"direct dns_port mangled: {src_dir!r}"
d_direct.close()

d2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
d2.settimeout(3.0)
d2.sendmsg([b"q2"], [], 0, ("127.0.0.1", 53))
payload2, anc2, flags2, src2 = d2.recvmsg(512)
assert payload2 == b"ANS:q2", f"unexpected payload2: {payload2!r}"
assert src2 == ("127.0.0.1", 53), f"recvmsg source port not restored: {src2!r}"
d2.close()

d3 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
d3.settimeout(3.0)
d3.connect(("127.0.0.1", 53))
peer3 = d3.getpeername()
assert peer3 == ("127.0.0.1", 53), f"getpeername port not restored: {peer3!r}"
d3.send(b"q3")
payload3, src3 = d3.recvfrom(512)
assert payload3 == b"ANS:q3", f"unexpected payload3: {payload3!r}"
assert src3 == ("127.0.0.1", 53), f"connected recvfrom source port not restored: {src3!r}"
d3.close()

print("NET_POLICY_LOCKDOWN_OK")
PY

# 6. Standalone dns= without lockdown redirects port 53 while leaving direct sockets open.
"$PROOT" -0 --net-policy="dns=127.0.0.1:${DNS_PORT}" python3 - "$LAN_IP" "$BLOCK_PORT" "$DNS_PORT" <<'PY'
import socket
import sys

lan_ip = sys.argv[1]
block_port = int(sys.argv[2])
dns_port = int(sys.argv[3])

with socket.create_connection((lan_ip, block_port), timeout=3.0) as conn:
    conn.sendall(b"direct")
    assert conn.recv(64) == b"OK:direct"

d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
d.settimeout(3.0)
d.sendto(b"q_open", ("127.0.0.1", 53))
payload, src = d.recvfrom(512)
assert payload == b"ANS:q_open"
assert src == ("127.0.0.1", 53)
d.close()

print("NET_POLICY_OK")
PY

# 7. dns_proxy= / dns_proxy6= captures external port-53 UDP & TCP queries (dig @1.1.1.1 / @9.9.9.9),
#    attaches HVNDNS01 original-destination trailers on UDP sends with exact return byte counts,
#    restores original IP + port 53 on recvfrom/recvmsg/getpeername, preserves explicit dns=
#    precedence, and still fail-closes non-53 external traffic.
PROXY_SPEC="lockdown;allow=${LAN_IP}:${ALLOW_PORT};dns=127.0.0.1:${DNS_PORT};dns_proxy=127.0.0.1:${DNS_PROXY_PORT}"
if [ "${DNS_PROXY6_PORT}" -gt 0 ]; then
    PROXY_SPEC="${PROXY_SPEC};dns_proxy6=[::1]:${DNS_PROXY6_PORT}"
fi

"$PROOT" -0 --net-policy="$PROXY_SPEC" python3 - "$DNS_PROXY6_PORT" <<'PY'
import errno
import socket
import sys

dns_proxy6_port = int(sys.argv[1])
dns_q1 = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
dns_q2 = b"\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06google\x03com\x00\x00\x01\x00\x01"

# 7a. Unconnected sendto() to @1.1.1.1:53 and @9.9.9.9:53
u_sendto = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u_sendto.settimeout(3.0)
sent1 = u_sendto.sendto(dns_q1, ("1.1.1.1", 53))
assert sent1 == len(dns_q1), f"sendto return length leaked trailer: {sent1} != {len(dns_q1)}"
ans1, src1 = u_sendto.recvfrom(1024)
assert ans1 == b"PXY:1.1.1.1:53:" + dns_q1, f"unexpected ans1: {ans1!r}"
assert src1 == ("1.1.1.1", 53), f"source IP/port not restored for 1.1.1.1: {src1!r}"

sent2 = u_sendto.sendto(dns_q2, ("9.9.9.9", 53))
assert sent2 == len(dns_q2), f"sendto2 return length leaked trailer: {sent2} != {len(dns_q2)}"
ans2, src2 = u_sendto.recvfrom(1024)
assert ans2 == b"PXY:9.9.9.9:53:" + dns_q2, f"unexpected ans2: {ans2!r}"
assert src2 == ("9.9.9.9", 53), f"source IP/port not restored for 9.9.9.9: {src2!r}"
u_sendto.close()

# 7b. BIND9 dig pattern: connect(("1.1.1.1", 53)) + getpeername() + multi-iovec sendmsg(msg_name=None) + recvmsg()
u_dig = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u_dig.settimeout(3.0)
u_dig.connect(("1.1.1.1", 53))
assert u_dig.getpeername() == ("1.1.1.1", 53), f"dig getpeername mismatch: {u_dig.getpeername()!r}"
sent_dig = u_dig.sendmsg([dns_q1[:8], dns_q1[8:]])
assert sent_dig == len(dns_q1), f"sendmsg return length leaked trailer: {sent_dig} != {len(dns_q1)}"
ans_dig, _, _, src_dig = u_dig.recvmsg(1024)
assert ans_dig == b"PXY:1.1.1.1:53:" + dns_q1, f"unexpected dig ans: {ans_dig!r}"
assert src_dig == ("1.1.1.1", 53), f"dig recvmsg source mismatch: {src_dig!r}"
u_dig.close()

# 7c. Connected send() -> sendto(..., NULL, 0) to @8.8.8.8:53
u_conn = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u_conn.settimeout(3.0)
u_conn.connect(("8.8.8.8", 53))
sent_conn = u_conn.send(dns_q2)
assert sent_conn == len(dns_q2), f"send() return length leaked trailer: {sent_conn} != {len(dns_q2)}"
ans_conn, src_conn = u_conn.recvfrom(1024)
assert ans_conn == b"PXY:8.8.8.8:53:" + dns_q2
assert src_conn == ("8.8.8.8", 53), f"connected recvfrom source mismatch: {src_conn!r}"
u_conn.close()

# 7d. Dual-stack IPv4-mapped IPv6 (::ffff:1.1.1.1:53) and native IPv6 ([2606:4700:4700::1111]:53)
if dns_proxy6_port > 0:
    u6_dual = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u6_dual.settimeout(3.0)
    u6_dual.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s6_dual = u6_dual.sendto(dns_q1, ("::ffff:1.1.1.1", 53))
    assert s6_dual == len(dns_q1)
    a6_dual, src6_dual = u6_dual.recvfrom(1024)
    assert a6_dual == b"PXY:1.1.1.1:53:" + dns_q1, f"dual-stack ans mismatch: {a6_dual!r}"
    assert src6_dual[0].lower().endswith("1.1.1.1") and src6_dual[1] == 53, f"dual-stack src mismatch: {src6_dual!r}"
    u6_dual.close()

    u6_native = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u6_native.settimeout(3.0)
    u6_native.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    u6_native.connect(("2606:4700:4700::1111", 53))
    peer6 = u6_native.getpeername()
    assert peer6[0] == "2606:4700:4700::1111" and peer6[1] == 53, f"v6 getpeername mismatch: {peer6!r}"
    s6_nat = u6_native.sendmsg([dns_q2])
    assert s6_nat == len(dns_q2)
    a6_nat, _, _, src6_nat = u6_native.recvmsg(1024)
    assert a6_nat == b"PXY:2606:4700:4700::1111:53:" + dns_q2, f"v6 ans mismatch: {a6_nat!r}"
    assert src6_nat[0] == "2606:4700:4700::1111" and src6_nat[1] == 53, f"v6 src mismatch: {src6_nat!r}"
    u6_native.close()

# 7e. TCP port-53 (dig +tcp @1.1.1.1) streams cleanly without UDP trailer injection
with socket.create_connection(("1.1.1.1", 53), timeout=3.0) as t_dns:
    assert t_dns.getpeername() == ("1.1.1.1", 53), f"tcp getpeername mismatch: {t_dns.getpeername()!r}"
    t_dns.sendall(bytes([(len(dns_q1) >> 8) & 0xFF, len(dns_q1) & 0xFF]) + dns_q1)
    rhdr = t_dns.recv(2)
    rlen = (rhdr[0] << 8) | rhdr[1]
    rbody = t_dns.recv(rlen)
    assert rbody == b"TCPPXY:" + dns_q1, f"tcp dns proxy mismatch: {rbody!r}"

# 7f. Explicit dns=127.0.0.1:DNS_PORT still wins for 127.0.0.1:53, and non-53 external ports fail-close
u_local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u_local.settimeout(3.0)
u_local.sendto(b"q_local5400", ("127.0.0.1", 53))
ans_local, src_local = u_local.recvfrom(512)
assert ans_local == b"ANS:q_local5400"
assert src_local == ("127.0.0.1", 53)
u_local.close()

t_443 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    t_443.connect(("1.1.1.1", 443))
    raise AssertionError("1.1.1.1:443 unexpectedly allowed")
except OSError as exc:
    assert exc.errno == errno.EACCES, f"expected EACCES on 443, got {exc}"
finally:
    t_443.close()

print("NET_POLICY_DNS_PROXY_OK")
PY
