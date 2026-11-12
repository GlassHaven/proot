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

with open(ports_file + ".tmp", "w", encoding="utf-8") as fh:
    fh.write(f"LAN_IP={lan_ip}\n")
    fh.write(f"LOOP_PORT={tcp_loop.getsockname()[1]}\n")
    fh.write(f"ALLOW_PORT={tcp_allow.getsockname()[1]}\n")
    fh.write(f"BLOCK_PORT={tcp_block.getsockname()[1]}\n")
    fh.write(f"DNS_PORT={udp_dns.getsockname()[1]}\n")
os.replace(ports_file + ".tmp", ports_file)

deadline = time.monotonic() + 30.0
socks = [tcp_loop, tcp_allow, tcp_block, udp_dns]
while time.monotonic() < deadline:
    r, _, _ = select.select(socks, [], [], 0.5)
    for s in r:
        if s is udp_dns:
            data, peer = udp_dns.recvfrom(512)
            udp_dns.sendto(b"ANS:" + data, peer)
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
