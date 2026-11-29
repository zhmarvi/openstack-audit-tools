"""A dependency-free ICMP echo client.

``PINGER_SOURCE`` is run with ``python3 -c`` inside pods that have Python
but no ``ping`` binary (for example the Genestack libvirt image), and
locally through :func:`ping`.  Arguments: destination, count, timeout per
probe in seconds.  It prints one summary line and exits 0 when at least one
reply arrived, 1 otherwise, 2 on a socket error.

It uses a raw socket (root) and falls back to an unprivileged ICMP datagram
socket where the OS allows one (Linux ping_group_range, macOS).
"""

from __future__ import annotations

import subprocess
import sys

PINGER_SOURCE = r'''
import os, select, socket, struct, sys, time
dst, count, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
v6 = ":" in dst
family, proto = (socket.AF_INET6, socket.IPPROTO_ICMPV6) if v6 else (socket.AF_INET, socket.IPPROTO_ICMP)
req, rep = (128, 129) if v6 else (8, 0)
def csum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF
raw = True
try:
    sock = socket.socket(family, socket.SOCK_RAW, proto)
except PermissionError:
    raw = False
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM, proto)
    except OSError as error:
        print("PING %s error=%s" % (dst, error)); sys.exit(2)
except OSError as error:
    print("PING %s error=%s" % (dst, error)); sys.exit(2)
ident = os.getpid() & 0xFFFF
received, rtts = 0, []
for seq in range(1, count + 1):
    payload = b"osaudit-" + struct.pack("!d", time.time())
    checksum = 0 if v6 else csum(struct.pack("!BBHHH", req, 0, 0, ident, seq) + payload)
    packet = struct.pack("!BBHHH", req, 0, checksum, ident, seq) + payload
    start = time.time()
    try:
        sock.sendto(packet, (dst, 0))
    except OSError as error:
        print("PING %s error=%s" % (dst, error)); sys.exit(2)
    while True:
        left = timeout - (time.time() - start)
        if left <= 0:
            break
        ready, _, _ = select.select([sock], [], [], left)
        if not ready:
            break
        data = sock.recv(2048)
        if not v6 and data and data[0] >> 4 == 4:
            data = data[(data[0] & 0x0F) * 4:]
        if len(data) < 8:
            continue
        kind, _, _, rid, rseq = struct.unpack("!BBHHH", data[:8])
        # Datagram sockets on Linux rewrite the identifier, so only match it on raw sockets.
        if kind == rep and rseq == seq and (rid == ident or not raw):
            received += 1
            rtts.append((time.time() - start) * 1000)
            break
    if seq < count:
        time.sleep(0.2)
avg = "%.2f" % (sum(rtts) / len(rtts)) if rtts else "-"
print("PING %s sent=%d received=%d avg_rtt_ms=%s" % (dst, count, received, avg))
sys.exit(0 if received else 1)
'''


def parse_result(output: str) -> dict[str, object]:
    """Parse the pinger summary line."""

    result: dict[str, object] = {"raw": output.strip()[-300:]}
    for line in output.splitlines():
        if line.startswith("PING "):
            for part in line.split()[2:]:
                key, _, value = part.partition("=")
                result[key] = value
    try:
        result["received"] = int(result.get("received", 0))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        result["received"] = 0
    return result


def ping(destination: str, count: int = 3, timeout: float = 2.0) -> dict[str, object]:
    """Ping from the local host using the same pinger."""

    try:
        process = subprocess.run(
            [sys.executable, "-c", PINGER_SOURCE, destination, str(count), str(timeout)],
            capture_output=True,
            text=True,
            timeout=count * (timeout + 1) + 10,
        )
    except subprocess.TimeoutExpired:
        return {"received": 0, "error": "pinger timed out"}
    result = parse_result(process.stdout + process.stderr)
    result["rc"] = process.returncode
    return result
