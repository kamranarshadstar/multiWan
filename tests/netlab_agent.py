"""Runs inside one network namespace of the test lab (see tests/netlab.py). Standard library only.

  serve NAME PORT [UDP_ADDR]
                    A host on the far side: TCP and UDP on PORT answer "NAME <source ip> <source port> [ttl]",
                    so a test sees which uplink a connection took and which address it came from.
                    Prints "ready" once listening.
  client            JSON commands on stdin, one JSON answer per line on stdout (a LAN device).
  once JSON         One client command, answer printed (for hosts that act only once).
"""

import json
import socket
import sys
import threading

TIMEOUT = 3.0
IP_RECVTTL = getattr(socket, "IP_RECVTTL", 12)  # Linux value; not exported by every Python


# ------------------------------------------------------------------ server
def serve(name: str, port: int, udp_addr: str = "0.0.0.0") -> None:
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("0.0.0.0", port))
    tcp.listen(256)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((udp_addr, port))  # bound, so replies leave from the address that was asked
    udp.setsockopt(socket.IPPROTO_IP, IP_RECVTTL, 1)

    def conn(c: socket.socket, peer) -> None:
        with c:
            try:
                hello = f"{name} {peer[0]} {peer[1]}\n".encode()
                c.sendall(hello)
                for _ in c.makefile("rb"):  # every line sent gets the same answer
                    c.sendall(hello)
            except OSError:
                pass

    def tcp_loop() -> None:
        while True:
            c, peer = tcp.accept()
            threading.Thread(target=conn, args=(c, peer), daemon=True).start()

    def udp_loop() -> None:
        while True:
            data, anc, _flags, peer = udp.recvmsg(2048, socket.CMSG_SPACE(4))
            ttl = next((int.from_bytes(d[:4], sys.byteorder) for lvl, typ, d in anc
                        if lvl == socket.IPPROTO_IP and typ == socket.IP_TTL), -1)
            udp.sendto(f"{name} {peer[0]} {peer[1]} {ttl}".encode(), peer)

    threading.Thread(target=tcp_loop, daemon=True).start()
    threading.Thread(target=udp_loop, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


# ------------------------------------------------------------------ client
OPEN = {}


def err(exc: BaseException) -> str:
    return "ERR:" + type(exc).__name__


def one(cmd: dict):
    op = cmd["op"]
    host, port = cmd.get("host"), cmd.get("port")
    if op == "tcp":  # n new connections, the greeting of each
        out = []
        for _ in range(cmd.get("n", 1)):
            try:
                with socket.create_connection((host, port), timeout=cmd.get("timeout", TIMEOUT)) as s:
                    out.append(s.makefile("r").readline().strip() or "ERR:EOF")
            except OSError as exc:
                out.append(err(exc))
        return out
    if op == "try":  # can a connection be opened at all?
        try:
            with socket.create_connection((host, port), timeout=cmd.get("timeout", TIMEOUT)):
                return "ok"
        except OSError as exc:
            return err(exc)
    if op == "open":  # a long-lived connection, kept under an id
        s = socket.create_connection((host, port), timeout=TIMEOUT)
        f = s.makefile("r")
        OPEN[cmd["id"]] = (s, f)
        return f.readline().strip()
    if op == "send":  # one more exchange on a long-lived connection
        s, f = OPEN[cmd["id"]]
        try:
            s.sendall(b"x\n")
            return f.readline().strip() or "ERR:EOF"
        except OSError as exc:
            return err(exc)
    if op == "close":
        s, f = OPEN.pop(cmd["id"])
        s.close()
        return "closed"
    if op == "udp":  # n datagrams, each from a new source port (a new connection each)
        out = []
        for _ in range(cmd.get("n", 1)):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(cmd.get("timeout", TIMEOUT))
                try:
                    s.sendto(b"x", (host, port))
                    out.append(s.recv(2048).decode())
                except OSError as exc:
                    out.append(err(exc))
        return out
    raise ValueError(f"unknown op {op}")


def client() -> None:
    for line in sys.stdin:
        try:
            res = {"ok": one(json.loads(line))}
        except Exception as exc:  # report, keep serving
            res = {"error": repr(exc)}
        print(json.dumps(res), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(sys.argv[2], int(sys.argv[3]), *sys.argv[4:5])
    elif sys.argv[1] == "client":
        client()
    elif sys.argv[1] == "once":
        print(json.dumps(one(json.loads(sys.argv[2]))))
