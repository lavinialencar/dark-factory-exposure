"""L189 (closes risk R2): each response is written in one send with TCP_NODELAY, so calls on a kept-alive connection take
far less than the 40 ms delayed-ACK stall. Measured on kept-alive connections with three clients: a raw socket that sends each
request in one write, http.client, and (when the kit's httpx is importable) httpx.Client as the kit's simulators use it."""
import json
import socket
import statistics

from lib import *

try:
    import httpx
except Exception:                # pragma: no cover
    httpx = None


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * q))]


class Raw:
    """One kept-alive socket, each request written whole in a single send."""

    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=5)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b""

    def call(self, method, path, token, body=None, key=None):
        data = b"" if body is None else json.dumps(body).encode()
        head = f"{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n"
        if key:
            head += f"Idempotency-Key: {key}\r\n"
        if body is not None:
            head += f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n"
        t0 = time.monotonic()
        self.s.sendall(head.encode() + b"\r\n" + data)
        while b"\r\n\r\n" not in self.buf:
            chunk = self.s.recv(65536)
            if not chunk:
                raise AssertionError("connection closed")
            self.buf += chunk
        head_b, _, rest = self.buf.partition(b"\r\n\r\n")
        lines = head_b.decode().split("\r\n")
        status = int(lines[0].split()[1])
        n = 0
        for ln in lines[1:]:
            if ln.lower().startswith("content-length:"):
                n = int(ln.split(":")[1])
        while len(rest) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise AssertionError("connection closed in body")
            rest += chunk
        self.buf = rest[n:]
        return status, time.monotonic() - t0

    def close(self):
        self.s.close()


class KeepAlive(T):
    RESET = False

    def setUp(self):
        ok(reset(), 204)
        seed_basic()
        ok(scane("d1", [(None, "libz", "1.0.0")], 1), 200)
        ok(scane("d2", [(None, "libz", "1.1.0")], 1), 200)
        for i in range(60):                              # a few hundred exposure rows make a bigger response
            ok(release(f"lib{i}", "1.0.0", 1), 201)
            ok(advisory(f"X{i}", f"lib{i}", [rng(None, None)], 50, 10, 1), 201)
        ok(scane("d3", [(None, f"lib{i}", "1.0.0") for i in range(60)] + [(None, "libz", "1.0.0")], 2), 200)

    def mix(self, call):
        """call(method, path, token, body, key) -> (status, seconds); a spread of the request kinds, small and larger."""
        out = []
        for i in range(40):
            out.append(("health", call("GET", "/health", OPS)))
            out.append(("summary", call("GET", "/summary", OPS)))
            out.append(("exposures", call("GET", "/exposures?limit=500", OPS)))
            out.append(("as_of", call("GET", "/exposures?as_of=2&limit=500", OPS)))
            out.append(("known", call("GET", "/summary?as_of=2&known=2", OPS)))
            out.append(("404", call("GET", "/deployments/nope", OPS)))
            out.append(("401", call("GET", "/summary", "wrong")))
            out.append(("scan", call("POST", "/deployments/d1/scans", SCAN, {"day": 3 + i // 4, "packages": []}, uid())))
            out.append(("late scan", call("POST", "/deployments/d2/scans", SCAN, {"day": 2 + i // 4, "packages": []}, uid())))
            out.append(("422", call("POST", "/acceptances", OPS, {"deployment_id": "d1"}, uid())))
            out.append(("plan", call("POST", "/plans", OPS, {"day": 3 + i // 4, "slots": 5}, uid())))
        return out

    def report(self, name, out):
        kinds = {}
        for kind, (status, dt) in out:
            kinds.setdefault(kind, []).append(dt)
        allt = [dt for _, (_, dt) in out]
        line = {k: (round(statistics.median(v) * 1000, 1), round(max(v) * 1000, 1)) for k, v in sorted(kinds.items())}
        print(f"\nL189 {name}: median {statistics.median(allt) * 1000:.1f} ms, p95 {pct(allt, .95) * 1000:.1f} ms, "
              f"max {max(allt) * 1000:.1f} ms; per kind (median, max ms) {line}", flush=True)
        return allt, kinds

    def check(self, name, out, median=0.010, p95=0.025, worst=0.100):
        allt, kinds = self.report(name, out)
        for kind, v in kinds.items():
            self.assertLess(statistics.median(v), median, f"{name}: {kind} median")
        self.assertLess(pct(allt, .95), p95, f"{name}: p95")
        self.assertLess(max(allt), worst, f"{name}: slowest call")

    def test_L189_raw_socket_one_write_per_request(self):
        c = Raw()
        try:
            out = self.mix(lambda m, p, t, b=None, k=None: c.call(m, p, t, b, k))
        finally:
            c.close()
        self.check("raw", out)

    def test_L189_http_client_gets_are_fast_on_a_kept_alive_connection(self):
        c = http.client.HTTPConnection(HOST, PORT, timeout=5)
        out = []
        try:
            for i in range(200):
                for kind, path in (("health", "/health"), ("summary", "/summary"), ("exposures", "/exposures?limit=500"),
                                   ("404", "/deployments/nope")):
                    t0 = time.monotonic()
                    c.request("GET", path, headers={"Authorization": f"Bearer {OPS}"})
                    r = c.getresponse()
                    r.read()
                    out.append((kind, (r.status, time.monotonic() - t0)))
        finally:
            c.close()
        self.check("http.client GET", out)

    def test_L189_http_client_posts_on_a_kept_alive_connection(self):
        """http.client writes the head and the body in two sends; the answer must still not wait for 40 ms."""
        c = http.client.HTTPConnection(HOST, PORT, timeout=5)
        out = []
        try:
            for i in range(120):
                body = json.dumps({"day": 3 + i // 10, "packages": []}).encode()
                t0 = time.monotonic()
                c.request("POST", "/deployments/d1/scans", body=body,
                          headers={"Authorization": f"Bearer {SCAN}", "Content-Type": "application/json", "Idempotency-Key": uid()})
                r = c.getresponse()
                r.read()
                out.append(("scan", (r.status, time.monotonic() - t0)))
        finally:
            c.close()
        allt, _ = self.report("http.client POST", out)
        self.assertLess(statistics.median(allt), 0.010)
        self.assertLess(pct(allt, .95), 0.035)

    @unittest.skipIf(httpx is None, "httpx not importable (run with the kit's python)")
    def test_L189_httpx_client_as_the_kit_uses_it(self):
        out = []
        with httpx.Client(base_url=f"http://{HOST}:{PORT}", timeout=5) as c:
            def call_(m, p, t, b=None, k=None):
                h = {"Authorization": f"Bearer {t}"}
                if k:
                    h["Idempotency-Key"] = k
                t0 = time.monotonic()
                r = c.request(m, p, headers=h, json=b)
                r.read()
                return r.status_code, time.monotonic() - t0
            out = self.mix(call_)
        self.check("httpx", out, median=0.015, p95=0.030, worst=0.100)

    def test_L189_the_answer_is_complete_in_one_read_for_small_responses(self):
        """A small response arrives whole: the head and the body are not split across two segments."""
        s = socket.create_connection((HOST, PORT), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            s.sendall(f"GET /health HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            time.sleep(0.15)                       # whatever was sent is now queued on our side
            s.settimeout(0.5)
            first = s.recv(65536)
            self.assertIn(b"200", first.split(b"\r\n")[0])
            head, _, body = first.partition(b"\r\n\r\n")
            n = [int(ln.split(b":")[1]) for ln in head.split(b"\r\n") if ln.lower().startswith(b"content-length")]
            self.assertTrue(n, "a content-length is expected")
            self.assertEqual(len(body), n[0], "the whole body arrived with the head")
        finally:
            s.close()
