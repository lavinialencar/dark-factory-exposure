"""§2 delivery: L10, L11, L12 (start time); L190 (stage-4/: Dockerfile, RUN.md run literally from a fresh clone, source, no .git, dashboard)."""
import pathlib
import subprocess

from lib import *

ROOT = pathlib.Path(__file__).resolve().parents[2]
CTX = ROOT / "stage-4"
IMAGE = os.environ.get("EXPOSURE_IMAGE", "")


def docker(*a, timeout=120):
    return subprocess.run(["docker", *a], capture_output=True, text=True, timeout=timeout)


class Delivery(T):
    RESET = False

    def test_L10_dockerfile_and_run_md_exist(self):
        self.assertTrue((CTX / "Dockerfile").is_file(), "stage-4/Dockerfile")
        run = CTX / "RUN.md"
        self.assertTrue(run.is_file(), "stage-4/RUN.md")
        text = run.read_text(encoding="utf-8")
        self.assertIn("docker build", text)
        self.assertIn("docker run", text)
        self.assertRegex(text, r"-e PORT=|PORT")

    def test_L10_run_md_commands_build_and_start(self):
        """The command in RUN.md builds and starts: the runner has built the image from stage-4 and it answered /health."""
        self.s(get("/health"), 200)

    def test_L127_L153_L190_dockerfile_run_md_and_source_present(self):
        run = (CTX / "RUN.md").read_text(encoding="utf-8")
        self.assertRegex(run, r"(?i)dashboard", "RUN.md says how to open the dashboard")
        self.assertRegex(run, r"/dashboard", "RUN.md names the /dashboard path")
        self.assertTrue(any(p.suffix in (".py", ".js", ".go", ".rs", ".java", ".ts", ".rb") for p in CTX.rglob("*") if p.is_file()),
                        "source is in stage-4/")

    def test_L127_L153_L190_no_git_directory_inside(self):
        found = [str(p) for p in CTX.rglob(".git*") if p.name in (".git",)]
        self.assertEqual(found, [], "stage-4/ must not contain a .git")
        self.assertFalse((CTX / ".git").exists())

    def test_L127_L153_L190_builds_from_a_clean_clone(self):
        """git archive of the committed stage-4/ (no untracked or ignored files) builds and answers /health."""
        import tempfile
        tmp = tempfile.mkdtemp(prefix="exposure-clean-")
        tar = subprocess.run(["git", "-C", str(ROOT), "archive", "HEAD", "stage-4"], capture_output=True)
        self.assertEqual(tar.returncode, 0, tar.stderr)
        subprocess.run(["tar", "-x", "-C", tmp], input=tar.stdout, check=True)
        name, port, tag = "exposure-verify4-clean", 18095, "exposure-verify4-clean"
        docker("rm", "-f", name)
        b = docker("build", "-t", tag, str(pathlib.Path(tmp) / "stage-4"), timeout=600)
        self.assertEqual(b.returncode, 0, b.stderr[-1500:])
        try:
            r = docker("run", "-d", "--name", name, "-p", f"{port}:{port}", "-e", f"PORT={port}", tag)
            self.assertEqual(r.returncode, 0, r.stderr)
            deadline, st = time.monotonic() + 60, None
            while time.monotonic() < deadline:
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c.request("GET", "/health")
                    st = c.getresponse().status
                    break
                except OSError:
                    time.sleep(0.5)
            self.assertEqual(st, 200)
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/dashboard")
            self.assertEqual(c.getresponse().status, 200)
        finally:
            docker("rm", "-f", name)
            docker("rmi", "-f", tag)

    def test_L127_L153_L190_run_md_commands_run_literally_from_a_fresh_clone(self):
        """The commands in RUN.md's first sh block, run in order from the root of a fresh clone of the repository (only
        the image tag, the container name and the port are swapped so they cannot clash), start this stage's own
        service: /health answers and a release with `requires` is accepted and shown back."""
        import re
        import socket
        import tempfile
        tmp = tempfile.mkdtemp(prefix="exposure-runmd-")
        clone = pathlib.Path(tmp) / "clone"
        c = subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(ROOT.parent if (ROOT.parent / ".git").exists() else ROOT), str(clone)],
                           capture_output=True, text=True)
        self.assertEqual(c.returncode, 0, c.stderr)
        root = clone if (clone / "stage-4").is_dir() else clone / ROOT.name
        run_md = (root / "stage-4" / "RUN.md").read_text(encoding="utf-8")
        m = re.search(r"```sh\n(.*?)```", run_md, re.S)
        self.assertTrue(m, "RUN.md has no sh block")
        lines = [ln.strip() for ln in m.group(1).splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertTrue(any(ln.startswith("docker build") for ln in lines) and any(ln.startswith("docker run") for ln in lines), lines)
        def free_port():
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            port_ = sock.getsockname()[1]
            sock.close()
            return port_
        tag, name = "exposure-verify4-runmd", "exposure-verify4-runmd"

        def script_for(port):
            out = []
            for ln in lines:
                if ln.startswith("docker run"):
                    ln = re.sub(r"-p \d+:\d+", f"-p {port}:{port}", ln)
                    ln = re.sub(r"PORT=\d+", f"PORT={port}", ln)
                    ln = re.sub(r"\s--rm\b", "", ln)
                    ln = ln.replace("docker run", f"docker run -d --name {name}", 1)
                    ln = re.sub(r"-v [\w.-]+:", f"-v {name}-data:", ln)
                if ln.startswith("docker build"):
                    ln = re.sub(r"-t \S+", f"-t {tag}", ln)
                ln = re.sub(r"(\s)exposure\s*$", rf"\1{tag}", ln)
                out.append(ln)
            return out
        try:
            for attempt in range(6):
                port = free_port()
                docker("rm", "-f", name)
                script = script_for(port)
                p = subprocess.run("set -e\n" + "\n".join(script), shell=True, executable="/bin/bash", cwd=root,
                                   capture_output=True, text=True, timeout=900)
                if p.returncode == 0 or "address already in use" not in p.stderr:
                    break
            self.assertEqual(p.returncode, 0, f"{script!r} -> {p.stderr[-800:]}")
            deadline = time.monotonic() + 60
            st = None
            while time.monotonic() < deadline:
                try:
                    cn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    cn.request("GET", "/health")
                    st = cn.getresponse().status
                    break
                except OSError:
                    time.sleep(0.5)
            self.assertEqual(st, 200, docker("logs", name).stdout + docker("logs", name).stderr)
            with target(f"http://127.0.0.1:{port}"):
                ok(reset(), 204)
                want = [{"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}]
                r = ok(post("/releases", FEED, {"ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 3,
                                                "requires": want}), 201)
                self.assertEqual(r.full["release"]["requires"], want)
                for v in ("1.0.0", "1.1.0"):
                    ok(release("libz", v, 3), 201)
                ok(advisory("A1", "libz", [rng(None, "1.1.0")], 60, 10, 3), 201)
                ok(scane("d1", [(None, "libz", "1.0.0")], 5), 200)
                ok(scane("d2", [(None, "libz", "1.0.0")], 3), 200)         # a late scan: stage 4
                a = ok(amend("A1", 6, severity=70), 200)
                self.assertEqual(a.full["advisory"]["amended_day"], 6)
                ok(accept("d1", "A1", 20, 6), 201)
                es = full_exposures(OPS)
                self.assertEqual([e["accepted_until"] for e in es if e["deployment_id"] == "d1"], [20])
                self.s(get("/exposures?as_of=5&known=5", OPS), 200)
                self.s(get("/summary?as_of=6&known=6", OPS), 200)
                self.s(get("/dashboard"), 200)
                self.s(get("/exposures?as_of=0", OPS), 200)

        finally:
            docker("rm", "-f", name)
            docker("volume", "rm", f"{name}-data")
            docker("rmi", "-f", tag)

    def test_L12_first_healthy_within_60s(self):
        env = os.environ.get("EXPOSURE_STARTUP_SECONDS")
        if not env:
            self.skipTest("service not started by run.py")
        self.assertLess(float(env), 60.0)

    def test_L11_listens_on_PORT_with_no_network(self):
        if not IMAGE:
            self.skipTest("EXPOSURE_IMAGE not set (service not started by run.py)")
        name, port = "exposure-verify4-nonet", 8093
        docker("rm", "-f", name)
        try:
            r = docker("run", "-d", "--name", name, "--network", "none", "-e", f"PORT={port}", IMAGE)
            self.assertEqual(r.returncode, 0, r.stderr)
            deadline, code = time.monotonic() + 60, None
            probe = f"import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:{port}/health',timeout=3).status)"
            while time.monotonic() < deadline:
                state = docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip()
                self.assertEqual(state, "true", docker("logs", name).stdout + docker("logs", name).stderr)
                p = docker("run", "--rm", "--network", f"container:{name}", "--entrypoint", "python3", IMAGE, "-c", probe)
                if p.returncode == 0 and p.stdout.strip() == "200":
                    code = 200
                    break
                time.sleep(1)
            self.assertEqual(code, 200, "the service did not answer /health on PORT with --network none")
        finally:
            docker("rm", "-f", name)

    def test_L11_two_different_ports(self):
        if not IMAGE:
            self.skipTest("EXPOSURE_IMAGE not set")
        names = []
        try:
            for port in (18091, 18092):
                name = f"exposure-verify4-p{port}"
                names.append(name)
                docker("rm", "-f", name)
                r = docker("run", "-d", "--name", name, "-p", f"{port}:{port}", "-e", f"PORT={port}", IMAGE)
                self.assertEqual(r.returncode, 0, r.stderr)
            for port in (18091, 18092):
                deadline = time.monotonic() + 60
                st = None
                while time.monotonic() < deadline:
                    try:
                        c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                        c.request("GET", "/health")
                        st = c.getresponse().status
                        break
                    except OSError:
                        time.sleep(0.3)
                self.assertEqual(st, 200, f"port {port}")
        finally:
            for n in names:
                docker("rm", "-f", n)
