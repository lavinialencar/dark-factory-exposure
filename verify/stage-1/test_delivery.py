"""§2 delivery: L10, L11, L12 (start time)."""
import pathlib
import subprocess

from lib import *

ROOT = pathlib.Path(__file__).resolve().parents[2]
CTX = ROOT / "stage-1"
IMAGE = os.environ.get("EXPOSURE_IMAGE", "")


def docker(*a, timeout=120):
    return subprocess.run(["docker", *a], capture_output=True, text=True, timeout=timeout)


class Delivery(T):
    RESET = False

    def test_L10_dockerfile_and_run_md_exist(self):
        self.assertTrue((CTX / "Dockerfile").is_file(), "stage-1/Dockerfile")
        run = CTX / "RUN.md"
        self.assertTrue(run.is_file(), "stage-1/RUN.md")
        text = run.read_text(encoding="utf-8")
        self.assertIn("docker build", text)
        self.assertIn("docker run", text)
        self.assertRegex(text, r"-e PORT=|PORT")

    def test_L10_run_md_commands_build_and_start(self):
        """The command in RUN.md builds and starts: the runner has built the image from stage-1 and it answered /health."""
        self.s(get("/health"), 200)

    def test_L12_first_healthy_within_60s(self):
        env = os.environ.get("EXPOSURE_STARTUP_SECONDS")
        if not env:
            self.skipTest("service not started by run.py")
        self.assertLess(float(env), 60.0)

    def test_L11_listens_on_PORT_with_no_network(self):
        if not IMAGE:
            self.skipTest("EXPOSURE_IMAGE not set (service not started by run.py)")
        name, port = "exposure-verify-nonet", 8093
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
                name = f"exposure-verify-p{port}"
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
