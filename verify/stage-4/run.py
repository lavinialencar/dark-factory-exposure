"""Build and start the stage-4 image the way the harness does, run the suite, report by ledger line.

  kit/.venv/bin/python run.py                    # build R/stage-1, start, run everything
  kit/.venv/bin/python run.py --url http://127.0.0.1:8080   # an already running service (no restart tests)
  kit/.venv/bin/python run.py -k L16 -k L31      # only tests whose name matches
  kit/.venv/bin/python run.py --fast             # skip tests marked slow (perf, world_1 seeds)

Writes REPORT.md next to this file. Needs docker (unless --url).
"""
from __future__ import annotations

import argparse
import faulthandler
import signal
import os
import pathlib
import re
import subprocess
import sys
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAME = "exposure-verify4"
LEDGER = ROOT / "LEDGER.md"


def sh(*a, check=True):
    return subprocess.run(a, capture_output=True, text=True, check=check)


def ledger_lines():
    text = LEDGER.read_text(encoding="utf-8")
    return sorted({int(m) for m in re.findall(r"^- L(\d+)\b", text, re.M)})


class Rec(unittest.TextTestResult):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.rows = []     # (test id, status, message, seconds)
        self._t0 = 0

    def startTest(self, test):
        self._t0 = time.monotonic()
        try:
            pathlib.Path("/tmp/v4-current-test.txt").write_text(f"{test.id()} since {time.strftime('%H:%M:%S')}\n")
        except OSError:
            pass
        super().startTest(test)

    def _add(self, test, status, msg=""):
        self.rows.append((test.id(), status, msg, time.monotonic() - self._t0))

    def addSuccess(self, test):
        super().addSuccess(test); self._add(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err); self._add(test, "FAIL", self._exc_info_to_string(err, test))

    def addError(self, test, err):
        super().addError(test, err); self._add(test, "ERROR", self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason); self._add(test, "skip", reason)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url")
    ap.add_argument("--context", default=str(ROOT / "stage-4"))
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--no-build", action="store_true")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--fast", action="store_true")
    ap.add_argument("--with-baseline", action="store_true", help="also start PLAN_POLICY=start on port+1 (L85, L86)")
    ap.add_argument("--baseline-url")
    ap.add_argument("-k", action="append", default=[])
    args = ap.parse_args()

    started = None
    startup = ""
    if args.url:
        os.environ["EXPOSURE_BASE_URL"] = args.url
        os.environ.pop("EXPOSURE_CONTAINER", None)
    else:
        if not args.no_build:
            print("docker build ...", flush=True)
            b = sh("docker", "build", "-t", NAME, args.context, check=False)
            if b.returncode:
                print(b.stdout[-3000:], b.stderr[-3000:])
                sys.exit("docker build failed")
        import tempfile
        for var, tag, d, suffix in (("EXPOSURE_S1_IMAGE", "stage-1-final", "stage-1", "-s1"),
                                    ("EXPOSURE_S2_IMAGE", "stage-2-final", "stage-2", "-s2"),
                                    ("EXPOSURE_S3_IMAGE", "stage-3-final", "stage-3", "-s3")):
            if os.environ.get(var):
                continue
            tmp = tempfile.mkdtemp(prefix="exposure-old-")
            tar = subprocess.run(["git", "-C", str(ROOT), "archive", tag, d], capture_output=True)
            if tar.returncode == 0:
                subprocess.run(["tar", "-x", "-C", tmp], input=tar.stdout, check=True)
                b1 = sh("docker", "build", "-t", NAME + suffix, str(pathlib.Path(tmp) / d), check=False)
                if b1.returncode == 0:
                    os.environ[var] = NAME + suffix
                else:
                    print(f"{d} image build failed:", b1.stderr[-800:])
        sh("docker", "rm", "-f", NAME, check=False)
        t0 = time.monotonic()
        sh("docker", "run", "-d", "--name", NAME, "-p", f"{args.port}:{args.port}", "-e", f"PORT={args.port}",
           "-e", "SLOW_LOG=0.3", "--cpus", "2", "--memory", "3g", NAME)
        os.environ["EXPOSURE_BASE_URL"] = f"http://127.0.0.1:{args.port}"
        os.environ["EXPOSURE_CONTAINER"] = NAME
        os.environ["EXPOSURE_IMAGE"] = NAME
        started = t0
    if args.baseline_url:
        os.environ["EXPOSURE_BASELINE_URL"] = args.baseline_url
    elif args.with_baseline and started is not None:
        bp = args.port + 1
        sh("docker", "rm", "-f", NAME + "-base", check=False)
        sh("docker", "run", "-d", "--name", NAME + "-base", "-p", f"{bp}:{bp}", "-e", f"PORT={bp}",
           "-e", "PLAN_POLICY=start", "-e", "SLOW_LOG=0.3", "--cpus", "2", "--memory", "3g", NAME)
        os.environ["EXPOSURE_BASELINE_URL"] = f"http://127.0.0.1:{bp}"
    faulthandler.register(signal.SIGUSR1, file=open('/tmp/v4-stacks.txt', 'a'), all_threads=True)    # kill -USR1 <pid> dumps every thread's stack
    sys.path.insert(0, str(HERE))
    import lib  # noqa: E402
    if started is not None:
        secs = lib.wait_healthy(60.0)
        startup = f"first healthy response {time.monotonic() - started:.1f}s after docker run"
        os.environ["EXPOSURE_STARTUP_SECONDS"] = f"{time.monotonic() - started:.2f}"
        print(startup, flush=True)
    if args.fast:
        os.environ["EXPOSURE_FAST"] = "1"

    suite = unittest.defaultTestLoader.discover(str(HERE), pattern="test_*.py", top_level_dir=str(HERE))

    def flat(s):
        for t in s:
            if isinstance(t, unittest.TestSuite):
                yield from flat(t)
            else:
                yield t
    tests = [t for t in flat(suite) if not args.k or any(k in t.id() for k in args.k)]
    result = unittest.TextTestRunner(resultclass=Rec, verbosity=1, stream=sys.stderr).run(unittest.TestSuite(tests))

    per_line: dict[int, list] = {}
    for tid, status, msg, secs in result.rows:
        for n in {int(x) for x in re.findall(r"L(\d+)", tid.split(".")[-1])}:
            per_line.setdefault(n, []).append((tid, status, msg))
    all_lines = ledger_lines()
    covered = [n for n in all_lines if n in per_line]
    failing = sorted(n for n, rs in per_line.items() if any(s in ("FAIL", "ERROR") for _, s, _ in rs))
    skipped_only = sorted(n for n, rs in per_line.items() if all(s == "skip" for _, s, _ in rs))
    passing = [n for n in covered if n not in failing and n not in skipped_only]
    out = [f"# Stage 4 verification report", "", startup, "",
           f"covered {len(covered)} of {len(all_lines)} ledger lines; "
           f"{len(passing)} passing, {len(failing)} failing, {len(skipped_only)} skipped-only",
           f"not covered: {sorted(set(all_lines) - set(covered))}", ""]
    out.append("## Failures by ledger line")
    for n in failing:
        for tid, s, msg in per_line[n]:
            if s in ("FAIL", "ERROR"):
                last = [l for l in msg.strip().splitlines() if l.strip()][-6:]
                out.append(f"- L{n} `{tid.split('.')[-1]}` {s}: " + " | ".join(l.strip() for l in last)[:900])
    out.append("")
    out.append("## Skipped")
    for n in skipped_only:
        out.append(f"- L{n}: {per_line[n][0][2]}")
    (HERE / "REPORT.md").write_text("\n".join(out) + "\n", encoding="utf-8")
    print("\n".join(out))
    if started is not None and not args.keep:
        sh("docker", "rm", "-f", NAME, NAME + "-base", check=False)
    sys.exit(0 if not failing and result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
