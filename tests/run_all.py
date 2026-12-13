"""Run every test: python tests/run_all.py  (no network or API key needed - all sources are faked)."""
import subprocess, sys, pathlib
here = pathlib.Path(__file__).parent
failed = 0
for t in sorted(here.glob("test_*.py")):
    p = subprocess.run([sys.executable, str(t)], capture_output=True, text=True)
    ok = p.returncode == 0 and "FAILS: 1" not in p.stdout and "FAILS: 2" not in p.stdout
    print(f"{'PASS' if ok else 'FAIL'}  {t.name}")
    if not ok:
        failed += 1
        print(p.stdout[-1500:], p.stderr[-1500:])
sys.exit(1 if failed else 0)
