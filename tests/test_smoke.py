import subprocess
import sys


def test_import():
    import trevorspray.cli  # noqa: F401


def test_cli_help():
    out = subprocess.run([sys.executable, "-m", "trevorspray.cli", "--help"], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "usage" in out.stdout.lower()
