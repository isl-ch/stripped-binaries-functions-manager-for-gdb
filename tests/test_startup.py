"""Check normal user startup, isolation and metadata in fresh GDB sessions."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--pwndbg", type=Path, help="path to pwndbg's gdbinit.py")
opts = parser.parse_args()


def run(*args):
    p = subprocess.run(args, env=env, cwd=home, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=90)
    if p.returncode or "Python Exception" in p.stdout:
        raise RuntimeError(p.stdout)
    return p.stdout


def session(binary, *commands):
    args = ["gdb", "-q", "-batch", str(BASE / binary)]
    for cmd in commands:
        args.extend(["-ex", cmd])
    out = run(*args)
    assert "[fn] Function editor loaded" in out, out
    if opts.pwndbg:
        assert "pwndbg: loaded" in out, out
    return out


with tempfile.TemporaryDirectory(prefix="gdb-fn-home-") as d:
    home = Path(d)
    env = dict(os.environ, HOME=d, XDG_CONFIG_HOME=str(home / ".config"),
               XDG_DATA_HOME=str(home / ".local/share"), XDG_CACHE_HOME=str(home / ".cache"),
               DEBUGINFOD_URLS="", NO_COLOR="1", GDB_FN_AUTO="1")
    env.pop("GDB_FN_DIR", None)
    config = home / ".gdbinit"
    original = "# Keep this line\n"
    if opts.pwndbg:
        original += "source " + str(opts.pwndbg.resolve()) + "\n"
    config.write_text(original)
    for i in range(2):
        run(sys.executable, str(BASE / "install-gdb-fn.py"))
    assert config.read_text().startswith(original)
    assert config.read_text().count("source ~/.local/share/gdb-fn/fn.py") == 1
    assert (home / ".local/share/gdb-fn/fn.py").read_bytes() == (BASE / "fn.py").read_bytes()
    first = session("test-pie", "fn status")
    assert "[fn] Detected" in first and "Autosave    saved" in first, first
    # Link addresses can vary by compiler and distribution.
    map_dir = home / ".local/share/gdb-fn"
    [first_map] = map_dir.glob("*.json")
    entries = json.loads(first_map.read_text())["functions"]
    choices = [name for name, f in entries.items()
               if f["auto"] and int(f["end"], 16) - int(f["start"], 16) > 1]
    assert len(choices) >= 2, first
    selected, removed = choices[-2:]
    second = session("test-pie", f"fn rename {selected} my_function",
                     "fn note my_function Saved note", "fn last my_function my_function",
                     f"fn delete {removed}", "fn status")
    assert "[fn] Restored" in second and "Autosave    saved" in second, second
    stored = json.loads(first_map.read_text())["functions"]
    assert removed not in stored and selected not in stored
    assert stored["my_function"]["start"] == entries[selected]["start"]
    assert int(stored["my_function"]["end"], 16) < int(entries[selected]["end"], 16)
    third = session("test-pie", "fn list", "info address my_function")
    assert "Saved note" in third and removed not in third and "my_function" in third, third
    fourth = session("test-nopie", "fn list")
    assert "my_function" not in fourth and "[auto]" in fourth, fourth
    assert len(list(map_dir.glob("*.json"))) == 2
    print("PASS user startup and automatic metadata restoration across processes")
