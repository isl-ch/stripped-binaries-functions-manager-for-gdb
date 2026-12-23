#!/usr/bin/env python3
"""End-to-end smoke tests using a freshly compiled, stripped local example."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PLUGIN = HERE.parent / "fn.py"


def run(*args, cwd, env=None):
    p = subprocess.run(args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=60)
    if p.returncode or "Python Exception" in p.stdout or "Traceback (" in p.stdout:
        raise AssertionError("Command failed: %r\n%s" % (args, p.stdout))
    return p.stdout


def check(build, flags, opts, root):
    wd = root / build
    wd.mkdir()
    env = dict(os.environ, GDB_FN_DIR=str(root / "maps"), GDB_FN_AUTO="1", DEBUGINFOD_URLS="",
               LC_ALL="C.UTF-8", NO_COLOR="1")
    program = "stripped example"
    run("gcc", "-O0", "-fno-omit-frame-pointer", *flags, str(HERE / "example.c"),
        "-o", "original", cwd=wd)
    sizes = {}
    for line in run("nm", "-S", "original", cwd=wd).splitlines():
        fields = line.split()
        if len(fields) == 4 and fields[-1] in ("triple", "plus_one", "main"):
            sizes[fields[-1]] = tuple(int(x, 16) for x in fields[:2])
    run("strip", "--strip-all", "-o", program, "original", cwd=wd)
    before = (wd / program).read_bytes()
    a, size = sizes["triple"]
    b, other = sizes["plus_one"]
    c, main_size = sizes["main"]
    stop = a + size
    gdb_args = ["gdb", "-q", "-batch", "-nx"]
    if opts.pwndbg:
        gdb_args += ["-ex", "source " + str(opts.pwndbg.resolve())]

    def session(commands, startup=True):
        (wd / "commands.gdb").write_text("set pagination off\nset confirm off\n" +
                                         commands + "\necho TEST_OK\\n\n")
        load = ["-ex", 'file "' + program + '"']
        plugin = ["-x", str(PLUGIN)]
        output = run(*gdb_args, *(plugin + load if startup else load + plugin),
                     "-x", "commands.gdb", cwd=wd, env=env)
        assert "TEST_OK" in output, output
        return output

    # Before any manual edits, compare the generated symbols with the
    # original linker symbols. Keep both GDB startup orders under test.
    commands = ["fn list", "fn save initial.json", "fn export initial.debug"]
    for original, (value, nbytes) in sizes.items():
        auto = "sub_%x" % value
        commands.append(f"python assert int(gdb.parse_and_eval('&{auto}')) == {value}")
        commands.append(f"python assert '{auto}' in gdb.execute('info symbol {value+nbytes-1}', to_string=True)")
        commands.append(f"python assert '{auto}' not in gdb.execute('info symbol {value+nbytes}', to_string=True)")
        if opts.pwndbg:
            commands += ["python import pwndbg.aglib.symbol as ps",
                         f"python assert ps.resolve_addr({value}) == '{auto}'",
                         f"python assert ps.lookup_symbol_addr('{auto}') == {value}"]
    result = session("\n".join(commands))
    assert "[auto]" in result, result
    saved_map = json.loads((wd / "initial.json").read_text())
    stored_path = root / "maps" / (saved_map["sha256"] + ".json")
    assert json.loads(stored_path.read_text()) == saved_map
    initial = saved_map["functions"]
    exported = run("readelf", "-Ws", "initial.debug", cwd=wd)
    for value, size_bytes in sizes.values():
        name = "sub_%x" % value
        row = initial[name]
        assert row["auto"] and int(row["start"], 16) == value
        assert int(row["end"], 16) == value + size_bytes
        fields = next(r.split() for r in exported.splitlines() if r.endswith(" " + name))
        assert int(fields[1], 16) == value and int(fields[2]) == size_bytes

    pwndbg_lookup = ""
    if opts.pwndbg:
        pwndbg_lookup = f"""
python import pwndbg.aglib.symbol as ps
python assert ps.resolve_addr({a}) == 'triple'
python assert ps.lookup_symbol_addr('triple') == {a}
python assert ps.resolve_function_boundaries({a}) == ({a}, {stop})
fn end triple +1
python assert ps.resolve_function_boundaries({a}) == ({a}, {a + 1})
fn undo
fn rename triple changed
python assert ps.resolve_addr({a}) == 'changed'
fn undo
"""
    session(f"""
python
def expect_error(command, message):
    try:
        gdb.execute(command, to_string=True)
    except gdb.error as e:
        assert message.lower() in str(e).lower(), str(e)
    else:
        raise AssertionError(command)

def disasm(name):
    import re
    rows = gdb.execute("disassemble " + name, to_string=True)
    return [int(x, 16) for x in re.findall(r"^\\s*(0x[0-9a-fA-F]+)\\s+<", rows, re.M)]
end
python expect_error('info address triple', 'no symbol')
python assert disasm('sub_{a:x}')[0] == {a} and disasm('sub_{a:x}')[-1] == {stop-1}
python assert "Autosave    saved" in gdb.execute("fn status",to_string=True)
fn clear-auto
python expect_error('info address sub_{a:x}', 'no symbol')
fn detect preview
python expect_error('info address sub_{a:x}', 'no symbol')
fn undo
fn rename @{a+1:#x} annotated
fn note annotated preserved
fn clear-auto
python assert 'preserved' in gdb.execute('fn info annotated',to_string=True)
python expect_error('info address sub_{b:x}', 'no symbol')
fn detect
python assert int(gdb.parse_and_eval('&sub_{b:x}')) == {b}
python expect_error('info address sub_{a:x}', 'no symbol')
fn delete annotated
fn detect
python assert int(gdb.parse_and_eval('&sub_{a:x}')) == {a}
fn detect
fn add draft @{a:#x}
python assert disasm('draft')[-1] == {stop-1}
fn last draft @{stop - 1:#x}
fn rename draft triple
python assert int(gdb.parse_and_eval('&triple')) == {a}
python assert 'triple' in gdb.execute('info functions triple',to_string=True)
python assert 'draft' not in gdb.execute('info functions draft',to_string=True).splitlines()[1:]
python assert disasm('triple')[0] == {a} and disasm('triple')[-1] == {stop - 1}
python assert 'triple' not in gdb.execute('info symbol {stop:#x}',to_string=True)
python assert 'fn rename triple' in gdb.execute('complete fn rename tri',to_string=True)
fn split triple {stop - 1:#x} tail
python assert int(gdb.parse_and_eval('&tail')) == {stop - 1}
fn merge triple tail
fn start triple {a+1:#x}
python assert int(gdb.parse_and_eval('&triple')) == {a+1}
fn bounds triple {a:#x} +{size}
fn end triple +1
python assert disasm('triple') == [{a}]
fn undo
fn redo
fn end triple {stop:#x}
fn note triple Multiplication by three
python expect_error('fn add overlap {a:#x} +2','overlap')
python expect_error('fn add triple {a:#x} +2','already')
python expect_error('fn end triple {a:#x}','greater')
python expect_error('fn add outside 0 +2','executable section')
python expect_error('fn rename triple bad-name','identifier')
{pwndbg_lookup}
break triple
fn add plus_one {b:#x} +{other}
fn add main {c:#x} +{main_size}
python assert gdb.breakpoints()[-1].enabled and not gdb.breakpoints()[-1].pending
fn save functions.json
fn export functions.debug
python expect_error('fn save functions.json','exists')
fn delete plus_one
fn load functions.json
python assert int(gdb.parse_and_eval('&plus_one')) == {b}
python assert 'three' in gdb.execute('fn list Multiplication',to_string=True)
""", startup=False)
    assert "[fn] Restored" in session("fn status")
    mapping = json.loads((wd / "functions.json").read_text())
    assert mapping["functions"]["triple"]["end"] == hex(stop)
    report = run("readelf", "-Ws", "functions.debug", cwd=wd)
    for name, (addr, nbytes) in sizes.items():
        line = next(row for row in report.splitlines() if row.endswith(" " + name))
        fields = line.split()
        assert int(fields[1], 16) == addr and int(fields[2]) == nbytes
        assert fields[3:5] == ["FUNC", "GLOBAL"]
    result = session(f"""
python assert int(gdb.parse_and_eval('&triple')) == {a}
fn info triple+1
fn list
break *triple
fn rename triple renamed
fn undo
info breakpoints
""")
    assert "triple+0x1" in result and "Multiplication by three" in result, result
    assert "refer to a removed name" in result, result
    # A manual override must remain authoritative on the next open.
    result = session("fn detect\nfn list")
    assert "sub_%x " % a not in result and "Multiplication by three" in result
    assert before == (wd / program).read_bytes()
    if build == "pie":
        run("objcopy", "--remove-section=.eh_frame", "--remove-section=.eh_frame_hdr",
            "--remove-section=.debug_frame", program, "no-frames", cwd=wd)
        result = session(f"""
file no-frames
fn detect
python assert '[auto]' not in gdb.execute('fn list', to_string=True)
fn add manual {a:#x} +{size}
python assert int(gdb.parse_and_eval('&manual')) == {a}
file original
python assert int(gdb.parse_and_eval('&triple')) == {a}
python assert 'sub_{a:x}' not in gdb.execute('fn list', to_string=True)
""")
        assert "No additional" in result, result
    if opts.live and build != "elf32":
        result = session("""
break *triple
run
python assert int(gdb.parse_and_eval('$pc')) == int(gdb.parse_and_eval('&triple'))
fn info
frame 1
fn rename plus_one caller
python assert gdb.selected_frame().name() == 'caller'
bt
continue
""")
        assert "in caller" in result and "exited normally" in result, result
    print("PASS", build, "with pwndbg" if opts.pwndbg else "with plain GDB")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pwndbg", type=Path, metavar="GDBINIT.PY",
                        help="load pwndbg explicitly and check its Python symbol API")
    parser.add_argument("--live", action="store_true",
                        help="also run the sample in GDB (requires local tracing permission)")
    parser.add_argument("--elf32", action="store_true", help="also build a 32-bit x86 sample")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="test-gdb-fn-") as tmp:
        check("nonpie", ["-no-pie", "-fno-pie"], options, Path(tmp))
        check("pie", ["-pie", "-fPIE"], options, Path(tmp))
        if options.elf32:
            check("elf32", ["-m32", "-nostdlib", "-no-pie", "-fno-pie", "-Wl,-e,main"],
                  options, Path(tmp))
