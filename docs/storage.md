# Storage, detection and tests

[Home](../README.md) · [Setup](setup.md) · [Walkthrough](usage.md) · [Commands](commands.md)

## Where your work goes

Run `fn status` with an executable open. The `Map` row gives the actual JSON path. The `Autosave` row shows whether the current state is on disk. Newly detected functions and each successful edit are saved automatically. Names, start and end addresses, single-line notes, and the automatic or manual status survive a restart. Breakpoints and the undo stack are outside the map.

The plugin chooses the first applicable location when opening an executable.

| Priority | Directory |
| --- | --- |
| 1 | `$GDB_FN_DIR`, if you set a custom map directory |
| 2 | `$XDG_DATA_HOME/gdb-fn`, when XDG data storage is configured |
| 3 | `~/.local/share/gdb-fn` |

The filename is the SHA-256 digest of the executable followed by `.json`. Byte-identical copies share a map even if you rename or move the binary. Changing its contents selects a separate map. In particular, a PIE build and a non-PIE build have different maps. The importer checks the digest before applying definitions.

To keep work on one project separate, set the directory in your shell before starting GDB.

```sh
GDB_FN_DIR="$HOME/.local/share/my-project-maps" gdb -q ./test-pie
```

Keep the same directory for later sessions. The plugin stages new JSON in the same directory and replaces the prior version atomically. If a second GDB process changed the map, a stale writer is refused. Run `fn reload`, inspect `fn list`, then repeat the intended edit. If you want a copy of your current state before reloading, use `fn save` with a new filename.

## Share your work

| Command | Result |
| --- | --- |
| `fn save review.json` | An editable snapshot of names, ranges, notes and automatic status. |
| `fn load review.json` | Replaces the current definitions for the matching executable. Undo with `fn undo` in the same session. |
| `fn export review.debug` | A symbol-only ELF file containing names and sizes for use in GDB. Notes remain in JSON. |

Both output commands require an unused filename. Relative paths are resolved against GDB's current working directory. Run `pwd` at the GDB prompt to see it. Review notes and names before sharing a map.

To use a symbol export without installing GDB-Fn, open the matching executable in a fresh GDB session with `gdb -nx -q ./test-pie`. Supply the actual path to the exported companion in the following command.

```gdb
python gdb.lookup_objfile(gdb.current_progspace().filename).add_separate_debug_file("/absolute/path/to/review.debug")
info functions
```

## How detection works

1. The plugin reads ELF section headers and available symbol tables from the local executable.
2. It extracts ranges from supported frame description entries in uncompressed `.eh_frame` and `.debug_frame` sections. The reader skips unsupported encodings and does not evaluate unwind instructions.
3. It ignores conflicting ranges, known symbol ranges, PLT stubs, and entries outside executable sections. It also defers to separate debug information already attached to the main object.
4. It assigns each remaining unclaimed range a name such as `sub_1186`. The hexadecimal suffix remains stable across load addresses.
5. It builds a temporary ELF companion containing sized `STT_FUNC` symbols and attaches it to GDB's main object. GDB can use the names for disassembly, symbol lookup, breakpoints and stack frames. The companion holds no copy of the target's code or data.

Set `GDB_FN_AUTO=0` before starting GDB to skip automatic scanning. Saved definitions still load. Run `fn detect preview` to see additional candidates, then `fn detect` to accept them. An empty preview can mean that all supported ranges are already covered.

## Limits

- A compiler may omit unwind records or split an optimized function into separate pieces. Startup routines can also have unwind records. Treat each automatic boundary as a suggestion.
- The main ELF executable needs ordinary section headers and a readable local file. The editor does not manage loaded libraries or raw binary blobs.
- Symbols supply names and sizes. Source code, types, original local variables and line numbers are unavailable unless you have separate debug information. Backtraces depend on GDB's stack unwinder.
- Changing an existing symbol layout refreshes GDB's primary symbol table. Recheck named breakpoints, watch expressions and manually loaded debug files afterward. The plugin leaves your breakpoint conditions and command lists alone.

## Run the test suite

Use Linux x86-64 with Python 3, GDB with Python, GCC, Make and GNU binutils. Run these from the repository root.

```sh
make test
make test PWNDBG="$HOME/pwndbg/gdbinit.py"
```

The second command assumes a pwndbg checkout under your home directory. Adjust it to the actual path. The Makefile builds and runs both stripped demos, then exercises the plugin in fresh GDB processes.

| Check | Command |
| --- | --- |
| Compare names and sizes against unstripped reference builds | `python3 tests/test_fn.py` |
| Add a 32-bit x86 build on a compatible toolchain | `python3 tests/test_fn.py --elf32` |
| Test installation twice and open the examples in independent sessions | `make && python3 tests/test_startup.py` |
| Exercise a live breakpoint and backtrace on a host that permits local tracing | `python3 tests/test_fn.py --live` |

Startup checks use a temporary home directory. Tests also check symbol export, manual overrides, notes, overlap errors, undo and the missing-metadata case. Run `make clean` to remove the two generated demo binaries.
