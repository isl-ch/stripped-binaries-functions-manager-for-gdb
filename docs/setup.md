# Setup and troubleshooting

[Home](../README.md) · [Walkthrough](usage.md) · [Commands](commands.md) · [Storage](storage.md)

## Check your environment

Use the Linux account that normally runs GDB. For SSH or a remote development workspace, install on the machine where the **GDB process** runs. Keep a local copy of the main executable there. The installer runs with ordinary user permissions.

| Component | When you need it |
| --- | --- |
| GDB with embedded Python 3 | Every session. GDB 16.3 is the tested version. |
| Python 3 | Running the installer and integration tests. |
| Git | Cloning the repository. You can also download and extract its ZIP. |
| GCC, Make and GNU binutils | Building the examples and running the development tests. |
| pwndbg | Optional. No changes to its source or virtual environment are needed. |

Run these checks in your shell.

```sh
python3 --version
gdb --version
gdb -nx -q -batch -ex 'python import sys, gdb, fcntl, hashlib, struct; print(sys.version)' \
  -ex 'python print(hasattr(gdb.Objfile, "add_separate_debug_file"))'
```

Expect a Python 3 version and `True`. The Python inside GDB can differ from the one in your shell. If GDB reports an undefined `python` command, install your distribution's Python-enabled GDB build. A separate Python installation alone will not enable that command.

## Choose one loading method

### Automatic startup

From a new checkout, run

```sh
git clone https://github.com/isl-ch/stripped-binaries-functions-manager-for-gdb.git gdb-fn
cd gdb-fn
python3 install-gdb-fn.py
```

If you already have the files, start with the installer command in their directory. The installer contains the plugin source, so you can also copy just `install-gdb-fn.py` to an offline machine. Review it before running. Do not run the installer with sudo.

The installer writes `~/.local/share/gdb-fn/fn.py`. It looks for an existing startup file in this order.

1. `$XDG_CONFIG_HOME/gdb/gdbinit` when the variable is set.
2. `~/.config/gdb/gdbinit`.
3. `~/.gdbinit`, which it creates if none of the files exist.

It backs up existing files it changes in the same directory using a `.before-fn-` suffix and a unique identifier. It appends the following block if the source line is absent.

```gdb
# GDB-Fn (load after pwndbg)
source ~/.local/share/gdb-fn/fn.py
```

It then checks the plugin version and `help fn` in a fresh GDB process. On verification failure it attempts to restore files it changed, leaving concurrent external edits alone. If an older manual source line points elsewhere, remove that older GDB-Fn line before installation. Leave your pwndbg line in place.

### One session

From the project directory, load the plugin explicitly.

```sh
gdb -q -x ./fn.py ./your_binary
```

You can also run `source /absolute/path/to/fn.py` at an existing GDB prompt. To test with all startup files skipped, use `gdb -nx -q -x ./fn.py ./your_binary`. This last form also skips pwndbg if your startup file normally loads it. Using a one-session load still saves maps. Set `GDB_FN_DIR` to a temporary directory if you want isolated data.

### Manual startup with pwndbg

If you manage your startup file yourself, put one source line for the checkout's `fn.py` **after** the line that loads pwndbg. Replace the path below with the actual checkout location.

```gdb
source /absolute/path/to/gdb-fn/fn.py
```

Keep this checkout in place. If you use a separate launcher, confirm which GDB and startup options it uses. A launcher that skips user startup files may need the explicit source command in its own startup configuration.

## Verify

Restart GDB and run these checks from the project directory.

```sh
gdb -q -batch -ex 'help fn'
make
gdb -q -batch ./test-pie -ex 'fn status' -ex 'fn list'
```

The first command works without a binary. The second GDB invocation should show the current map path and detected entries on the sample build. For pwndbg, you can also check both components in one process.

```sh
gdb -q -batch -ex 'python import sys; print("pwndbg" in sys.modules, hasattr(gdb, "_fn_editor"))'
```

`True True` means both loaded. `False True` means GDB-Fn is running in plain GDB.

## Update or remove

For an installer-based setup, run `git pull --ff-only` in the checkout and rerun `python3 install-gdb-fn.py`. For manual loading from the checkout, update the checkout and restart GDB. Sourcing another copy in an already initialized session keeps the registered command.

To uninstall, remove the GDB-Fn source line and its comment from the startup file printed during installation. Keep any pwndbg configuration. You may then remove the installed `fn.py` file. **Keep the JSON files** if you want to retain your annotations. Restart GDB and confirm that `help fn` no longer finds the command.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `Undefined command: "fn"` | Run `gdb --help` and inspect the startup paths near the bottom. Start without `-nx` or `-nh`. Try the explicit one-session command. |
| Plugin loads in GDB but not your launcher | Check for a different GDB executable, home directory, startup file or Python environment. Test `source /absolute/path/to/fn.py` in that launcher. |
| `Load a local ELF` or relocation error | Use `file /absolute/path/to/program` in GDB. The primary symbol file and executable must match. |
| Empty function list | Run `fn status` and `fn detect preview`. Existing symbols, separate debug info or missing unwind records can leave no new ranges. Try the [manual example](usage.md#manual-boundaries). |
| Autosave reports in-memory data | Check that the map directory is writable. Export a copy with `fn save /writable/path/backup.json` before quitting. |
| A name disappears after rebuilding | Different file contents select a different map. Check the full map path in `fn status`. |
| A named breakpoint stops working after a rename | Use `info breakpoints` and set a breakpoint on the new name. |
| Local tracing is unavailable | Metadata inspection, listing and disassembling the example work without starting a process. Use the default tests without `--live`. |
