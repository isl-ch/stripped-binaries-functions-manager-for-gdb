# GDB-Fn

Name functions in a stripped Linux ELF executable and use them directly in GDB and pwndbg. GDB-Fn detects ranges from compiler unwind records, gives them names such as `sub_1186`, and lets you correct the boundaries. It saves edits automatically and leaves the executable unchanged.

```gdb
fn list
fn rename sub_1186 score
fn note score Adds the triangular number and sum of squares
disassemble score
break score
```

Use a name from your own `fn list` output. If you are stopped inside a detected function, you can use `fn rename $pc score` instead.

## Install

Use Linux, Python 3 and GDB with embedded Python 3 support. Pwndbg is optional. The plugin uses the Python standard library. Run the installer as the user who normally runs GDB.

```sh
git clone https://github.com/isl-ch/stripped-binaries-functions-manager-for-gdb.git gdb-fn
cd gdb-fn
python3 install-gdb-fn.py
gdb -q -batch -ex 'help fn'
```

The installer backs up your existing startup file, adds a line to load GDB-Fn after your current commands, and verifies a fresh GDB process. The last command should list the plugin commands. Restart any GDB sessions already open.

To try it without changing startup settings, run `gdb -q -x ./fn.py ./your_binary` from the repository directory. See the [setup guide](docs/setup.md) for offline installation, pwndbg, updates and removal.

## Try it on two stripped executables

With GCC and Make installed, run the following from the repository root.

```sh
make
./test-pie
./test-nopie
gdb -q ./test-pie
```

Both programs print `score(5) = 70`. In GDB, run `fn list` and choose one of the detected names. For example, you might see the following line.

```text
[0x1186, 0x11b0)   0x2a  sub_1186  [auto]
```

The range contains 42 bytes. Its end, `0x11b0`, is the first excluded byte. The [walkthrough](docs/usage.md) shows how to identify the actual `score` address for your compiler, rename it, and reopen the program to verify persistence.

## Documentation

| Guide | What you can do |
| --- | --- |
| [Setup and troubleshooting](docs/setup.md) | Check Python support, install once, load for one session, update or uninstall. |
| [Hands-on walkthrough](docs/usage.md) | Compare PIE and non-PIE, edit boundaries, use breakpoints and recover an earlier definition. |
| [Command reference](docs/commands.md) | Look up every `fn` command, argument and default. |
| [Storage and internals](docs/storage.md) | Locate maps, share definitions, understand detection limits and run the tests. |

## Compatibility

The plugin manages functions in the **main executable**. It needs a readable local ELF file with ordinary section headers. It can add symbol names and sizes, but cannot reconstruct source lines, local variables or types. Missing unwind metadata may leave some functions for manual definition. A rebuilt executable has a separate map if its contents change.

Tested with GDB 16.3, Python 3.13 and pwndbg on Linux x86-64, including x86-64 PIE and non-PIE builds and a 32-bit x86 sample.
