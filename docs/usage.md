# Hands-on walkthrough

[Home](../README.md) · [Setup](setup.md) · [Commands](commands.md) · [Storage](storage.md)

This exercise uses the included [test.c](../test.c). The function `score(5)` adds the triangular number 15 and the sum of squares 55. You will recover the range for `score` in a stripped copy, name it, and confirm that the next GDB session remembers it. You can complete the exercise without running a process under GDB.

## Build a matched pair

After [installing GDB-Fn](setup.md), start in the repository root. These shell commands create a temporary directory for the example and keep the practice maps separate from your regular maps.

```sh
demo=$(mktemp -d)
export GDB_FN_DIR="$demo/maps"
gcc -std=c11 -O0 -fno-omit-frame-pointer -fasynchronous-unwind-tables \
    -fPIE -pie test.c -o "$demo/reference"
strip --strip-all -o "$demo/stripped" "$demo/reference"
nm -S --defined-only "$demo/reference" | grep -w score
gdb -q "$demo/stripped"
```

Keep this shell open for the next session. The last two commands use different files. The reference copy explains which function you are looking at. GDB opens the stripped copy produced from that exact build.

One x86-64 build gave the following `nm` output.

```text
0000000000001186 000000000000002a t score
```

The first two numbers are the ELF virtual address and size in hexadecimal. Here the range starts at `0x1186` and spans `0x2a` bytes. Substitute your own values in the examples below. If you see no corresponding suggestion, go to [Manual boundaries](#manual-boundaries).

## Name the function

At the GDB or pwndbg prompt, run

```gdb
fn status
fn list
fn info @0x1186
```

Look for an entry like `[0x1186, 0x11b0)  0x2a  sub_1186  [auto]`. The suffix of an automatic name is the original ELF virtual address. The displayed range can move after the program loads.

```gdb
fn rename sub_1186 score
fn note score Adds the triangular number and the sum of squares
fn info score
disassemble score
info symbol score+4
p/x &score
fn status
quit
```

The note should appear next to the renamed range. Check that the autosave state is `saved`. Reopen the same file in the same shell.

```sh
gdb -q "$demo/stripped"
```

```gdb
fn info score
fn list triangular
info address score
break score
info breakpoints
```

The note and name should already be available. The filter `triangular` finds the phrase in the note. GDB may place a named breakpoint after the function prologue. For the exact entry instruction use `break *score`. A breakpoint set on an old name can become pending or disabled after a rename. Check `info breakpoints` and recreate it with the new name if necessary.

If your machine permits live debugging, `run` can now stop at the named breakpoint. Use `fn info $pc` and `bt` to inspect the selected location. With pwndbg, `nearpc` also displays the current name and offset. If a function is still unnamed at a stop, `fn rename $pc NAME` works anywhere inside a detected range.

## Manual boundaries

Use these on a fresh map or a range that has no manual definition. For the example above, either of the following commands defines the same function. **Choose one.**

```gdb
fn add score @0x1186 +0x2a
```

```gdb
fn add score @0x1186 @0x11b0
```

Every function occupies **[start, end)**. The start is included and the end is excluded. A second function can begin at the first function's end. Explicit ranges must fit a single executable section and cannot overlap another manual range. Check instruction boundaries before entering a range.

| Input | How GDB-Fn interprets it |
| --- | --- |
| `@0x1186` | An ELF virtual address from the file before relocation. Do not substitute a raw file offset. |
| `0x401173` | A current address as shown by GDB. Non-PIE executables often retain the same address throughout a session. |
| `$pc`, `$pc-7`, `&score` | A GDB expression in the current address space. Register expressions require a stopped process or core. |
| `+0x2a` or `+42` | A size in bytes, accepted in the end position only. |

Use `fn status` to compare section addresses and the current load bias. For a position-independent executable (PIE), the current address is the ELF virtual address plus the load bias. The saved map uses the original ELF virtual address, so you need no adjustment between runs.

If you have named the function already, use `fn bounds score @0x1186 +0x2a` instead of adding it again. To adjust just the end, use `fn end score @0x11b0`. When the last instruction begins at `0x11af`, `fn last score @0x11af` includes that whole instruction. Omitting the address in `fn last score` uses the selected program counter.

## Correct a range without losing work

If a provisional range covers two functions, use `fn split NAME ADDRESS NEW_NAME` at the start of the second function. The first retains its note. To recombine adjacent ranges, use `fn merge NAME NEW_NAME` in ascending address order.

Use `fn undo` and `fn redo` to move through recent edits. These operations also update the saved map. Undo history belongs to the current session. For an editable backup that survives a restart, use [JSON export and import](storage.md#share-your-work).

To go back to your usual map location, quit the practice session and run `unset GDB_FN_DIR` in the same shell.
