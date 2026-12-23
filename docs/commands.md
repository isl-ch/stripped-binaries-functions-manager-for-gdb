# Command reference

[Home](../README.md) · [Setup](setup.md) · [Walkthrough](usage.md) · [Storage](storage.md)

Run these commands at the GDB or pwndbg prompt. Use `fn help` for a compact list. Press Tab to complete command names, saved names, or filenames. Brackets in the syntax mark optional arguments. Enclose expressions containing spaces in quotes.

## Find functions

| Command | Effect |
| --- | --- |
| `fn`, `fn help`, `help fn` | Print the built-in command guide. |
| `fn detect preview` | List new, unclaimed ranges without changing the current map. |
| `fn detect` | Add those ranges in one undoable edit. Run it again to restore removed suggestions. |
| `fn clear-auto` | Remove untouched suggestions and retain functions you have edited. |
| `fn info [NAME or ADDR]` | Show a definition by name or by an address inside it. An address lookup also reports the offset. |
| `fn list [FILTER]` | List by address. The optional case-insensitive substring matches names and notes. |

## Edit functions

| Command | Effect |
| --- | --- |
| `fn add NAME [START [END]]` | Define a function. Default start is `$pc`. Omit END to adopt a detected entry or start with one instruction. |
| `fn bounds NAME START END` | Move both boundaries in one edit. |
| `fn start NAME [ADDR]` | Move the start, preserving the existing end. |
| `fn end NAME [END]` | Set the first excluded address. Each END can also be a size such as `+0x24`. |
| `fn last NAME [ADDR]` | Decode the instruction at ADDR and include it through its last byte. |
| `fn rename OLD NEW` | Rename by name or address, including `$pc`. Use a distinct ASCII C identifier. |
| `fn split NAME ADDR NEW` | Split at ADDR. The first part keeps NAME and its note. |
| `fn merge NAME NEXT` | Combine two adjacent ranges in this order, preserving both notes. |
| `fn note NAME [TEXT]` | Add a single-line note, or omit TEXT to clear it. |
| `fn delete NAME` | Remove a definition. |
| `fn undo`, `fn redo` | Navigate up to 100 edits in the current session. |

Manual names must be unique ASCII C identifiers of at most 255 characters. Notes can contain up to 2,048 printable characters on a single line. A successful rename, note, resize, split or merge makes an automatic suggestion manual. Explicit ranges supersede overlapping, untouched suggestions. Overlaps with manual ranges are rejected. Use `fn undo` immediately if an edit displaced an intended definition.

## Save and restore

| Command | Effect |
| --- | --- |
| `fn status` | Show the executable, map path, load bias, function counts, autosave state and executable sections. |
| `fn reload` | Read changes another GDB process saved for this executable. |
| `fn save FILE`, `fn load FILE` | Save a new JSON copy or replace the map with one for the same executable. Loading is undoable. |
| `fn export FILE` | Write a separate ELF companion with sized function symbols. |

Omitted addresses for `start`, `end`, `last`, and `info` default to `$pc`. Notes are visible in the plugin's listing and JSON. The exported symbol file contains names and ranges.
