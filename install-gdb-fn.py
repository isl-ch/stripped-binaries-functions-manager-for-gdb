#!/usr/bin/env python3
"""Install GDB-Fn for your user account, then check normal GDB startup.

Run once with Python 3 as the user who runs GDB. The plain-text plugin is
included below. No network access or extra Python packages are required.
"""

from pathlib import Path
import os
import shutil
import subprocess
import tempfile


def write_file(path, data, mode):
    """Publish a complete file, preserving the existing permission bits."""
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            f.write(data)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if tmp is not None and tmp.exists():
            tmp.unlink()


def main():
    home = Path.home()
    if not shutil.which("gdb"):
        raise SystemExit("GDB is missing from PATH.")
    if os.getenv("SUDO_USER") and os.geteuid() == 0:
        raise SystemExit("Run without sudo to update your own GDB settings.")
    xdg = Path(os.getenv("XDG_CONFIG_HOME") or home / ".config")
    targets = [xdg / "gdb/gdbinit", home / ".config/gdb/gdbinit", home / ".gdbinit"]
    init = next((p for p in targets if p.is_file()), home / ".gdbinit").resolve()
    plugin = home / ".local/share/gdb-fn/fn.py"
    if plugin.is_symlink():
        raise SystemExit("Refusing to replace a symlink at " + str(plugin))
    plugin.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    line = b"source ~/.local/share/gdb-fn/fn.py"
    marker = b"# GDB-Fn (load after pwndbg)"
    config = init.read_bytes() if init.exists() else b""
    proposed = config
    if line not in (s.strip() for s in config.splitlines()):
        if proposed and not proposed.endswith(b"\n"):
            proposed += b"\n"
        proposed += marker + b"\n" + line + b"\n"

    # Keep the existing startup commands intact and back up changed files.
    changed = []
    try:
        for path, content in ((plugin, PLUGIN.encode("utf-8")), (init, proposed)):
            old = path.read_bytes() if path.exists() else None
            if old == content:
                continue
            if path == plugin and old is not None and b"gdb._fn_editor" not in old:
                raise RuntimeError("A different file already exists at " + str(path))
            mode = path.stat().st_mode & 0o777 if old is not None else 0o600
            if old is not None:
                with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".before-fn-",
                                                 delete=False) as backup:
                    backup.write(old)
                    print("Backup saved to", backup.name)
            if (path.read_bytes() if path.exists() else None) != old:
                raise RuntimeError("File changed during installation: " + str(path))
            write_file(path, content, mode)
            changed.append((path, old, mode, content))

        # Test a normal startup in an empty directory, without -x or -iex.
        check = ("python import gdb, sys; "
                 "assert getattr(getattr(gdb, '_fn_editor', None), 'release', '') == '1.2'; "
                 "print('FN_STARTUP_OK', 'pwndbg' in sys.modules)")
        with tempfile.TemporaryDirectory() as cwd:
            p = subprocess.run(["gdb", "-q", "-batch", "-ex", check, "-ex", "help fn"],
                               cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace", timeout=60)
        if p.returncode or "FN_STARTUP_OK" not in p.stdout or "fn detect" not in p.stdout:
            raise RuntimeError("GDB startup failed.\n" + p.stdout)
    except BaseException:
        for path, old, mode, installed in reversed(changed):
            if not path.exists() or path.read_bytes() != installed:
                print("File changed externally. Leaving it untouched:", path)
            elif old is None:
                path.unlink()
            else:
                write_file(path, old, mode)
        raise
    print("Verified automatic loading of GDB-Fn 1.2 using", init)
    print("pwndbg loaded:", "FN_STARTUP_OK True" in p.stdout)
    print("Start a new GDB session and type 'fn status' with an executable open.")


PLUGIN = r'''"""GDB-Fn: automatic and user-defined function symbols for stripped ELF executables.

Source this file in Python-enabled GDB, then type 'fn help'.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import struct
import sys
import tempfile
from collections import namedtuple
from pathlib import Path

import gdb


_FN_RELEASE = "1.2"
_Function = namedtuple("_Function", "start end note auto", defaults=["", False])
_Section = namedtuple("_Section", "name flags addr size align")
_FAIL = gdb.GdbError


class _FrameReader:
    """Bounded reader for the CIE/FDE headers in an ELF unwind section.

    Only the range fields are used. Never evaluate unwind instructions,
    dereference pointers, or invoke code from the target.
    """

    def __init__(self, data, byteorder, word):
        self.data, self.order, self.word = data, byteorder, word
        self.pos, self.limit = 0, len(data)

    def number(self, size, signed=False):
        start = self.pos
        self.pos += size
        if self.pos > self.limit:
            raise ValueError("short unwind record")
        return int.from_bytes(self.data[start:self.pos], self.order, signed=signed)

    def leb(self, signed=False):
        value = 0
        for shift in range(0, 70, 7):
            byte = self.number(1)
            value |= (byte & 0x7f) << shift
            if not byte & 0x80:
                if signed and byte & 0x40:
                    value -= 1 << (shift + 7)
                return value
        raise ValueError("invalid LEB128")

    def encoded(self, fmt):
        # DW_EH_PE lower nibble specifies the integer representation.
        if fmt in (1, 9):
            return self.leb(fmt == 9)
        widths = (self.word, 0, 2, 4, 8)
        kind = fmt & 7
        if kind >= len(widths):
            raise ValueError("unsupported pointer encoding")
        return self.number(widths[kind], bool(fmt & 8))

    def cie(self):
        version = self.number(1)
        if version not in (1, 3, 4):
            raise ValueError("unsupported CIE version")
        end = self.data.find(b"\0", self.pos, min(self.pos + 64, self.limit))
        if end < 0:
            raise ValueError("bad CIE augmentation")
        aug = self.data[self.pos:end]
        self.pos = end + 1
        if version == 4 and (self.number(1) != self.word or self.number(1) != 0):
            raise ValueError("unsupported CIE address format")
        if aug and not aug.startswith(b"z"):
            raise ValueError("unsupported CIE augmentation")
        self.leb()  # code alignment
        self.leb(True)  # data alignment
        if version == 1:
            self.number(1)
        else:
            self.leb()
        if not aug:
            return 0
        length = self.leb()
        if self.pos + length > self.limit:
            raise ValueError("short augmentation")
        self.limit = self.pos + length
        encoding = 0
        for tag in aug[1:]:
            if tag == ord("R"):
                encoding = self.number(1)
            elif tag == ord("L"):
                self.number(1)
            elif tag == ord("P"):
                # Skip the encoded personality pointer without following it.
                form = self.number(1)
                if form & 0x70 == 0x50 or form == 0xff:
                    raise ValueError("unsupported personality format")
                self.encoded(form & 15)
            elif tag not in b"SB":
                raise ValueError("unknown augmentation")
        return encoding

    def ranges(self, address, eh_frame):
        cies = {}
        offset = 0
        while offset + 4 <= len(self.data):
            start = self.pos = offset
            self.limit = len(self.data)
            length = self.number(4)
            if length == 0:
                break
            width = 4
            if length == 0xffffffff:
                if self.pos + 8 > self.limit:
                    break
                length, width = self.number(8), 8
            offset = self.pos + length
            if offset > self.limit or length < width:
                break
            self.limit = offset
            try:
                field = self.pos
                ref = self.number(width)
                if ref == (0 if eh_frame else (1 << (8 * width)) - 1):
                    cies[start] = self.cie()
                    continue
                encoding = cies.get(field - ref if eh_frame else ref)
                if encoding is None or (encoding & 0xf0) not in (0, 0x10):
                    continue
                base = address + self.pos if encoding & 0x10 else 0
                pc = base + self.encoded(encoding & 15)
                size = self.encoded(encoding & 15)
                if pc >= 0 and size > 0:
                    yield pc, pc + size
            except ValueError:
                # The declared record size still gives us the next boundary.
                continue


class _Elf:
    """Read section layout, then build a separate symbol-only ELF in memory."""

    def __init__(self, path):
        self.path = path
        with path.open("rb") as src:
            self.stat = os.fstat(src.fileno())

            def read(offset, size):
                if offset + size > self.stat.st_size:
                    raise _FAIL("Truncated ELF section table.")
                src.seek(offset)
                data = src.read(size)
                if len(data) != size:
                    raise _FAIL("Short read from ELF file.")
                return data

            ident = read(0, 16)
            if (ident[:4] != b"\x7fELF" or ident[4] not in (1, 2)
                    or ident[5] not in (1, 2)):
                raise _FAIL("Expected a 32- or 64-bit ELF executable.")
            order = "<" if ident[5] == 1 else ">"
            self.wide = ident[4] == 2
            self.word = 8 if self.wide else 4
            self.ehdr = struct.Struct(order + ("16sHHIQQQIHHHHHH" if self.wide
                                              else "16sHHIIIIIHHHHHH"))
            self.shdr = struct.Struct(order + ("IIQQQQIIQQ" if self.wide else "IIIIIIIIII"))
            self.sym = struct.Struct(order + ("IBBHQQ" if self.wide else "IIIBBH"))
            self.header = self.ehdr.unpack(read(0, self.ehdr.size))
            _, kind, machine, _, _, _, shoff, _, _, _, _, stride, count, names = self.header
            if kind not in (2, 3) or not machine:
                raise _FAIL("Expected ET_EXEC or ET_DYN.")
            if (not shoff or stride != self.shdr.size or not 0 < names < count
                    or count >= 0xff00 - 3):
                raise _FAIL("Expected ordinary ELF section headers and a section name table.")
            headers = list(self.shdr.iter_unpack(read(shoff, count * stride)))
            if headers[names][5] > 16 * 1024 * 1024:
                raise _FAIL("ELF section names table is too large.")
            strings = read(*headers[names][4:6])
            self.sections = []
            self.frames = []
            self.headers = headers
            self.byteorder = "little" if ident[5] == 1 else "big"
            self._candidates = None
            for h in headers:
                index, kind, flags, addr, _, size, _, _, align, _ = h
                if kind != 8 and not flags & 0x800:  # skip NOBITS and SHF_COMPRESSED
                    label = strings[index:index + 13].split(b"\0", 1)[0]
                    if label in (b".eh_frame", b".debug_frame"):
                        self.frames.append((label, h))
                if not flags & 2:  # SHF_ALLOC
                    continue
                end = strings.find(b"\0", index)
                if end <= index:
                    raise _FAIL("Invalid ELF section name.")
                self.sections.append(_Section(strings[index:end], flags, addr, size, align))
            self.code = [(i, s) for i, s in enumerate(self.sections, 1) if s.flags & 4 and s.size]
            if not self.code:
                raise _FAIL("No executable sections found.")
            src.seek(0)
            digest = hashlib.sha256()
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                digest.update(chunk)
            self.digest = digest.hexdigest()

    def candidates(self):
        """Return non-overlapping unwind ranges without an existing ELF name."""
        if self._candidates is not None:
            return self._candidates
        if not self.frames:
            self._candidates = {}
            return self._candidates
        native = []
        reserved = set()
        ranges = set()
        with self.path.open("rb") as src:
            remaining = 128 * 1024 * 1024

            def section_bytes(h):
                nonlocal remaining
                off, size = h[4:6]
                if off + size > self.stat.st_size or size > remaining:
                    raise ValueError("invalid or oversized ELF metadata")
                remaining -= size
                src.seek(off)
                blob = src.read(size)
                if len(blob) != size:
                    raise ValueError("truncated ELF metadata")
                return blob

            for header in self.headers:
                if header[1] not in (2, 11):  # SHT_SYMTAB or SHT_DYNSYM
                    continue
                link = header[6]
                if (header[9] != self.sym.size or link >= len(self.headers)
                        or self.headers[link][1] != 3):
                    raise ValueError("invalid ELF symbol table")
                strings = section_bytes(self.headers[link])
                for row in self.sym.iter_unpack(section_bytes(header)):
                    if self.wide:
                        index, info, _, section, addr, size = row
                    else:
                        index, addr, size, info, _, section = row
                    if not index or not section or section >= len(self.headers):
                        continue
                    if strings.startswith(b"sub_", index):
                        end = strings.find(b"\0", index, index + 256)
                        if end > index:
                            reserved.add(strings[index:end].decode("ascii", "replace"))
                    if self.headers[section][2] & 4 and (info & 15) in (0, 2, 10):
                        native.append((addr, addr + max(size, 1)))
            for name, h in self.frames:
                reader = _FrameReader(section_bytes(h), self.byteorder, self.word)
                for start, end in reader.ranges(h[3], name == b".eh_frame"):
                    if any(s.addr <= start < end <= s.addr + s.size and
                           not s.name.startswith((b".plt", b".iplt"))
                           for _, s in self.code):
                        ranges.add((start, end))

        # Keep existing symbol ranges intact. Skip conflicting frame records
        # instead of truncating a function or guessing between two end points.
        result = {}
        native.sort()
        ordered = sorted(ranges)
        index = 0
        previous_end = -1
        for i, (start, end) in enumerate(ordered):
            conflict = previous_end > start or (
                i + 1 < len(ordered) and ordered[i + 1][0] < end)
            previous_end = max(previous_end, end)
            while index < len(native) and native[index][1] <= start:
                index += 1
            if conflict or (index < len(native) and native[index][0] < end):
                continue
            name = "sub_%x" % start
            if name not in reserved:
                result[name] = _Function(start, end, auto=True)
        self._candidates = result
        return result

    def section(self, start, end):
        if start >= end:
            raise _FAIL("End must be greater than start (end is exclusive).")
        for index, s in self.code:
            if s.addr <= start < end <= s.addr + s.size:
                return index
        raise _FAIL("Range [%#x, %#x) must fit one executable section. "
                    "Use 'fn status' to check addresses." % (start, end))

    def bias(self):
        # Use GDB's relocated executable sections, including in a core-file session.
        # No /proc dependency and no assumption that .text begins at the entry point.
        text = gdb.execute("maintenance info sections CODE", to_string=True)
        for line in text.splitlines():
            m = re.search(r"(0x[0-9a-fA-F]+)\s*->\s*(0x[0-9a-fA-F]+).*?:\s*(\S+)", line)
            if m:
                start, end = int(m[1], 16), int(m[2], 16)
                for _, s in self.code:
                    if s.name == m[3].encode() and s.size == end - start:
                        return start - s.addr
        raise _FAIL("Cannot determine relocation. Load the matching executable with 'file'.")

    def symbols(self, functions):
        # Preserve the names and addresses of every allocated section so GDB
        # can relocate the companion together with its owning objfile. No code
        # or data from the target is embedded in the companion.
        out = bytearray(self.ehdr.size)
        shnames, names = bytearray(b"\0"), bytearray(b"\0")
        symbols = bytearray(self.sym.size)  # STN_UNDEF
        sections = [bytes(self.shdr.size)]

        def add_section(name, kind, flags, addr, size, align, link=0, info=0, entsize=0):
            off = len(shnames)
            shnames.extend(name + b"\0")
            sections.append(self.shdr.pack(off, kind, flags, addr, len(out), size,
                                           link, info, align, entsize))

        for s in self.sections:
            # SHT_NOBITS, retaining WRITE / ALLOC / EXECINSTR / TLS only.
            add_section(s.name, 8, s.flags & 0x407, s.addr, s.size, s.align)
        for name, fn in _ordered(functions):
            idx = self.section(fn.start, fn.end)
            value, size = fn.start, fn.end - fn.start
            attrs = (0x12, 0, idx)  # STB_GLOBAL | STT_FUNC, STV_DEFAULT
            fields = (*attrs, value, size) if self.wide else (value, size, *attrs)
            symbols.extend(self.sym.pack(len(names), *fields))
            names.extend(name.encode("ascii") + b"\0")
        add_section(b".symtab", 2, 0, 0, len(symbols), self.word,
                    len(sections) + 1, 1, self.sym.size)
        out.extend(symbols)
        add_section(b".strtab", 3, 0, 0, len(names), 1)
        out.extend(names)
        add_section(b".shstrtab", 3, 0, 0, len(shnames) + len(b".shstrtab\0"), 1)
        out.extend(shnames)
        out.extend(bytes(-len(out) % self.word))
        h = self.header
        self.ehdr.pack_into(out, 0, *h[:5], 0, len(out), h[7], self.ehdr.size,
                            0, 0, self.shdr.size, len(sections), len(sections) - 1)
        return out + b"".join(sections)


def _primary():
    space = gdb.current_progspace()
    if hasattr(space, "symbol_file"):
        return space.symbol_file
    if space.filename:
        path = os.path.realpath(space.filename)
        return next((o for o in space.objfiles()
                     if not o.owner and o.filename == path), None)


def _data_dir():
    home = Path(os.getenv("XDG_DATA_HOME") or "~/.local/share")
    return Path(os.getenv("GDB_FN_DIR") or home / "gdb-fn").expanduser().absolute()


def _ordered(items):
    return sorted(items.items(), key=lambda pair: pair[1].start)


def _invalidate_pwndbg():
    # Some versions cache function ranges until the inferior exits, even when
    # objfile events have already refreshed their address-to-name cache.
    mod = sys.modules.get("pwndbg.aglib.symbol")
    if mod:
        ranges = getattr(mod, "set_existing_ranges", None)
        if isinstance(ranges, list):
            ranges.clear()
        cache = getattr(getattr(mod, "resolve_addr", None), "cache", None)
        if callable(getattr(cache, "clear", None)):
            cache.clear()


@contextlib.contextmanager
def _preserve_frame():
    # A symbol-file refresh can select frame zero and invalidate Frame objects.
    # Retain only numeric properties, and reselect only a matching frame.
    try:
        selected = gdb.selected_frame()
        level, pc = selected.level(), selected.pc()
    except (gdb.error, AttributeError):
        level = 0
    try:
        yield
    finally:
        if level:
            try:
                frame = gdb.newest_frame()
                while frame and frame.level() < level:
                    frame = frame.older()
                if frame and frame.level() == level and frame.pc() == pc:
                    frame.select()
            except gdb.error:
                pass


def _affected_breakpoints(removed):
    # Breakpoint.location is read-only. Recreating user breakpoints would
    # discard their identities, hits, and possibly user-defined behavior.
    if not removed:
        return []
    affected = []
    for bp in gdb.breakpoints() or ():
        if bp.is_valid() and bp.visible:
            words = re.findall(r"[A-Za-z_]\w*", bp.location or "")
            if removed.intersection(words):
                affected.append(str(bp.number))
    return affected


class _Map:
    """One executable's persistent map. Addresses on disk are ELF VAs."""

    def __init__(self, obj):
        path = Path(obj.filename)
        if any(char in str(path) for char in "\r\n"):
            raise _FAIL("Unsupported newline in executable path.")
        executable = getattr(gdb.current_progspace(), "executable_filename", None)
        if executable and os.path.realpath(executable) != str(path):
            raise _FAIL("Load the same file for executable and primary symbols first.")
        self.elf = _Elf(path)
        self.file = _data_dir() / (self.elf.digest + ".json")
        self.obj = obj
        self.companion = None
        self.undo, self.redo = [], []
        self.disk, self.scanned = self.read()
        self.items = self.disk
        self.found = 0
        if not self.scanned and os.environ.get("GDB_FN_AUTO", "1") != "0":
            try:
                added = self.detect()
                self.scanned = True
                if added:
                    self.undo.append(self.items)
                    self.items = self.items.copy()
                    self.items.update(added)
                    self.found = len(added)
            except (ValueError, OSError, struct.error) as exc:
                gdb.write("[fn] Detection skipped: %s\n" % exc, gdb.STDERR)

    def detect(self):
        # Separate debuginfo supplied by the user or GDB takes priority.
        if any(o.owner == self.obj and (not self.companion or
               o.filename != str(self.companion)) for o in gdb.objfiles()):
            return {}
        occupied = [f for _, f in _ordered(self.items)]
        at = 0
        added = {}
        for name, f in self.elf.candidates().items():
            while at < len(occupied) and occupied[at].end <= f.start:
                at += 1
            if name in self.items or (at < len(occupied) and occupied[at].start < f.end):
                continue
            added[name] = f
        return added

    def verify(self):
        st = self.elf.path.stat()
        if any(getattr(st, attr) != getattr(self.elf.stat, attr)
               for attr in ("st_dev", "st_ino", "st_size", "st_mtime_ns")):
            raise _FAIL("Executable changed on disk. Load it again with 'file'.")

    def validate(self, items):
        prev = None
        for name, f in _ordered(items):
            if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,254}", name):
                raise _FAIL("Use a C identifier (up to 255 characters) for a function name.")
            if not isinstance(f.note, str) or not f.note.isprintable() or len(f.note) > 2048:
                raise _FAIL("Notes must be printable single lines of at most 2048 characters.")
            if type(f.auto) is not bool or (f.auto and (name != "sub_%x" % f.start or f.note)):
                raise _FAIL("Invalid automatic function in map.")
            self.elf.section(f.start, f.end)
            if prev and items[prev].end > f.start:
                raise _FAIL("Range overlap between %s and %s." % (prev, name))
            prev = name

    def read(self, path=None):
        if path is None and not self.file.exists():
            return {}, False
        path = path or self.file
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data["format"] != "gdb-fn-v1" or data["sha256"] != self.elf.digest:
                raise _FAIL("Map format or executable SHA-256 mismatch in %s." % path)
            result = {name: _Function(int(f["start"], 16), int(f["end"], 16),
                                      f.get("note", ""), f.get("auto", False))
                      for name, f in data["functions"].items()}
        except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
            raise _FAIL("Invalid map %s (%s)." % (path, exc)) from exc
        self.validate(result)
        return result, data.get("scanned") is True

    def encode(self, items):
        data = {"format": "gdb-fn-v1", "sha256": self.elf.digest,
                "scanned": self.scanned,
                "functions": {name: dict(start=hex(f.start), end=hex(f.end),
                                         note=f.note, auto=f.auto)
                              for name, f in _ordered(items)}}
        return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode()

    @staticmethod
    def layout(items):
        return {n: (f.start, f.end) for n, f in items.items()}

    def change(self, editor, items, history="edit"):
        self.validate(items)
        if self.items == items and history != "cache":
            if history == "reload":
                self.disk = items
            return
        for name in items.keys() - self.items.keys():
            if items[name].auto:
                continue  # Already checked the executable's symbol tables.
            try:
                gdb.execute("info address " + name, to_string=True)
            except gdb.error:
                continue
            raise _FAIL("GDB already knows '%s'. Choose a distinct name." % name)
        affected = _affected_breakpoints(self.items.keys() - items.keys())
        self.file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Stage a complete file first. Serialize commits from multiple GDBs
        # and refuse to overwrite another session's changes.
        with self.file.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            saved, _ = self.read()
            if (history == "reload" and saved != items) or (
                    history != "reload" and saved != self.disk):
                raise _FAIL("Map changed in another session. Use 'fn reload' first.")
            tmp = None
            refresh = history != "cache" and self.layout(items) != self.layout(self.items)
            try:
                if history != "reload":
                    with tempfile.NamedTemporaryFile(dir=self.file.parent, delete=False) as out:
                        tmp = Path(out.name)
                        out.write(self.encode(items))
                        out.flush()
                        os.fsync(out.fileno())
                try:
                    if refresh:
                        editor.install(self, items)
                    if tmp:
                        os.replace(tmp, self.file)
                        tmp = None
                except (Exception, KeyboardInterrupt):
                    if refresh:
                        editor.install(self, self.items)
                    raise
            finally:
                if tmp:
                    tmp.unlink(missing_ok=True)
        if history == "cache":
            # The detection itself is already a single undo step.
            self.disk = items
            return
        if history == "undo":
            self.undo.pop()
            self.redo.append(self.items)
        elif history == "redo":
            self.redo.pop()
            self.undo.append(self.items)
        else:
            self.undo.append(self.items)
            del self.undo[:-100]
            self.redo.clear()
        self.disk = self.items = items
        if affected:
            gdb.write("[fn] Breakpoint(s) %s refer to a removed name. Check 'info breakpoints' "
                      "and set a new breakpoint if needed.\n" % ", ".join(affected), gdb.STDERR)


_HELP = """Manage native function symbols for the main ELF executable.
  fn detect [preview]               Find missing functions using ELF unwind metadata
  fn clear-auto                     Remove untouched automatic definitions
  fn add NAME [START [END|+SIZE]]   Define a range or name a detected entry
  fn bounds NAME START END|+SIZE    Change both boundaries
  fn start NAME [ADDR]              Move the start (default: $pc)
  fn end NAME [END|+SIZE]           Set exclusive end (default: $pc)
  fn last NAME [ADDR]               Include the instruction at ADDR (default: $pc)
  fn rename OLD|ADDR NEW            Rename by name or by an address inside a function
  fn split NAME ADDR NEW            Name the second half of a function
  fn merge NAME NEXT                Combine two adjacent ranges, keeping NAME
  fn note NAME [TEXT]               Set or clear a comment
  fn delete NAME                    Remove a definition
  fn info [NAME|ADDR]               Look up a definition (default: $pc)
  fn list [FILTER]                  Show functions in address order
  fn undo | fn redo                 Undo or redo an edit in this session
  fn status                         Show executable, relocation, ranges and map
  fn reload                         Read another session's saved changes
  fn save FILE                      Save a JSON copy to a new file
  fn load FILE                      Replace definitions from matching JSON
  fn export FILE                    Write a standalone ELF symbol file
Addresses are GDB expressions. Use @0x1129 for an unrelocated ELF virtual
address. Ends are exclusive. Maps are automatically saved per executable.
Examples: fn list  |  fn rename $pc triple  |  disassemble triple  |  break triple
"""

_ARITY = {"add": (1, 3), "bounds": (3, 3), "start": (1, 2), "end": (1, 2),
          "detect": (0, 1), "clear-auto": (0, 0),
          "last": (1, 2), "rename": (2, 2), "split": (3, 3), "merge": (2, 2),
          "note": (1, None), "delete": (1, 1), "info": (0, 1), "list": (0, 1),
          "undo": (0, 0), "redo": (0, 0), "status": (0, 0), "reload": (0, 0),
          "save": (1, 1), "load": (1, 1), "export": (1, 1), "help": (0, 0)}


class _Fn(gdb.Command):
    __doc__ = _HELP
    release = _FN_RELEASE

    def __init__(self):
        super().__init__("fn", gdb.COMMAND_USER)
        self.tmp = tempfile.TemporaryDirectory(prefix="gdb-fn-")
        self.pending = None
        gdb.events.new_objfile.connect(self.new_object)
        gdb.events.gdb_exiting.connect(lambda event: self.tmp.cleanup())
        self.autoload(_primary())

    def attach(self, m, obj, companion):
        if companion:
            obj.add_separate_debug_file(str(companion))
            if not any(o.owner == obj and o.filename == str(companion)
                       for o in gdb.objfiles()):
                raise _FAIL("GDB did not attach the companion symbol file.")
        m.obj = obj
        obj._fn_map = m

    def new_object(self, event):
        obj = event.new_objfile
        if obj.owner or obj != _primary():
            return
        if self.pending is None:
            self.autoload(obj)
        else:
            # Attach *during* the symbol-file event, before GDB resolves
            # existing named breakpoints against the replacement objfile.
            m, path = self.pending
            try:
                self.attach(m, obj, path)
            except Exception as exc:
                self.attach_error = str(exc)

    def autoload(self, obj):
        if not obj or not obj.filename or hasattr(obj, "_fn_map"):
            return
        try:
            if not Path(obj.filename).is_file():
                return
            self.open_map(obj)
        except (ValueError, OSError, gdb.error, _FAIL, struct.error) as exc:
            gdb.write("[fn] Autoload skipped: %s\n" % exc, gdb.STDERR)

    def open_map(self, obj):
        m = _Map(obj)
        if m.items:
            self.install(m, m.items)
            if m.found:
                gdb.write("[fn] Detected %d function(s), kept %d saved. Try 'fn list'.\n"
                          % (m.found, len(m.disk)))
                try:
                    m.change(self, m.items, "cache")
                except (OSError, _FAIL) as exc:
                    gdb.write("[fn] New detections are in memory only. %s\n" % exc, gdb.STDERR)
            else:
                gdb.write("[fn] Restored %d function(s).\n" % len(m.items))
        obj._fn_map = m

    def install(self, m, items):
        path = None
        if items:
            with tempfile.NamedTemporaryFile(dir=self.tmp.name, suffix=".debug",
                                             delete=False) as out:
                path = Path(out.name).resolve()
                out.write(m.elf.symbols(items))
        old = m.companion
        if old is None and m.obj.is_valid():
            self.attach(m, m.obj, path)
        else:
            # GDB has no remove_separate_debug_file. Refresh the primary
            # symbol table only, keeping the exec-file and inferior intact.
            self.pending = (m, path)
            self.attach_error = None
            try:
                filename = str(m.elf.path).replace("\\", "\\\\").replace('"', '\\"')
                with _preserve_frame():
                    gdb.execute('symbol-file "' + filename + '"', from_tty=False, to_string=True)
                if self.attach_error or m.obj != _primary():
                    raise _FAIL(self.attach_error or "GDB failed to reload the symbol file.")
            finally:
                self.pending = None
        m.companion = path
        if old:
            old.unlink(missing_ok=True)
        _invalidate_pwndbg()

    def current(self):
        obj = _primary()
        if not obj or not obj.filename:
            raise _FAIL("Load a local ELF with 'file' first.")
        if not hasattr(obj, "_fn_map"):
            self.open_map(obj)
        m = obj._fn_map
        m.verify()
        return m

    def complete(self, text, word):
        word = word or ""
        parts = text.split()
        if not parts or (len(parts) == 1 and not text[-1].isspace()):
            return [k for k in _ARITY if k.startswith(word)]
        if parts[0] == "detect":
            return ["preview"] if "preview".startswith(word) else []
        if parts[0] in ("export", "save", "load"):
            return gdb.COMPLETE_FILENAME
        m = getattr(_primary(), "_fn_map", None)
        return [k for k in m.items if k.startswith(word)] if m else []

    def invoke(self, arg, from_tty):
        self.dont_repeat()
        try:
            self.command(gdb.string_to_argv(arg))
        except (OSError, ValueError, OverflowError, struct.error, gdb.error) as exc:
            raise _FAIL(str(exc)) from exc

    def command(self, argv):
        if not argv or argv == ["help"]:
            gdb.write(_HELP)
            return
        cmd, *args = argv
        if cmd not in _ARITY:
            raise _FAIL("Unknown fn command '%s'. Try 'fn help'." % cmd)
        low, high = _ARITY[cmd]
        if len(args) < low or (high is not None and len(args) > high):
            raise _FAIL("Wrong arguments for 'fn %s'. See 'fn help'." % cmd)
        m = self.current()
        items = m.items.copy()
        bias = m.elf.bias()

        def addr(expr):
            if expr.startswith("@"):
                return int(expr[1:], 0)
            if expr in items:
                return items[expr].start
            value = gdb.parse_and_eval(expr)
            if value.type.code == gdb.TYPE_CODE_FUNC:
                value = value.address
            return int(value) - bias

        def end(start, expr):
            return start + int(expr[1:], 0) if expr.startswith("+") else addr(expr)

        def after(at):
            m.elf.section(at, at + 1)
            arch = gdb.selected_inferior().architecture()
            insns = arch.disassemble(at + bias, count=1)
            if not insns or not insns[0]["length"]:
                raise _FAIL("Cannot decode this instruction. Give an explicit end.")
            return at + insns[0]["length"]

        def existing(name):
            if name not in items:
                raise _FAIL("Unknown function '%s'. Try 'fn list'." % name)
            return items[name]

        def unused(name):
            if name in items:
                raise _FAIL("'%s' already exists. Use 'fn bounds' to resize it." % name)

        def show(name, f):
            linked = "  @%#x" % f.start if bias else ""
            if f.auto:
                linked += "  [auto]"
            comment = "  # " + f.note if f.note else ""
            gdb.write("[%#x, %#x)  %#5x  %s%s%s\n" %
                      (f.start + bias, f.end + bias, f.end - f.start, name, linked, comment))

        if cmd == "detect":
            if args and args != ["preview"]:
                raise _FAIL("Usage: fn detect [preview]")
            added = m.detect()
            if not added:
                gdb.write("[fn] No additional unclaimed function ranges in unwind metadata.\n")
                return
            if args:
                for n, f in added.items():
                    show(n, f)
                gdb.write("[fn] %d candidate(s). Run 'fn detect' to add them.\n" % len(added))
            else:
                items.update(added)
                m.scanned = True
                m.change(self, items)
                gdb.write("[fn] Detected %d function(s). Use 'fn undo' to revert.\n" % len(added))
            return
        if cmd == "clear-auto":
            manual = {n: f for n, f in items.items() if not f.auto}
            m.scanned = True
            m.change(self, manual)
            gdb.write("[fn] Removed %d automatic definition(s).\n" % (len(items) - len(manual)))
            return
        if cmd == "list":
            term = args[0].lower() if args else ""
            found = [(n, f) for n, f in _ordered(items)
                     if term in (n + " " + f.note).lower()]
            if not found:
                gdb.write("No matching functions. Try 'fn add NAME START END'.\n")
            for n, f in found:
                show(n, f)
            return
        if cmd == "info":
            key = args[0] if args else "$pc"
            if key in items:
                show(key, items[key])
                return
            point = addr(key)
            for n, f in items.items():
                if f.start <= point < f.end:
                    show(n, f)
                    gdb.write("%s+%#x\n" % (n, point - f.start))
                    return
            raise _FAIL("No defined function contains %#x." % (point + bias))
        if cmd == "status":
            gdb.write("Executable  %s\nMap         %s\nLoad bias   %#x\n" %
                      (m.elf.path, m.file, bias))
            count = sum(f.auto for f in items.values())
            gdb.write("Functions   %d automatic, %d manual\n" % (count, len(items) - count))
            if not m.file.exists():
                state = "in memory only" if items else "waiting for first definition"
            elif m.read()[0] != m.disk:
                state = "changed on disk, use 'fn reload'"
            else:
                state = "saved" if items == m.disk else "new detections in memory only"
            gdb.write("Autosave    %s\n" % state)
            for _, s in m.elf.code:
                gdb.write("%-11s [%#x, %#x)  @%#x\n" %
                          (s.name.decode(errors="replace"), s.addr + bias,
                           s.addr + s.size + bias, s.addr))
            return
        if cmd in ("save", "export"):
            path = Path(args[0]).expanduser()
            data = m.encode(items) if cmd == "save" else m.elf.symbols(items)
            with path.open("xb") as out:
                out.write(data)
            gdb.write("Wrote %s\n" % path)
            return
        if cmd in ("undo", "redo", "reload", "load"):
            if cmd in ("undo", "redo"):
                history = getattr(m, cmd)
                if not history:
                    raise _FAIL("Nothing to %s." % cmd)
                items = history[-1]
            else:
                items, scanned = m.read(Path(args[0]).expanduser() if args else None)
                if cmd == "reload" and items == m.disk:
                    gdb.write("[fn] No changes on disk.\n")
                    return
                m.scanned = m.scanned or scanned
            m.change(self, items, cmd)
            gdb.write("[fn] %s complete. %d function(s).\n" % (cmd, len(items)))
            return

        name = args[0]
        if cmd == "add":
            unused(name)
            start = addr(args[1] if len(args) > 1 else "$pc")
            known = next((f for f in items.values() if f.auto and f.start == start), None)
            if len(args) == 3:
                stop = end(start, args[2])
            else:
                stop = known.end if known else after(start)
            items[name] = _Function(start, stop)
        else:
            if cmd == "rename" and name not in items:
                point = addr(name)
                name = next((n for n, f in items.items() if f.start <= point < f.end), None)
                if not name:
                    raise _FAIL("No defined function contains %#x." % (point + bias))
            f = existing(name)._replace(auto=False)
            arg = args[1] if len(args) > 1 else "$pc"
            if cmd == "bounds":
                start = addr(arg)
                items[name] = _Function(start, end(start, args[2]), f.note)
            elif cmd == "start":
                items[name] = f._replace(start=addr(arg))
            elif cmd == "end":
                items[name] = f._replace(end=end(f.start, arg))
            elif cmd == "last":
                items[name] = f._replace(end=after(addr(arg)))
            elif cmd == "note":
                items[name] = f._replace(note=" ".join(args[1:]))
            elif cmd == "rename":
                unused(arg)
                del items[name]
                items[arg] = f
                name = arg
            elif cmd == "delete":
                del items[name]
            elif cmd == "split":
                new = args[2]
                unused(new)
                cut = addr(arg)
                if not f.start < cut < f.end:
                    raise _FAIL("Split address must be inside the range.")
                items[name] = f._replace(end=cut)
                items[new] = _Function(cut, f.end)
            elif cmd == "merge":
                other = existing(arg)
                if f.end != other.start:
                    raise _FAIL("The second function must start at the first one's end.")
                note = " / ".join(filter(None, (f.note, other.note)))
                items[name] = _Function(f.start, other.end, note)
                del items[arg]
        if cmd in ("add", "bounds", "start", "end", "last"):
            # Explicitly defined bounds supersede untouched suggestions only.
            manual = items[name]
            items = {n: f for n, f in items.items()
                     if not f.auto or f.end <= manual.start or manual.end <= f.start}
        m.change(self, items)
        if cmd == "delete":
            gdb.write("Removed %s.\n" % name)
        else:
            show(name, items[name])
            if cmd == "split":
                show(new, items[new])


if not hasattr(gdb, "_fn_editor"):
    gdb._fn_editor = _Fn()
    gdb.write("[fn] Function editor loaded. Type 'fn help'.\n")
'''

if __name__ == "__main__":
    main()
