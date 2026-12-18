"""perox: perm audit.

Audits the permission bits and names inside ZIP and tar archives (tar,
tar.gz, tar.bz2, tar.xz), one finding per entry.

>>> import io, zipfile, tarfile
>>> mode_text(0o100755), mode_text(0o40700), mode_text(0o120777)
('-rwxr-xr-x', 'drwx------', 'lrwxrwxrwx')
>>> buf = io.BytesIO()
>>> with tarfile.open(fileobj=buf, mode="w") as t:
...     ti = tarfile.TarInfo("bin/run"); ti.mode = 0o4777; t.addfile(ti, io.BytesIO(b""))
...     ti = tarfile.TarInfo("../x"); ti.mode = 0o644; t.addfile(ti, io.BytesIO(b""))
>>> [(n, lv) for _, n, lv, _ in audit(io.BytesIO(buf.getvalue()))]
[(1, 'FIXABLE'), (1, 'FIXABLE'), (2, 'WARN')]
>>> audit(io.BytesIO(b"nope"))
Traceback (most recent call last):
ValueError: not a zip or tar archive
>>> run([])
2
"""
import io
import json
import stat
import sys
import tarfile
import zipfile

VERSION = "0.3.6"


def mode_text(mode):
    return stat.filemode(mode)


def judge(name, mode, is_dir, uid=None):
    """Return [(level, message)] for one entry's name and permission bits."""
    out = []
    if name.startswith("/") or ".." in name.replace("\\", "/").split("/"):
        out.append(("WARN", "entries with ../ in the name can write outside the target directory (zip slip): %s" % name))
    perm = stat.S_IMODE(mode)
    if mode & 0o170000 == stat.S_IFLNK:
        out.append(("WARN", "%s is a symbolic link; extraction may follow it outside the target" % name))
    if perm & (stat.S_ISUID | stat.S_ISGID):
        out.append(("FIXABLE", "%s has %s set (%s); chmod %04o removes it" % (name, "setuid" if perm & stat.S_ISUID else "setgid", mode_text(mode), perm & 0o777)))
    if perm & 0o002 and not is_dir and mode & 0o170000 != stat.S_IFLNK:
        out.append(("FIXABLE", "%s is world-writable (%s); chmod %o" % (name, mode_text(mode), perm & ~0o022 & 0o777)))
    if is_dir and not perm & 0o100:
        out.append(("WARN", "directory %s has no owner execute bit (%s), its contents cannot be reached" % (name, mode_text(mode))))
    if uid == 0 and not out:
        out.append(("OK", "%s %s is owned by root; tar stores owners that zip usually does not" % (mode_text(mode), name)))
    return out or [("OK", "%s %s" % (mode_text(mode), name))]


def audit(fh):
    """Return [(kind, entry_number, level, message)] for an archive file object."""
    raw = fh.read()
    out, n = [], 0
    if zipfile.is_zipfile(io.BytesIO(raw)):
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for i in z.infolist():
                n += 1
                if i.create_system != 3:
                    res = judge(i.filename, 0o100644 if not i.is_dir() else 0o40755, i.is_dir())
                    res = [(lv, m + " (no Unix permissions stored, defaults assumed)" if lv == "OK" else m) for lv, m in res]
                else:
                    res = judge(i.filename, i.external_attr >> 16 or 0o100000, i.is_dir())
                if not i.flag_bits & 0x800 and any(ord(c) > 127 for c in i.filename):
                    res.append(("FIXABLE", "ZIP file names have no fixed encoding unless the UTF-8 flag is set: %r" % i.filename))
                if i.compress_size and i.file_size / i.compress_size > 100:
                    res.append(("WARN", "a small archive can expand to a huge size: %s inflates %dx" % (i.filename, i.file_size // i.compress_size)))
                out += [("zip", n, lv, m) for lv, m in res]
        return out
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as t:
            for m in t:
                n += 1
                kind = {tarfile.SYMTYPE: stat.S_IFLNK, tarfile.DIRTYPE: stat.S_IFDIR}.get(m.type, stat.S_IFREG)
                out += [("tar", n, lv, msg) for lv, msg in judge(m.name, kind | m.mode, m.isdir(), m.uid)]
    except tarfile.TarError:
        raise ValueError("not a zip or tar archive")
    return out


def run(argv):
    """Check the inputs named in argv and return an exit code."""
    stop, quiet, as_json, stdin = False, False, False, False
    files = []
    for a in argv:
        if a == "--stop":
            stop = True
        elif a == "--no-output":
            quiet = True
        elif a == "--json":
            as_json = True
        elif a in ("--from-stdin", "-"):
            stdin = True
        elif a.startswith("--"):
            print("perox: unknown option " + a, file=sys.stderr)
            return 2
        else:
            files.append(a)
    if not files and not stdin:
        print("usage: perox FILE", file=sys.stderr)
        return 2
    try:
        fh = sys.stdin.buffer if stdin else open(files[0], "rb")
        found = audit(fh)
    except (OSError, ValueError, zipfile.BadZipFile):
        print("perox: cannot read " + ("stdin" if stdin else files[0]), file=sys.stderr)
        return 2
    if stop:
        k = next((j for j, f in enumerate(found) if f[2] != "OK"), None)
        if k is not None:
            found = found[:k + 1]
    if not quiet:
        if as_json:
            print(json.dumps([{"entry": f[1], "level": f[2], "message": f[3]} for f in found], indent=2))
        else:
            for _, n, lv, msg in found:
                print("[%s] perox entry=%d %s" % (lv, n, msg))
    return 1 if any(f[2] != "OK" for f in found) else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
