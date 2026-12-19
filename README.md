# perox

A tiny Python checker: perm audit for archives, readable in one sitting.

Perm audit checks for archives (python, single file, no dependencies)


## Documentation

- [Usage guide](./USAGE.md): commands, flags and exit codes
- [Design notes](./DESIGN.md): scope and the decisions behind the output format
- [FAQ](./FAQ.md): common questions about perm audit
- [Changelog](./CHANGELOG.md): what changed in each release
- [Examples](./EXAMPLES.md): sample inputs and the reports they produce
- [Releases](https://github.com/tahuq/perox/releases) and [wiki](https://github.com/tahuq/perox/wiki)

## The problem

What goes wrong in practice: ZIP file names have no fixed encoding unless the UTF-8 flag is set; and separately, tar stores Unix permissions and owners that zip usually does not.

## Quick start

```sh
python -m perox sample.zip
```

From code:

```python
from main import run

code = run(["--stop", "sample.zip"])
raise SystemExit(code)
```

Returns 0 if nothing was found, 1 if any check failed, 2 if the input could not be read.

## Checks

- Entries with ../ in the name can write outside the target directory (zip slip).
- The central directory at the end of a zip is the authoritative index.
- Timestamps in zip have two-second resolution and no time zone.
- A small archive can expand to a huge size (decompression bombs).

## Setup

```sh
pip install git+https://github.com/tahuq/perox
```

Zero dependencies; requires Python 3.10 or newer.

## Command-line options

| Option | Effect |
|---|---|
| `--no-output` | only the exit status matters |
| `--stop` | halt after the first failing check |
| `--json` | emit a JSON array of findings |
| `--from-stdin` | take input on standard input |

## Not supported

Only ZIP and tar archives are read; broken entries are listed, not repaired.

## Reporting issues

Pull requests should add a test that fails before the fix.

## Reference

ZIP file names have no fixed encoding unless the UTF-8 flag is set. Tar stores Unix permissions and owners that zip usually does not. Entries with ../ in the name can write outside the target directory (zip slip). The central directory at the end of a zip is the authoritative index. Timestamps in zip have two-second resolution and no time zone. A small archive can expand to a huge size (decompression bombs).

## Example run

```
[FIXABLE] perox entry=1 ZIP file names have no fixed encoding unless the UTF-8 flag 
[OK] perox entry=2 tar stores Unix permissions and owners that zip usually does
[WARN] perox entry=3 entries with ../ in the name can write outside the target di
[WARN] perox entry=4 the central directory at the end of a zip is the authoritati
[OK] perox entry=5 timestamps in zip have two-second resolution and no time zon
[FIXABLE] perox entry=6 a small archive can expand to a huge size (decompression bom
[OK] perox entry=7 ZIP file names have no fixed encoding unless the UTF-8 flag 
[OK] perox entry=8 tar stores Unix permissions and owners that zip usually does
[OK] perox entry=9 entries with ../ in the name can write outside the target di
```

## How it is tested

Tests run every check against small inputs and compare the result with a golden file. Regressions get a new golden file.

## Principles

Unclear input is flagged rather than interpreted. Results on stdout, errors on stderr. Stable ordering of results.

## Releases

- 0.1.0 published as a GitHub release.
