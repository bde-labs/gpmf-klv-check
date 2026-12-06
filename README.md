# gpmf-klv-check

Offline validator for synthetic GoPro GPMF KLV telemetry payloads, complex `TYPE` layouts, `SCAL` scaling claims, and `TSMP` sample rates.

[![Checks](https://github.com/bde-labs/gpmf-klv-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/gpmf-klv-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx`, install with `pipx`, or run the module from a clone (Python 3.10+, standard library only):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/gpmf-klv-check gpmf-klv-check path/to/payloads.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/gpmf-klv-check
gpmf-klv-check [--json] FILE...

# Or clone and run on bundled synthetic samples
git clone https://github.com/bde-labs/gpmf-klv-check.git && cd gpmf-klv-check
python3 -B -m gpmf_klv_check samples/valid.json
python3 -B -m gpmf_klv_check --json samples/warn.json samples/fail.json
bash check
```

Example output on `samples/warn.json`:

```text
samples/warn.json:0:60 klv-layout warning: trailing bytes after last KLV (expected=0 trailing bytes, stated=2 trailing bytes)
samples/warn.json:2:16 tsmp-rate warning: TSMP jump for ACCL does not match payload repeat 2 (expected=6, stated=7)
samples/warn.json:2:16 tsmp-rate warning: stated rate for ACCL exceeds 0.5% tolerance (expected=2.5 Hz, stated=2 Hz)
```

## CLI options and exit codes

Options (`--json`, `-h`, `--help`) can appear between file names. `--` ends option parsing. Paths are reported as supplied. All files are validated before results are printed. Text output has one line per finding; JSON output includes findings and error and warning counts.

- `0`: no errors, including warnings
- `1`: check errors
- `2`: invalid arguments or input

## Input format

Input is a JSON object with a `payloads` array. Each payload has `time_s`, a decimal string in seconds, and `hex`, a hex string with compact, byte-spaced or word-spaced tokens. Each token must contain an even number of hex digits, and each payload must contain at least eight bytes. An optional `stated` object contains a `streams` array. Each stream has a unique four-character `key` and at least one of `rate_hz` or `scaled_first`. The positive `rate_hz` is a decimal string; its optional nonnegative `rate_tolerance_pct` defaults to `0.5`. `scaled_first` is a nonempty array of decimal strings. Keys reserved for metadata cannot be used for claims. Unknown fields, null values and duplicate object keys are rejected.

## Checks

- `klv-layout`: headers, FourCCs, bounds, alignment and nesting.
- `type-size`: element sizes and nest-local complex `TYPE` definitions. A `TYPE` may expand to at most 63 fields, because the gpmf-parser reference keeps one byte of its 64-byte `complextype` buffer for the terminator.
- `scal`: scale divisors, counts and claimed first scaled sample. Each `DEVC`/`STRM` nest that holds the claimed key is a separate stream, as for `TSMP`, and the claim must match the first sample of every such stream. A stream that continues in a later payload is checked only at its first occurrence.
- `tsmp-rate`: sample count continuity and claimed rates across payloads.

## Limits and non-goals

The samples are synthetic; do not use them as real camera or GPS recordings. This tool does not extract telemetry from MP4 files, decode GPS coordinates, interpret UTC strings, decompress data, or validate camera-specific meanings. It is a format and claim checker, not a general telemetry converter.

The format rules were restated from the GoPro `gpmf-parser` format documentation and source at commit `40a3826be1`. That project is distributed under Apache-2.0 and MIT licenses; see its repository for the license texts. No parser code is copied here.

## Contributing

Bug reports, fixtures, and questions are welcome via [GitHub Issues](https://github.com/bde-labs/gpmf-klv-check/issues) and [GitHub Discussions](https://github.com/bde-labs/gpmf-klv-check/discussions).
