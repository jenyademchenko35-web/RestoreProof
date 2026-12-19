# RestoreProof

A small, offline command-line tool for validating prepared backup snapshots.
It creates a deterministic SHA-256 manifest with file sizes and can verify a
second copy against that manifest. Optional gzip and SQLite checks add file-format
validation. It does not create backups, extract archives, restore services, or
send data over a network.

## Why use it?

A successful copy command does not prove that the copied files match the source.
RestoreProof checks the exact set of regular files, their sizes and hashes, and
optionally reads gzip streams to check their CRC and SQLite snapshots to check
database integrity. The JSON result and exit status can be used in CI or
in a backup verification script.

## Requirements

- Python 3.10 or later; no third-party runtime dependencies.
- Linux or macOS with descriptor-relative, no-follow filesystem operations.
- A stable, trusted-source snapshot directory. Live databases and directories
  being written to are not supported.

Windows is not supported. The first local release candidate was tested on macOS;
the included CI configuration is intended to exercise Linux and macOS.

## Quick start

From the checkout directory, use Python without installing anything:

```sh
mkdir -p example/source
printf 'synthetic record\n' > example/source/records.txt
gzip -c example/source/records.txt > example/source/records.txt.gz

python3 -m restoreproof create example/source \
    --gzip records.txt.gz > example/manifest.json

cp -R example/source example/replica
python3 -m restoreproof verify example/replica example/manifest.json
```

Expected successful verification:

```json
{
  "verified": true,
  "expected": 2,
  "checked": 2,
  "errors": []
}
```

To simulate corruption:

```sh
printf 'modified\n' > example/replica/records.txt
python3 -m restoreproof verify example/replica example/manifest.json
# Exits with status 1; never repairs or overwrites the replica.
```

### SQLite and gzip

Use `--sqlite RELATIVE_PATH` for each already-prepared SQLite snapshot and
`--gzip RELATIVE_PATH` for each gzip file that needs format validation when
creating the manifest. Those check types are recorded in the manifest and
automatically repeated when verifying it.

```sh
python3 -m restoreproof create /path/to/snapshot \
    --sqlite state.sqlite --gzip events.jsonl.gz > /safe/place/manifest.json
python3 -m restoreproof verify /path/to/replica /safe/place/manifest.json
```

Use SQLite's backup API or another safe preparation method to obtain a
self-contained database snapshot first. RestoreProof refuses the named
database's WAL, SHM and rollback-journal sidecars if present. It copies a
selected SQLite file into a private temporary directory and runs
`PRAGMA integrity_check` on that copy in read-only mode.

The default gzip expanded-data limit is 1 GiB **per selected file**.
Change it on either command with `--gzip-limit BYTES` if needed. The limit
does not apply to ordinary file hashing or SQLite checks.

A gzip check does not validate the contents of an embedded tar archive.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Manifest created or verification passed |
| 1 | Verification found one or more file-level mismatches |
| 2 | Invalid input, unsafe snapshot, unsupported platform or operational error |

Only status 0 is success. The manifest or verification report goes to stdout;
fatal error messages go to stderr. Keep the manifest **outside** the snapshot
directory to avoid self-inclusion, and preserve a separate trusted copy.

### Manifest

The versioned JSON contains the relative path, byte count, SHA-256 digest and
optional check type for each regular file. It is deterministic for the same
snapshot and check selection; absolute paths, timestamps, hostnames and file
contents are not included. Relative filenames and digests can still be sensitive.

Verification fails on missing, unexpected, changed or invalid files. It refuses
symlinks, special files, invalid relative paths, duplicate entries and unknown
schemas. Empty directories, ownership, permissions and other filesystem metadata
are not part of the manifest.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

The test suite uses generated synthetic files and databases only. It covers
valid copies, same-size corruption, tampered gzip CRC, SQLite errors, WAL
sidecars, missing/extra files, path safety, malformed manifests and detectable
file changes during inspection.

## Security and scope

- A manifest provides **integrity relative to a trusted manifest**, not
  provenance, authenticity, encryption or protection against an adversary who
  can replace both snapshot and manifest.
- Use only a stable, trusted-source snapshot and a trusted root location. This
  is not a sandbox for deliberately hostile filesystems or malicious databases.
  Descriptor-relative no-follow opens and pre/post metadata checks reduce
  common path and change risks, but are not an atomic filesystem snapshot.
- SQLite validation temporarily needs disk capacity for a full copy of the
  selected database. Abrupt termination may leave temporary data; choose a
  suitably protected temporary directory. Reads may update access times.
- Format checks validate the selected formats, not business data semantics,
  transaction completeness, or whether the application can restore successfully.
  Verify recovery separately in an isolated environment.
- No data is sent anywhere by the tool. Do not publish real backup manifests
  or private snapshot data.

## Contributing

Issues and focused pull requests are welcome after publication. Use synthetic
fixtures. Run the tests and explain what failure mode a change addresses.
Never include credentials, real customer data or private backup manifests.

## License

MIT. See [LICENSE](LICENSE).
