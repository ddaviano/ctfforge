# CTFForge

A fast, local Capture The Flag (CTF) challenge manager and static ELF triage CLI written in C11.

## Features

- **Local SQLite tracking**: Store challenge metadata, status (`todo`, `wip`, `solved`), remote endpoints, notes, attempt counts, and flags in a single local database.
- **All-category CTF support**: Organize and auto-detect challenges across `pwn`, `rev`, `web`, `crypto`, `forensics`, `misc`, and `osint`.
- **Automated archive & directory ingestion**: Download and safely extract `.zip`, `.tar`, `.tar.gz`, and `.tgz` archives via `libcurl` and `libarchive`, or bulk-import existing local challenge folders with `scan`.
- **Static ELF triage (`libelf`)**: Automatically inspect architecture, endianness, PIE, NX, RELRO, stack canary, stripped status, interpreter, RUNPATH, risky imports, win symbols, and nearby `libc`/`ld`/`Dockerfile`.
- **Smart category templates**: Generate category-tailored `solve.py` skeletons (`pwntools` for `pwn`/`rev`, `requests` for `web`, `pycryptodome` for `crypto`, and local artifact inspection for `forensics`/`misc`/`osint`), `notes.md`, and `flag.txt.example`.
- **Zero-spoiler SHA-256 flag verifier**: Set a SHA-256 flag verifier manually (`solve --set-flag`) or automatically from local `flag.txt` files during `scan`, and validate flag submissions in constant time without exposing the plaintext flag beforehand.
- **Zero-friction exploit workflow**: Auto-executable (`+x`) permissions on detected ELF binaries, Git LFS pointer detection, automatic `patchelf` binary patching with absolute interpreter/`RPATH` (`patch`), quick timestamped notes + `$EDITOR` integration (`note`), and integrated local/remote/GDB runner.

## Dependencies

- GCC or Clang (C11)
- `libsqlite3`
- `libcurl`
- `libarchive`
- `libelf` (`elfutils-libelf-devel` on Fedora/RHEL, `libelf-dev` on Debian/Ubuntu)
- `patchelf` (optional, required for `ctfforge patch`)

## Build & Installation

```bash
make                        # builds build/ctfforge
make install                # installs to ~/.local/bin/ctfforge
make uninstall              # removes ~/.local/bin/ctfforge
```

Ensure `~/.local/bin` is in your `PATH`.

## Usage

```bash
ctfforge <command> [options]
```

Supported categories: `pwn`, `rev`, `web`, `crypto`, `forensics`, `misc`, `osint`.

| Command | Description |
| :--- | :--- |
| `add -n NAME -e EVENT -c CATEGORY -y YEAR -p PATH [-r REMOTE]` | Add an existing local challenge path (stored as `realpath`) and auto-triage ELF |
| `import URL [-n NAME] [-e EVENT] [-c CATEGORY] [-y YEAR] [-r REMOTE]` | Download, extract, and triage challenge |
| `scan DIR [-e EVENT] [-c CATEGORY] [-y YEAR]` | Recursively scan and bulk-import local challenges across all categories |
| `list [-c] [-y] [-s todo\|wip\|solved] [-e EVENT] [-x ELF] [--json] [KEYWORD...]` | List and filter challenges |
| `show ID [--json]` | Show details |
| `edit ID [-n] [-e] [-c] [-y] [-p] [-s] [-f FLAG] [-r] [--notes TEXT]` | Change metadata |
| `note ID [TEXT...]` | Append timestamped note (syncs `notes.md`) or open in `$EDITOR` |
| `solve ID [-f FLAG] [--set-flag FLAG] [--wip\|--undo]` | Verify/submit flag, set SHA-256 verifier, or update status |
| `inspect ID\|PATH` | Static ELF triage |
| `patch ID` | Copy binary to `<bin>_patched` and set absolute local `ld`/`RPATH` via `patchelf` |
| `template ID [--force]` | Create category-tailored `solve.py`, `notes.md`, and `flag.txt.example` (`pwn`/`rev`) |
| `run ID [--remote] [--gdb]` | Run `solve.py` inside the challenge directory |
| `path ID [--bin]` | Print the challenge or binary path |
| `stats [--json]` | Solve statistics across all categories |
| `delete ID [--purge]` | Remove the entry, and optionally its files under `./challenges/` |

`--help` and `--version` are also available.

Without flags, `import` and `scan` default to the current system year, with `import` using the file name, event `Imported Challenge`, and category `pwn`.

### Examples

```bash
ctfforge import [https://example.com/chall.zip](https://example.com/chall.zip) -e picoCTF -y 2026 -r "nc pwn.ctf.org 1337"
ctfforge scan ./ctf-archives/2025 -e "CTF 2025"
ctfforge list -c pwn -s todo -x 'No PIE'
ctfforge inspect 1
ctfforge patch 1
ctfforge template 1
ctfforge note 1 "offset RIP = 72, win = 0x401196"
ctfforge run 1
ctfforge run 1 --gdb
ctfforge run 1 --remote
ctfforge solve 1 --set-flag 'CTF{pwned_123}'
ctfforge solve 1 -f 'CTF{pwned_123}'
ctfforge stats
```

## Smart Templates & Flag Verification

- **`scan`** infers challenge categories from directory paths (`pwn`, `rev`, `web`, `crypto`, `forensics`, `misc`, `osint`) and file signatures, ignores doc-only parent directories (`README.md`, etc.), stops recursing into subfolders once a challenge directory is registered, and hashes non-dummy `flag.txt` files into SQLite for zero-spoiler practice.
- **`template`** generates `pwntools` scripts (with architecture/endianness detection, `libc`, and `flag.txt.example`) for `pwn`/`rev`, `requests` scripts with flag regex matching for `web`, `pycryptodome` scripts for `crypto`, and artifact inspection scripts for `forensics`/`misc`/`osint`.
- **`solve`** verifies submitted flags (`-f`) in constant time against the stored SHA-256 `flag_hash` when configured; if no `flag_hash` is present, `-f` records the flag directly with a warning.

## ELF Triage & Patching

`inspect` reports architecture, PIE, NX, RELRO, stack canary, stripped state, interpreter, RUNPATH, risky imports, "win" symbols, and nearby libc, loader, and `Dockerfile`. `add`, `import`, and `scan` resolve canonical absolute paths (`realpath`), run triage automatically when they find an ELF, ensure safe executable permissions (`+x`), and warn if a file is an unfetched Git LFS pointer. `patch` duplicates the original binary to `<bin>_patched`, applies the absolute local loader and `RPATH` via `patchelf`, and updates the database entry so `template` and `run` execute the patched binary reliably from any working directory.

## Data and Files

- The database is `$XDG_DATA_HOME/ctfforge/ctfforge.db`, or `~/.local/share/ctfforge/ctfforge.db`.
- `add`, `import`, `scan`, and `edit -p` validate that paths exist on disk and store canonical absolute paths (`realpath`). `import` saves downloaded files into `./challenges/` under the current workspace.
- Solved flags are stored in plain text and appear in `--json` output. Check before sharing it.

## Safety

- Downloads are limited to HTTP/HTTPS, 10 redirects, and 100 MiB.
- Extraction (`.zip`, `.tar`, `.tar.gz`, `.tgz`) rejects path traversal, links, and special files. Limits are 1000 entries, 100 MiB per file, and 256 MiB in total.
- `scan` skips symlinks and hidden directories, enforces a maximum recursion depth of 5, and rejects paths containing `..` or control characters.
- Terminal control characters are filtered from displayed text.
- `delete --purge` only removes canonical absolute paths under `./challenges/` that contain no symlinks or `.` / `..` components, and refuses legacy relative-path entries until updated via `edit -p`.

These checks do not make challenge binaries safe to run. `solve.py` and `ctfforge run` execute binaries locally, so use a VM or container for untrusted challenges.

## Development

```bash
make test                   # offline unit tests with ASan/UBSan
make test-integration       # needs internet
./tests/redirect_limit.sh   # redirect limit, local server
make clean
```

Source layout: `src/commands/` (one file per command), `src/storage.c` (SQLite), `src/ingest.c` (download and extraction), `src/elf_triage.c` (libelf), `src/sha256.c` (SHA-256 verifier), `src/ui.c` (terminal UI), `include/`, `tests/`.

## License

MIT. See [LICENSE](LICENSE).
