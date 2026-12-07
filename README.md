# CTFForge

A local challenge manager and static ELF triage CLI for **Pwn** and **Reverse Engineering** CTFs, written in C11. Version 0.8.0.

It keeps your challenges, solve status, flags and notes in a local SQLite database. It inspects binaries without executing them and generates a pwntools starter script.

## Install

Fedora:

```bash
sudo dnf install gcc make sqlite-devel libcurl-devel libarchive-devel elfutils-libelf-devel
```

Debian / Ubuntu:

```bash
sudo apt install gcc make libsqlite3-dev libcurl4-openssl-dev libarchive-dev libelf-dev
```

libcurl 7.85 or newer is required. Then build:

```bash
make            # binary: build/ctfforge
```

## Quick start

Run these from your CTF workspace. The examples assume `ctfforge` is on your `PATH`.

```bash
ctfforge import https://example.com/chall.zip -e picoCTF -c pwn -y 2026 -r host:1337
ctfforge list
ctfforge inspect 1
ctfforge template 1
cd "$(ctfforge path 1)"
python3 solve.py            # needs pwntools; add REMOTE for the remote target
```

After solving, run `ctfforge solve 1 -f 'CTF{...}'`.

## Commands

| Command | Purpose |
|---|---|
| `add -n NAME -e EVENT -c pwn\|rev -y YEAR -p PATH [-r HOST:PORT]` | Register an existing file or folder |
| `import URL [-n] [-e] [-c] [-y] [-r]` | Download, extract and register |
# CTFForge

A fast, local Capture The Flag (CTF) challenge manager and static ELF triage CLI written in C11.

## Features

- **Local SQLite tracking**: Store challenge metadata, status (`todo`, `wip`, `solved`), remote endpoints, notes, and flags in a single local database.
- **Automated archive ingestion**: Download and safely extract `.zip`, `.tar`, `.tar.gz`, and `.tgz` archives via `libcurl` and `libarchive`.
- **Static ELF triage (`libelf`)**: Automatically inspect architecture, endianness, PIE, NX, RELRO, stack canary, stripped status, interpreter, RUNPATH, risky imports, win symbols, and nearby `libc`/`ld`/`Dockerfile`.
- **Zero-friction exploit workflow**: Auto-executable (`+x`) permissions on detected ELF binaries, Git LFS pointer detection, one-command `solve.py`/`notes.md`/dummy `flag.txt` scaffolding, and integrated local/remote/GDB runner.

## Dependencies

- GCC or Clang (C11)
- `libsqlite3`
- `libcurl`
- `libarchive`
- `libelf` (`elfutils-libelf-devel` on Fedora/RHEL, `libelf-dev` on Debian/Ubuntu)

## Build & Installation

```bash
make                        # builds build/ctfforge
make install                # installs to ~/.local/bin/ctfforge
make uninstall              # removes ~/.local/bin/ctfforge
```
# CTFForge

A fast, local Capture The Flag (CTF) challenge manager and static ELF triage CLI written in C11.

## Features

- **Local SQLite tracking**: Store challenge metadata, status (`todo`, `wip`, `solved`), remote endpoints, notes, and flags in a single local database.
- **Automated archive & directory ingestion**: Download and safely extract `.zip`, `.tar`, `.tar.gz`, and `.tgz` archives via `libcurl` and `libarchive`, or bulk-import existing local challenge folders with `scan`.
- **Static ELF triage (`libelf`)**: Automatically inspect architecture, endianness, PIE, NX, RELRO, stack canary, stripped status, interpreter, RUNPATH, risky imports, win symbols, and nearby `libc`/`ld`/`Dockerfile`.
- **Zero-friction exploit workflow**: Auto-executable (`+x`) permissions on detected ELF binaries, Git LFS pointer detection, automatic `patchelf` binary patching (`patch`), one-command `solve.py`/`notes.md`/dummy `flag.txt` scaffolding, quick timestamped notes + `$EDITOR` integration (`note`), and integrated local/remote/GDB runner.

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

| Command | Description |
| :--- | :--- |
| `add -n NAME -e EVENT -c pwn\|rev -y YEAR -p PATH [-r REMOTE]` | Add a local challenge and auto-triage ELF |
| `import URL [-n NAME] [-e EVENT] [-c pwn\|rev] [-y YEAR] [-r REMOTE]` | Download, extract, and triage challenge |
| `scan DIR [-e EVENT] [-c pwn\|rev] [-y YEAR]` | Recursively scan and bulk-import local ELF challenges |
| `list [-c] [-y] [-s todo\|wip\|solved] [-e EVENT] [-x ELF] [--json] [KEYWORD...]` | List and filter |
| `show ID [--json]` | Show details |
| `edit ID [-n] [-e] [-c] [-y] [-p] [-s] [-f FLAG] [-r] [--notes TEXT]` | Change metadata |
| `note ID [TEXT...]` | Append timestamped note (syncs `notes.md`) or open in `$EDITOR` |
| `solve ID [-f FLAG] [--wip\|--undo]` | Update status |
| `inspect ID\|PATH` | Static ELF triage |
| `patch ID` | Copy binary to `<bin>_patched` and set local `ld`/`RPATH` via `patchelf` |
| `template ID [--force]` | Create `solve.py`, `notes.md`, and dummy `flag.txt` |
| `run ID [--remote] [--gdb]` | Run `solve.py` inside the challenge directory |
| `path ID [--bin]` | Print the challenge or binary path |
| `stats [--json]` | Solve statistics |
| `delete ID [--purge]` | Remove the entry, and optionally its files |

`--help` and `--version` are also available.

Without flags, `import` uses the file name, event `Imported Challenge`, category `pwn` and year `2025`.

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
ctfforge solve 1 -f 'CTF{pwned_123}'
ctfforge stats
```

## ELF triage & patching

`inspect` reports architecture, PIE, NX, RELRO, stack canary, stripped state, interpreter, RUNPATH, risky imports, "win" symbols, and nearby libc, loader and `Dockerfile`. `add`, `import`, and `scan` run triage automatically when they find an ELF, ensure executable permissions (`+x`), and warn if a file is an unfetched Git LFS pointer. `patch` duplicates the original binary to `<bin>_patched`, applies the local loader and `RPATH` via `patchelf`, and updates the database entry so `template` and `run` use the patched binary automatically.

## Data and files

- The database is `$XDG_DATA_HOME/ctfforge/ctfforge.db`, or `~/.local/share/ctfforge/ctfforge.db`.
- `import` saves into `./challenges/` under the **current directory**. Stored paths can be relative, so run commands from the same workspace.
- Flags are stored in plain text and appear in `--json` output. Check before sharing it.

## Safety

- Downloads are limited to HTTP/HTTPS, 10 redirects and 100 MiB.
- Extraction (`.zip`, `.tar`, `.tar.gz`, `.tgz`) rejects path traversal, links and special files. Limits are 1000 entries, 100 MiB per file and 256 MiB in total.
- `scan` skips symlinks and hidden directories, enforces a maximum recursion depth of 5, and rejects paths containing `..` or control characters.
- Terminal control characters are filtered from displayed text.
- `delete --purge` only removes paths under `./challenges/` that contain no symlinks or `.` / `..` components.

These checks do not make challenge binaries safe to run. `solve.py` and `ctfforge run` execute binaries locally, so use a VM or container for untrusted challenges.

## Development

```bash
make test                   # offline unit tests with ASan/UBSan
make test-integration       # needs internet
./tests/redirect_limit.sh   # redirect limit, local server
make clean
```

Source layout: `src/commands/` (one file per command), `src/storage.c` (SQLite), `src/ingest.c` (download and extraction), `src/elf_triage.c` (libelf), `include/`, `tests/`.

## License

MIT. See [LICENSE](LICENSE).
