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
| `list [-c] [-y] [-s todo\|wip\|solved] [-e EVENT] [-x ELF] [--json] [KEYWORD...]` | List and filter |
| `show ID [--json]` | Show details |
| `edit ID [-n] [-e] [-c] [-y] [-p] [-s] [-f FLAG] [-r] [--notes TEXT]` | Change metadata |
| `solve ID [-f FLAG] [--wip\|--undo]` | Update status |
| `inspect ID\|PATH` | Static ELF triage |
| `template ID [--force]` | Create `solve.py` and `notes.md` |
| `path ID [--bin]` | Print the challenge or binary path |
| `stats [--json]` | Solve statistics |
| `delete ID [--purge]` | Remove the entry, and optionally its files |

`--help` and `--version` are also available.

Without flags, `import` uses the file name, event `Imported Challenge`, category `pwn` and year `2025`.

## ELF triage

`inspect` reports architecture, PIE, NX, RELRO, stack canary, stripped state, interpreter, RUNPATH, risky imports, "win" symbols, and nearby libc, loader and `Dockerfile`. `add` and `import` run triage automatically when they find an ELF.

## Data and files

- The database is `$XDG_DATA_HOME/ctfforge/ctfforge.db`, or `~/.local/share/ctfforge/ctfforge.db`.
- `import` saves into `./challenges/` under the **current directory**. Stored paths can be relative, so run commands from the same workspace.
- Flags are stored in plain text and appear in `--json` output. Check before sharing it.

## Safety

- Downloads are limited to HTTP/HTTPS, 10 redirects and 100 MiB.
- Extraction (`.zip`, `.tar`, `.tar.gz`, `.tgz`) rejects path traversal, links and special files. Limits are 1000 entries, 100 MiB per file and 256 MiB in total.
- Terminal control characters are filtered from displayed text.
- `delete --purge` only removes paths under `./challenges/` that contain no symlinks or `.` / `..` components.

These checks do not make challenge binaries safe to run. `solve.py` executes the binary locally, so use a VM or container for untrusted challenges.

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
