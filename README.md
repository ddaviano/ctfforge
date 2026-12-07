# CTFForge

**CTFForge** is a local CTF challenge manager written in C (C11). 
It aims to provide a fast, secure, and modular command-line interface for organizing, downloading, and managing local Capture The Flag (CTF) challenges, primarily focused on Pwn and Rev.

## Status: v0.8.0 (CTF Ready)

Features are being implemented incrementally as part of an ongoing C programming and cybersecurity learning project.

## Features

- [x] `list` command — show all challenges (filter by category, year, status, event, ELF summary, keyword, or `--json`)
- [x] `show <id>` — show challenge details (`--json` supported)
- [x] `add` — add a new challenge manually with `--remote` and auto ELF triage
- [x] `import <url>` — download, extract (zip/tar), auto-triage ELF, and add challenges with metadata flags
- [x] `edit`, `solve`, `delete`, `path`, `stats` — full CTF lifecycle, `--flag` recording, remote targets, and solve scoreboard
- [x] `inspect <id|path>` — static ELF protection, dangerous import sinks, win symbols, RUNPATH, and libc/Docker detection (`libelf`)
- [x] `template <id>` — generate pre-filled `solve.py` (host/port/libc/arch) & `notes.md`
- [x] SQLite database backend with schema v3 migration (Stored in `~/.local/share/ctfforge/`)
- [x] Security mitigations: Zip Slip/symlink/hardlink/bomb protection, Terminal Injection protection, Integer Overflow protection.

## Dependencies

Ensure you have the required libraries installed (example for Fedora):

```bash
sudo dnf install gcc make sqlite-devel libcurl-devel libarchive-devel elfutils-libelf-devel
```

## Build

```bash
make
```

## Usage

```bash
./build/ctfforge                          # Show help
./build/ctfforge --version                # Show version
./build/ctfforge list                     # List all challenges
./build/ctfforge list -c pwn              # Filter by category
./build/ctfforge list -y 2024             # Filter by year
./build/ctfforge show 1                   # Show challenge details
./build/ctfforge add -n "Name" -e "Event" -c pwn -y 2024 -p "path/to/file"
./build/ctfforge import [https://example.com/chall.zip](https://example.com/chall.zip)
```

## Testing

```bash
# Run offline unit tests (fast, no internet required)
make test

# Run integration tests (requires internet)
make test-integration
```

## License

This project is licensed under the MIT License - see the LICENSE file for details.
