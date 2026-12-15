# Chrome Unlocker

![Version](https://img.shields.io/badge/version-2.0.0-blue)
![Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20ARM64-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

**Version 2.0.0** | Windows x64 / ARM64 | MIT License

Chrome Unlocker is a post-exploitation tool that demonstrates a complete, in-memory bypass of Chromium's App-Bound Encryption (ABE). It uses direct-syscall reflective process hollowing to run a payload inside a legitimate, freshly created browser process, inheriting the identity and security context required by the browser's elevation service.

The tool is a maintained fork of [@xaitax's Chrome App-Bound Encryption Decryption project](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption) (forked from [@xaitax](https://github.com/xaitax)). The original research, injection design, and COM analysis remain his work; this fork adds broader browser coverage, Edge interface fallbacks, additional extractors, output formats, and a reworked CLI and console.

---

## What's New in 2.0.0

- Rebranded as **Chrome Unlocker** with a new banner, version line, and console layout.
- Added a complete Edge interface fallback chain: `IElevatorEdge3` (Edge 157+), then `IElevator2Edge` (144-156), then `IElevatorEdge` (older builds).
- Added Edge Copilot (`aster_app_bound_encrypted_key`) key extraction and display.
- Added `--json`, `--txt`, `--path`, and `--browser` options.
- Added autofill and browsing-history extraction for every supported browser.
- Default output moved to `.\output`; both JSON and TXT are written unless a format is selected.
- Removed banner lines from generated data files; outputs now contain data only.
- Added profile-level stats, a final run summary, and cleaner error/status output.
- Resolved Edge caller-path validation by keeping the injected payload in the browser install directory context.
- Release tooling and build script output updated for the new name and version.

---

## Features

### Data Extraction

| Data | Chrome | Chrome Beta | Brave | Edge | Avast |
| --- | --- | --- | --- | --- | --- |
| Cookies | Yes | Yes | Yes | Yes | Yes |
| Passwords (local) | Yes | Yes | Yes | Yes | Yes |
| Passwords (account-synced) | Yes | Yes | Yes | Yes | Yes |
| Payment cards / CVC | Yes | Yes | Yes | Yes | Yes |
| IBANs | Yes | Yes | Yes | No | Yes |
| Google OAuth tokens | Yes | Yes | Yes | No | No |
| Autofill entries | Yes | Yes | Yes | Yes | Yes |
| Browsing history | Yes | Yes | Yes | Yes | Yes |
| Browser fingerprint | Yes | Yes | Yes | Yes | Yes |

All encrypted values are decrypted with the browser's App-Bound master key via the browser's own COM elevation service. History and profile metadata are read directly from the corresponding SQLite databases.

### Stealth and Access

- Fileless payload delivered as a ChaCha20-encrypted, compile-time embedded byte array.
- Direct syscalls for process, memory, and handle operations; no hooked `VirtualAlloc`/`VirtualProtect` calls in the injection path.
- Hash-based syscall resolution (Hell's Gate) with no plaintext `Nt*`/`Zw*` names.
- Reflective DLL injection without `LoadLibrary`.
- PE header destruction after payload mapping.
- Browser-specific named-pipe naming to blend into normal IPC traffic.
- Process hollowing into a suspended browser process.
- Syscall-based handle duplication for locked SQLite databases, so browsers can stay running.
- No administrator privileges required.

### Output and Usability

- Processes every profile of every supported browser by default.
- `--browser` limits a run to one browser.
- JSON and/or plain-text output, selected independently.
- Default `.\output` directory or a custom path with `--path`.
- Optional fingerprint report and optional process termination with `--kill`.

---

## Browser Compatibility

The table below separates builds exercised against this release from builds expected to work through the shared Chromium/ABE code path. Official current versions were checked on 2026-12-15.

| Browser | Version | Verification status |
| --- | --- | --- |
| Google Chrome | 158.0.8127.108 | Extracted in 2.0.0 (test host). Official stable at release: 160.0.8195.19. |
| Microsoft Edge | 159.0.4402.55 | Extracted in 2.0.0, including `IElevatorEdge3` and Copilot key. Official stable at release: 159.0.4402.55. |
| Brave | 1.101.63 (Chromium 159.0.8154.59) | Shared Chromium/ABE path; not installed on the 2.0.0 test host. |
| Chrome Beta | 144+ | Separate CLSID/IID path present; not installed on the 2.0.0 test host. |
| Avast Secure Browser | 143.0.33371.147 | Last verified on this interface; not re-tested in 2.0.0. |

Version sources: Chrome version history API, Microsoft Edge enterprise updates API, and Brave GitHub releases (checked 2026-12-15). The Avast row reflects the last build verified by the project. Compatibility depends on the browser's published COM elevation interfaces and ABE layout. Chromium vendors can change either in any release. Treat versions above the verified rows as expected, not guaranteed, until tested.

Chrome 144+ uses `IElevator2` (or vendor-specific successors). Edge 157+ validates the caller path and requires the calling process to live under the browser installation directory; the injector already hosts the payload in the browser's own suspended process, satisfying this constraint.

---

## Requirements

- Windows 10 or Windows 11.
- x64 or ARM64 target. The injector and target browser must share an architecture.
- Visual Studio 2022 with the Desktop development with C++ workload, MSVC, and the matching Windows SDK.
- A Developer Command Prompt for Visual Studio for building.
- No admin rights and no external runtime dependencies are required to run the built executable.

---

## Build

1. Clone the repository:

```bat
git clone https://github.com/00nx/Chrome-App-Bound-Encryption-Bypass.git
```

2. Open a Developer Command Prompt for VS 2022.
3. Select the target architecture (`x64` or `arm64`).
4. From the repository root, run:

```bat
make.bat
```

`make.bat` builds the SQLite library, payload DLL, encryptor, encrypted payload, and the final injector. The output executable is `chrome_unlocker.exe` in the repository root.

The build runs from `build\` and leaves `build\chrome_decrypt.dll` and `build\chrome_decrypt.enc` alongside the executable. Intermediate objects, libraries, and the generated payload header are removed after a successful full build.

### Build targets

| Command | Result |
| --- | --- |
| `make.bat` | Full build |
| `make.bat build_target_only` | Payload and injector; expects `build\encryptor.exe` to exist |
| `make.bat build_encryptor_only` | Encryptor only |
| `make.bat clean` | Remove build artifacts and the executable |

### Release builds

GitHub Actions builds `chrome_unlocker_x64.exe` and `chrome_unlocker_arm64.exe` with the same script. Tagged pushes create a release archive. Built binaries are unsigned; Windows Defender or SmartScreen may scan or hold a newly copied executable briefly.

---

## Usage

```text
chrome_unlocker.exe [options]
```

Run it from an interactive terminal. The tool creates its own suspended browser host, so a browser does not need to be running beforehand.

### Options

| Option | Description |
| --- | --- |
| `-b, --browser <name>` | Process one browser: `chrome`, `chrome-beta`, `brave`, `edge`, `avast`, or `all`. A positional browser name also works. Default: all supported browsers. |
| `-j, --json` | Write JSON output. |
| `-t, --txt` | Write plain-text output. |
| `-p, --path <dir>` | Base output directory (also `-o`, `--output-path`). Default: `.\output`. |
| `-k, --kill` | Terminate running instances of the target browser first. |
| `-f, --fingerprint` | Write a browser fingerprint report. |
| `-v, --verbose` | Show injection and extraction diagnostics. |
| `-h, --help` | Show help. |

When neither `--json` nor `--txt` is given, both formats are written. Relative paths are resolved against the injector's working directory and passed to the payload as absolute paths.

### Examples

```powershell
# Every browser, both formats, default output
.\chrome_unlocker.exe

# Chrome only, JSON only, custom directory
.\chrome_unlocker.exe --browser chrome --json --path D:\extract

# Edge only, verbose, with fingerprint, after closing running browsers
.\chrome_unlocker.exe -b edge -v -f -k

# All browsers, text only
.\chrome_unlocker.exe all --txt
```

### Expected console behavior

```text
  ____ _   _ ____  ____  __  __ _____    _   _ _   _ _     ___   ____ _  _______ ____
 / ___| | | |  _ \|  _ \|  \/  | ____|  | | | | \ | | |   / _ \ / ___| |/ / ____|  _ \
| |   | |_| | |_) | |_) | |\/| |  _|    | | | |  \| | |  | | | | |   | ' /|  _| | |_) |
| |___|  _  |  _ <|  _ <| |  | | |___   | |_| | |\  | |__| |_| | |___| . \| |___|  _ <
 \____|_| |_|_| \_\_| \_\_|  |_|_____|   \___/|_| \_|_____\___/ \____|_|\_\_____|_| \_\

  v2.0.0  Chrome Unlocker
  Chromium App-Bound Encryption extraction  |  x64 / ARM64
  by @00nx (forked from @xaitax)

  ------------------------------------------------------------
  Chrome  158.0.8127.108
  ------------------------------------------------------------
  > Creating suspended host process
  > Waiting for payload
  > Extracting browser data

  [key] App-Bound Encryption key
        3FA14DC988A34C85BDB872159B739634CB7E56F8E34449C1494297B9B629D094

  [profile] Default
      Cookies           380
      Passwords         1
      Autofill          57
      History           291

  [+] Done: 380 cookies, 1 passwords, 57 autofill, 291 history (1 profile)
      Output: C:\path\to\output\Chrome

  [i] Finished: 1 extracted, 0 skipped, 0 failed
  [i] Output directory: C:\path\to\output
```

Progress rows are written as categories are completed. With `--verbose`, each injection stage and syscall result is shown below the status line.

---

## Output

Default base: `.\output`, resolved to an absolute path at run time.

Structure: `<base>\<Browser>\<Profile>\<data>.<json|txt>`

Example:

```text
output\
  Chrome\
    Default\
      cookies.json
      cookies.txt
      passwords.json
      passwords.txt
      autofill.json
      autofill.txt
      history.json
      history.txt
    Profile 1\
      ...
  Edge\
    Default\
      ...
```

- Cookie text files use Netscape format; cookie JSON files contain host, name, path, security flags, expiry, and value.
- Password, card, IBAN, token, autofill, and history text files use labelled blocks.
- JSON files are arrays of objects with no banner text.
- Only profiles with at least one source database are processed.
- Fingerprint output is `fingerprint.json` at the browser level when `--fingerprint` is used.
- A temporary `.temp` directory is used for locked database copies and removed after each profile.

No files are written for a category when it has no rows.

---

## Project Structure

```text
src\
  com\          COM interface stubs and the elevation-service client
  core\         Console, version, common helpers, obfuscation
  crypto\       AES-GCM, ChaCha20, key derivation
  injector\     CLI, browser discovery, process management, IPC server, injector
  payload\      Injected payload, extraction, fingerprint, handle duplication
  sys\          Direct syscall API, bootstrap reflective loader, trampolines
  tools\        Payload encryptor
libs\sqlite\    Vendored SQLite amalgamation
docs\           Research notes and technical write-ups
make.bat        Build script
```

---

## How It Works

1. The injector resolves syscall numbers from `ntdll.dll` and initializes its syscall engine.
2. The encrypted payload is decrypted in memory with build-derived keys.
3. A suspended browser process is created as the host.
4. The payload is mapped into the host via reflective injection using direct syscalls.
5. The payload connects to the injector over a browser-style named pipe and receives configuration.
6. Inside the browser process, the payload creates the browser's COM elevation object and decrypts the App-Bound master key.
7. Profiles are enumerated; databases are opened directly or copied through duplicated handles when locked.
8. Encrypted blobs are decrypted with AES-256-GCM, formatted, and written.
9. The payload exits, the pipe closes, and the host process is terminated.

For the full background, see [docs/RESEARCH.md](docs/RESEARCH.md) and the Edge and Chrome 144 interface analyses in `docs/`.

---

## Known Limitations

- ABE only. Browsers using legacy DPAPI-only key storage are reported as skipped.
- Encrypted data layout and COM interfaces are browser-version specific. New interface revisions can require code changes.
- Brave and Chrome Beta are not exercised on the 2.0.0 test host; their paths rely on shared Chromium behavior.
- Avast was last verified at 143.0.33371.147 and has not been re-tested against newer builds.
- IBANs and Google OAuth tokens are not present in every browser or profile.
- A profile can be skipped if its databases remain locked and handle duplication cannot obtain a readable copy.
- The host browser process is terminated after extraction; a previously running browser instance is only touched when `--kill` is used.
- Output is plaintext; protect the output directory accordingly.
- Built binaries are unsigned.
- ARM64 builds require an ARM64 browser of the same architecture.

---

## Troubleshooting

**"Architecture mismatch"**
Run the build matching the browser architecture. An x64 injector cannot load into an ARM64 browser, and vice versa.

**"Browser not found or not supported"**
Check the spelling of `--browser`; supported names are `chrome`, `chrome-beta`, `brave`, `edge`, and `avast`. The browser must be installed for the current user.

**No data extracted**
Confirm ABE is active for the profile (Local State contains `app_bound_encrypted_key`). Try `--kill` to release database locks. Check that the profile has cookies or other stored data.

**Browser stays open or the host remains**
The injector terminates its host process when extraction completes. If a run is interrupted, close the remaining suspended browser process manually.

**Newly copied executable will not start**
Wait for Defender/SmartScreen to finish scanning, then retry. Optionally unblock the file in file properties.

**Output path issues**
Use an absolute `--path` if running from a directory that the payload cannot resolve. The injector converts relative paths, but the target process runs with its own working directory.

---

## Version

Current release: **2.0.0**.

See [CHANGELOG.md](CHANGELOG.md) for release notes and prior history. Version metadata lives in `src/core/version.hpp`.

---

## Attribution and License

- Original project and research: Alexander "xaitax" Hagenah ([@xaitax](https://github.com/xaitax)).
- Fork maintenance and 2.0.0 changes: [@00nx](https://github.com/00nx).
- This fork is derived from the original project (forked from @xaitax) and keeps the original MIT license and copyright notice.

Licensed under the MIT License. See [LICENSE](LICENSE).
