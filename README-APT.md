# VEN and KEN

`ven` is a Python command-line tool for identifying and checking hashes and WPA/WPA2 capture data.
`ken` is an HTTP SQL injection detection tool for applications you own or are explicitly authorized to test.

## Disclaimer and authorized use

VEN and KEN are provided for educational purposes, learning in controlled labs, and security testing that you are explicitly authorized to perform. Use VEN only with hashes and network captures you own or are permitted to analyze. Use KEN only on applications and systems you own or have explicit permission to test, and stay within the agreed scope.

Do not use these tools to access someone else's account or network, obtain or use credentials without permission, scan or test third-party systems without authorization, bypass security controls, disrupt services, or access, change, or disclose data without permission. These are examples of misuse, not an exhaustive list. Educational intent or this disclaimer does not grant authorization or make unauthorized activity acceptable.

You are responsible for getting permission before testing and complying with applicable laws, policies, and scope limitations. The tools are provided as-is; the authors do not authorize or accept responsibility for misuse.

## Languages used

The active CLI is Python 3.10+ and provides the complete feature set.

## Features

- detect common hash formats automatically
- test hashes with wordlists or brute force
- process one hash or a file of hashes
- choose character sets and password lengths
- use multiple worker threads and request live progress
- parse WPA/WPA2 classic `.cap` handshakes and Hashcat `.hc22000` PMKID/EAPOL records
- check versions and update from Codeberg

## Supported formats

Supported hash formats:

- `am`
- `bcrypt`
- `yescrypt` (if the system `crypt` library supports it)
- `sha512crypt`
- `sha256crypt`
- `md5crypt`
- `md4`
- `md5`
- `sha1`
- `sha256`
- `sha384`
- `sha512`
- `pbkdf2-sha1`, `pbkdf2-sha256`, and `pbkdf2-sha512` encoded hashes

WPA/WPA2 uses PBKDF2-HMAC-SHA1 for key derivation. Bcrypt requires the optional Python `bcrypt` package; crypt-style formats depend on platform library support.

Supported WPA inputs are classic `.cap` pcap captures and Hashcat `.hc22000` files containing PMKID or EAPOL records. `.pcapng` and `.hccapx` are not supported.

## Install the full Python version

The Python version contains the complete feature set. Install Python 3.10 or newer, then clone and install it:

```bash
git clone https://codeberg.org/al-bert0/VEN.git
cd VEN
sudo ./install.sh
ven --help
```
##albert
After installation, `ven`, `ken`, `kenconsole`, and their uninstaller are available from your shell. Remove them with:

```bash
sudo uninstall ven
```

If Bash reports a stale path such as `/usr/bin/ven`, run `hash -r` once. Install the optional bcrypt package only when needed:

```bash
python3 -m pip install bcrypt
```

The same Linux installer also installs KEN as `ken` and its interactive console as `kenconsole`:

```bash
ken --help
ken --list-techniques
ken update
ken 'http://127.0.0.1:8000/item?id=1' --all
kenconsole
```

Detailed manuals are installed for both commands:

```bash
man ven
man ken
ven --version
ken --version
```

`ken update` and `ven update` fetch the latest files even when their version markers have not changed. Release versions remain manually controlled by `KEN_VERSION` and `VERSION`; each updater also copies its marker from the repository. To reinstall both tools and manuals from a checkout, run `sudo ./install.sh` from the repository root.

Use KEN only against systems you own or have permission to test. Its checks send SQLi-shaped requests and may create load or trigger application logging; the stacked-query probes are designed not to change database contents. Findings are indicators that require manual confirmation, not proof of exploitability. KEN supports GET query parameters, URL-encoded POST data, JSON POST bodies, selected query/body fields, REST path segments, custom headers, and cookies. It detects SQL injection signals only; it does not detect every vulnerability class or replace a comprehensive security test.

KEN's boolean checks compare paired true/false responses, including status codes, so a shared 404 response is not by itself treated as an injection finding. Its error checks inspect HTTP error bodies for database-specific signatures and ignore generic `error` text unless it indicates a recognized database error.

For JSON API endpoints, supply a JSON object and field explicitly, for example `ken https://staging.example.test/api/auth/login/ --method POST --json '{"username":"test@example.invalid","password":"dummy"}' --param username --techniques boolean,error`. For REST IDs, use `--path-param 1` with a URL such as `/api/courses/1/`. In the console, use `set url <url>`, `set method GET|POST`, `set data <key=value&...>`, `set json <JSON object>`, `set param <field>`, `set pathparam <existing path segment>`, `add header <Name:Value>`, `add cookie <Name=Value>`, `set techniques all`, and `scan`. `Ctrl+C` stops a scan. If a terminal keeps running an older command after installation, run `hash -r` and check `command -v ven` / `command -v ken`.

Use `ken 'https://staging.example.test/courses/5' --csrf` for a passive CSRF review. It only fetches the page and same-origin scripts; it does not submit forms. Results are heuristic and cannot fully assess authenticated browser state or dynamically rendered actions.

Use `ken 'https://staging.example.test/courses/5' --auth-audit` for passive login/session indicators. For interactive endpoint discovery, install optional Playwright/Chromium and launch `ken 'https://staging.example.test/courses/5' --browser`:

```bash
python3 -m pip install -r requirements-browser.txt
python3 -m playwright install chromium
ken 'https://staging.example.test/courses/5' --browser
```

The browser is visible and interactive. KEN reports navigations and fetch/XHR methods, response codes, and URLs with query values and embedded URL credentials redacted; path segments remain visible. It does not record request bodies, headers, cookie values, or tokens. It sends no automatic form submissions or injection payloads in browser mode.

On Windows, install Python 3.10 or newer, clone the repository, then run:

```cmd
ven.bat --help
ven.bat -d -f hash.txt -b
```

If the batch launcher cannot find Python, run `py -3 ven.py --help`. For bcrypt, use `py -3 -m pip install bcrypt`.

## Usage

Show all options by running `ven` with no arguments, or use `ven --help`:

```bash
ven
ven --help
```

Try the built-in wordlist against an MD5 hash:

```bash
./ven '5f4dcc3b5aa765d61d8327deb882cf99'
```

Use a wordlist:

```bash
./ven '5f4dcc3b5aa765d61d8327deb882cf99' -w wordlist.txt
```

Process multiple hashes or brute force a short test hash:

```bash
./ven -f hashes.txt -w wordlist.txt
./ven '0cc175b9c0f1b6a831c399e269772661' -b --charset abc --min-len 1 --max-len 3
```

After the Linux install above, brute-force digits against hashes in `hash.txt` with:

```bash
ven -d -f hash.txt -b
```

This uses the default lengths 4 through 6. Set `--min-len` and `--max-len` to change them.

Use `-j` / `--jobs` to set worker threads, and `--algo` to force a format. For WPA captures:

```bash
./ven -c handshake.cap -w wordlist.txt -j 4
./ven -c capture.hc22000 -w wordlist.txt -j 4
./ven -c handshake.cap -b -d --min-len 8 --max-len 8
```

Classic `.cap` input needs a supported WPA/WPA2 handshake; pass `--essid` if its network name is not captured and `--bssid` to select an AP. Press Enter during supported single-thread scans to print progress; Ctrl+C stops the run.

## Version

```bash
./ven --version
./ven update
```

`update` checks Codeberg for a newer version and attempts to update the local script.
The `VERSION` file is the release source of truth; increment it for each release. `ven update` installs both `ven.py` and the matching version marker. A fresh clone of the `main` branch contains the latest pushed release.

## Project source

- Codeberg: https://codeberg.org/al-bert0/VEN.git
