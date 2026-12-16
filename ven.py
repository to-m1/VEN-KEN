#!/usr/bin/env python3
"""ven: a multi-format hash and WPA/WPA2 capture verification tool.

Supported formats (auto-detected from the hash string, or forced with --algo):
    am           custom format:  $am$<cost>$<salt><digest>
  bcrypt       $2a$ / $2b$ / $2y$   (needs: pip install bcrypt --break-system-packages)
    pbkdf2-sha1   Django / Passlib PBKDF2-HMAC-SHA1 encodings
    pbkdf2-sha256 Django / Passlib PBKDF2-HMAC-SHA256 encodings
    pbkdf2-sha512 Django / Passlib PBKDF2-HMAC-SHA512 encodings
  yescrypt     $y$        (needs the system's crypt library to support it)
  sha512crypt  $6$        (Linux /etc/shadow)
  sha256crypt  $5$        (Linux /etc/shadow)
  md5crypt     $1$        (Linux /etc/shadow, old)
  md4          32 hex chars, unsalted   (e.g. Windows NTLM is MD4 of UTF-16 password)
  md5          32 hex chars, unsalted
  sha1         40 hex chars, unsalted
  sha256       64 hex chars, unsalted
  sha384       96 hex chars, unsalted
  sha512   qrt    128 hex chars, unsalted

Raw hex hashes of length 32 are ambiguous (MD4 and MD5 are both 128 bits).
ven guesses MD5 by default for 32-char hex; pass --algo md4 to force MD4.

Usage:
  ven '<hash>'                           single hash, built-in wordlist
  ven -f hashes.txt -w wordlist.txt       many hashes from a file
  ven -f hashes.txt -b                    brute force, length 4-6, digits then lowercase
  ven -f hashes.txt -b --min-len 7 --max-len 8     start at length 7, stop at 8
  ven -f hashes.txt -b -d                 digits only: 0-9              (PINs)
  ven -f hashes.txt -b -l                 lowercase only: a-z
  ven -f hashes.txt -b -u                 uppercase only: A-Z
  ven -f hashes.txt -b -s                 special characters only
  ven -f hashes.txt -b -l -u              lowercase + uppercase, combine freely
  ven -f hashes.txt -b -d -l -u           letters + digits, no symbols
  ven -f hashes.txt -b -d -l -u -s        everything
  ven -f hashes.txt -b --charset abc123   or skip -d/-l/-u/-s and type your own literal set
  (while brute force is running, press Enter to print progress; Ctrl+C stops cleanly)
  ven -f hashes.txt --algo sha1           force the format instead of auto-detect

WPA/WPA2 inputs (PBKDF2-HMAC-SHA1):
  ven -c handshake.cap -w wordlist.txt            wordlist attack on a captured 4-way handshake
  ven -c handshake.cap -b -d --min-len 8          brute force (PBKDF2 is slow -- expect this to crawl)
  ven -c handshake.cap -w wordlist.txt --essid 'MyWiFi'        no beacon captured, name it yourself
  ven -c handshake.cap -w wordlist.txt --bssid AA:BB:CC:DD:EE:FF   pick a network out of several in the file
    ven -c capture.hc22000 -w wordlist.txt           Hashcat PMKID/EAPOL records
"""
import sys, os, time, struct, math, argparse, itertools, string, warnings, threading, hmac, hashlib, tempfile, subprocess, shutil, base64, importlib, ctypes, ctypes.util
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.request import urlopen
warnings.filterwarnings("ignore", category=DeprecationWarning)  # silence 'crypt' module notice
IS_WINDOWS = os.name == "nt"
_CRYPT_LOCK = threading.Lock()
APP_VERSION = "1.0.0"
try:
    _version_path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "VERSION")
    if os.path.exists(_version_path):
        with open(_version_path, "r", encoding="utf-8") as f:
            APP_VERSION = f.read().strip() or APP_VERSION
except Exception:
    pass
REMOTE_REPO = "https://codeberg.org/al-bert0/VEN.git"
REMOTE_RAW_BASE = "https://codeberg.org/al-bert0/VEN/raw/branch/main"


def _exit(code: int = 0) -> None:
    """End the process immediately, bypassing Python's normal interpreter
    shutdown. The progress-on-Enter listener is a background daemon thread
    blocked in input(); daemon threads are 'supposed to' be killed silently
    on exit, but a thread parked in a blocking syscall can still leave the
    process sitting there waiting for Ctrl+C instead of returning to the
    shell on its own. os._exit() ends things outright, no waiting."""
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    os._exit(code)

# ===================== live progress (press Enter while it runs) =====================
def _progress_listener(event: threading.Event):
    """Runs in a background thread. Every time the user presses Enter, sets event.
    A thread's exceptions never reach the main try/except, so anything other
    than a clean EOF just stops this thread quietly instead of printing its
    own traceback -- the progress feature is a nicety, never worth a crash."""
    while True:
        try:
            input()
        except EOFError:
            return
        except Exception:
            return
        event.set()

def start_progress_listener() -> threading.Event:
    event = threading.Event()
    # Only listen for Enter when stdin is a real terminal. If input is piped,
    # redirected, or there's no terminal at all, a background thread blocked
    # on input() can crash Python at shutdown -- and there's no one to press
    # Enter anyway, so the event is simply never set.
    try:
        if sys.stdin.isatty():
            threading.Thread(target=_progress_listener, args=(event,), daemon=True).start()
    except Exception:
        pass  # worst case: no live progress-on-Enter; the run itself is unaffected
    return event

# ===================== your own $am$ format =====================
_M = 0xFFFFFFFF
_PRIMES = [2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73,79,83,89,
           97,101,103,107,109,113,127,131]
_K  = [int((math.sqrt(p) % 1) * 2**32) for p in _PRIMES]
_IV = _K[:4]

def _rotl(x, n): return ((x << n) | (x >> (32 - n))) & _M

def _pad(data: bytes) -> bytes:
    n = len(data)
    data += b"\x80"
    data += b"\x00" * ((8 - len(data)) % 16)
    return data + struct.pack("<Q", n * 8)

def _compress(state, block):
    m = struct.unpack("<4I", block)
    a, b, c, d = state
    for i in range(32):
        f = (b & c) | (~b & d)
        a = (a + f + m[i % 4] + _K[i]) & _M
        a = _rotl(a, (i * 5 + 3) % 31 + 1)
        a = (a + b) & _M
        a, b, c, d = d, a, b, c
    return [(s + x) & _M for s, x in zip(state, (a, b, c, d))]

def _core(data: bytes) -> bytes:
    data, state = _pad(data), _IV
    for i in range(0, len(data), 16):
        state = _compress(state, data[i:i + 16])
    return struct.pack("<4I", *state)

def _stretch(password: bytes, salt: bytes, cost: int) -> bytes:
    h = _core(salt + password)
    for _ in range(2 ** cost):
        h = _core(h + salt + password)
    return h

# ===================== pure-Python MD4 (RFC 1320) =====================
def _md4(data: bytes) -> bytes:
    def F(x,y,z): return (x & y) | (~x & z)
    def G(x,y,z): return (x & y) | (x & z) | (y & z)
    def H(x,y,z): return x ^ y ^ z
    def lrot(x,n): return ((x << n) | (x >> (32 - n))) & 0xffffffff

    msg = bytearray(data)
    orig_bits = (8 * len(data)) & 0xffffffffffffffff
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack('<Q', orig_bits)

    h0,h1,h2,h3 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
    S1=[3,7,11,19]; S2=[3,5,9,13]; S3=[3,9,11,15]
    order2=[0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15]
    order3=[0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15]

    for ci in range(0, len(msg), 64):
        X = list(struct.unpack('<16I', bytes(msg[ci:ci+64])))
        A,B,C,D = h0,h1,h2,h3
        for i in range(16):
            s = S1[i % 4]
            A,B,C,D = D, lrot((A + F(B,C,D) + X[i]) & 0xffffffff, s), B, C
        for i in range(16):
            k, s = order2[i], S2[i % 4]
            A,B,C,D = D, lrot((A + G(B,C,D) + X[k] + 0x5A827999) & 0xffffffff, s), B, C
        for i in range(16):
            k, s = order3[i], S3[i % 4]
            A,B,C,D = D, lrot((A + H(B,C,D) + X[k] + 0x6ED9EBA1) & 0xffffffff, s), B, C
        h0 = (h0 + A) & 0xffffffff; h1 = (h1 + B) & 0xffffffff
        h2 = (h2 + C) & 0xffffffff; h3 = (h3 + D) & 0xffffffff
    return struct.pack('<4I', h0,h1,h2,h3)

# ===================== format detection =====================
_HEXSET = set("0123456789abcdefABCDEF")

def detect_format(stored: str) -> str:
    s = stored.strip()
    for tag, name in (("pbkdf2_sha1$", "pbkdf2-sha1"), ("pbkdf2_sha256$", "pbkdf2-sha256"),
                      ("pbkdf2_sha512$", "pbkdf2-sha512"), ("$pbkdf2-sha1$", "pbkdf2-sha1"),
                      ("$pbkdf2-sha256$", "pbkdf2-sha256"), ("$pbkdf2-sha512$", "pbkdf2-sha512")):
        if s.startswith(tag): return name
    if s.startswith("$am$"):   return "am"
    if s.startswith(("$2a$", "$2b$", "$2y$")): return "bcrypt"
    if s.startswith("$y$"):    return "yescrypt"
    if s.startswith("$6$"):    return "sha512crypt"
    if s.startswith("$5$"):    return "sha256crypt"
    if s.startswith("$1$"):    return "md5crypt"
    if s and all(c in _HEXSET for c in s):
        L = len(s)
        return {32: "md5", 40: "sha1", 64: "sha256",
                96: "sha384", 128: "sha512"}.get(L, "unknown")
    return "unknown"

# ===================== checker builder =====================
def _system_crypt_compat():
    """Use the platform libcrypt when Python's crypt module is unavailable.

    Some Linux Python builds (for example, minimal or embedded runtimes) do not
    include the stdlib 'crypt' module even though the underlying C library does.
    We still support sha256crypt/sha512crypt/md5crypt by calling libcrypt
    directly via ctypes in that case.
    """
    try:
        return importlib.import_module("crypt")
    except Exception:
        pass

    lib_name = ctypes.util.find_library("crypt")
    if not lib_name:
        return None
    try:
        lib = ctypes.CDLL(lib_name)
        lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        lib.crypt.restype = ctypes.c_char_p
    except Exception:
        return None

    def _compat_crypt(password: str, salt: str) -> str | None:
        try:
            with _CRYPT_LOCK:
                result = lib.crypt(password.encode("utf-8", "surrogateescape"),
                                   salt.encode("utf-8", "surrogateescape"))
                if result is None:
                    return None
                return result.decode("utf-8", "replace")
        except Exception:
            return None

    return _compat_crypt


def make_checker(stored: str, fmt: str):
    """Returns (check_fn(guess) -> bool, info_string, warning_or_None)."""
    stored = stored.strip()

    if fmt == "am":
        try:
            _, _tag, cost, rest = stored.split("$")
            salt, target, cost = bytes.fromhex(rest[:32]), bytes.fromhex(rest[32:]), int(cost)
        except (ValueError, IndexError):
            return None, None, f"malformed $am$ hash (expected $am$<cost>$<64 hex chars>): {stored[:50]}"
        return (lambda g: _stretch(g.encode(), salt, cost) == target,
                f"am, cost {cost} ({2**cost} rounds/guess)", None)

    if fmt == "bcrypt":
        try:
            import bcrypt
        except ImportError:
            install_hint = "pip install bcrypt" if IS_WINDOWS else "pip install bcrypt --break-system-packages"
            return None, None, "bcrypt format detected, but the 'bcrypt' library " \
                                f"isn't installed. Run: {install_hint}"
        except Exception as e:
            install_hint = "pip install --force-reinstall bcrypt" if IS_WINDOWS else \
                "pip install --force-reinstall bcrypt --break-system-packages"
            return None, None, f"bcrypt library is installed but failed to load ({e}); " \
                                f"try: {install_hint}"
        stored_b = stored.encode()
        def check(g):
            try: return bcrypt.checkpw(g.encode(), stored_b)
            except Exception: return False
        cost = stored.split("$")[2] if stored.count("$") >= 3 else "?"
        return check, f"bcrypt, cost {cost}", None

    if fmt in ("pbkdf2-sha1", "pbkdf2-sha256", "pbkdf2-sha512"):
        try:
            parts = stored.strip("$").split("$")
            if len(parts) != 4:
                raise ValueError("expected algorithm$rounds$salt$digest")
            tag, rounds_text, salt_text, digest_text = parts
            expected_tag = fmt.replace("-", "_") if tag.startswith("pbkdf2_") else fmt
            if tag != expected_tag:
                raise ValueError("algorithm tag does not match selected format")
            rounds = int(rounds_text)
            if not 1 <= rounds <= 100_000_000:
                raise ValueError("iteration count must be between 1 and 100000000")
            if tag.startswith("pbkdf2_"):
                salt = salt_text.encode("utf-8")
            else:
                salt = base64.b64decode(salt_text + "=" * (-len(salt_text) % 4), validate=True)
            expected = base64.b64decode(digest_text + "=" * (-len(digest_text) % 4), validate=True)
            if not expected or len(expected) > 128:
                raise ValueError("invalid digest length")
        except (ValueError, TypeError) as e:
            return None, None, f"malformed {fmt} hash: {e}"
        digest_name = fmt.removeprefix("pbkdf2-")
        def check(g):
            try:
                actual = hashlib.pbkdf2_hmac(digest_name, g.encode("utf-8"), salt, rounds, len(expected))
                return hmac.compare_digest(actual, expected)
            except Exception:
                return False
        return check, f"{fmt}, {rounds} iterations", None

    if fmt in ("yescrypt", "sha512crypt", "sha256crypt", "md5crypt"):
        crypt = None
        try:
            crypt = importlib.import_module("crypt")
        except ImportError:
            try:
                crypt = importlib.import_module("legacycrypt")
            except ImportError:
                crypt = _system_crypt_compat()
        except Exception as e:
            return None, None, f"{fmt}: the system 'crypt' module failed to load ({e})"

        if crypt is None:
            if IS_WINDOWS:
                return None, None, f"{fmt} is Linux-only here because the 'crypt' module is unavailable on Windows; " \
                                    "run this on Linux or try a different hash type."
            return None, None, f"{fmt} needs a system crypt implementation, which is unavailable here; " \
                                "install legacycrypt or run on a recent Linux with libcrypt available."

        def check(g):
            try:
                if hasattr(crypt, "crypt"):
                    return crypt.crypt(g, stored) == stored
                return crypt(g, stored) == stored
            except Exception:
                return False

        # sanity check: does this libc actually support the algorithm?
        # glibc returns None OR a '*'-prefixed failure token (e.g. '*0') when a
        # scheme id isn't recognized, instead of raising an exception.
        try:
            probe = crypt.crypt("probe", stored) if hasattr(crypt, "crypt") else crypt("probe", stored)
        except Exception:
            probe = None
        unsupported = probe is None or (isinstance(probe, str) and probe.startswith("*"))
        warn = None if not unsupported else \
            f"warning: this system's C library may not support {fmt}; " \
            "every guess may silently fail. Try running this on a recent Linux (e.g. Kali)."
        return check, f"{fmt} (via system crypt library)", warn

    if fmt in ("md4", "md5", "sha1", "sha256", "sha384", "sha512"):
        target = stored.lower()
        if fmt == "md4":
            def check(g):
                try: return _md4(g.encode()).hex() == target
                except Exception: return False
        else:
            def check(g):
                try: return hashlib.new(fmt, g.encode()).hexdigest() == target
                except Exception: return False
        note = " (ambiguous with md4 -- pass --algo md4 to try that instead)" if fmt == "md5" else ""
        return check, f"{fmt}, unsalted, single round{note}", None

    return None, None, f"could not identify hash format for: {stored[:50]}"

# ===================== wordlist / brute-force drivers =====================
DEFAULT_WORDS = ["123456","password","qwerty","letmein","admin","welcome",
                  "monkey","dragon","mypassword","iloveyou","sunshine",
                  "football","princess","trustno1","hunter2"]

class VenError(Exception):
    """A clean, user-facing problem. Caught at the top level and printed as
    'error: ...' with no Python traceback, no matter where it's raised from."""
    pass

def load_lines(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return [line.rstrip("\n") for line in f if line.strip()]
    except FileNotFoundError:
        raise VenError(f"file not found: '{path}'")
    except IsADirectoryError:
        raise VenError(f"'{path}' is a directory, not a file")
    except PermissionError:
        raise VenError(f"permission denied reading '{path}' (try: chmod +r {path})")
    except OSError as e:
        raise VenError(f"could not read '{path}': {e.strerror or e}")

def read_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        raise VenError(f"file not found: '{path}'")
    except IsADirectoryError:
        raise VenError(f"'{path}' is a directory, not a file")
    except PermissionError:
        raise VenError(f"permission denied reading '{path}' (try: chmod +r {path})")
    except OSError as e:
        raise VenError(f"could not read '{path}': {e.strerror or e}")

def parse_mac(s: str) -> bytes:
    cleaned = s.replace(":", "").replace("-", "")
    try:
        b = bytes.fromhex(cleaned)
    except ValueError:
        raise VenError(f"'{s}' doesn't look like a MAC address (expected e.g. AA:BB:CC:DD:EE:FF)")
    if len(b) != 6:
        raise VenError(f"'{s}' doesn't look like a MAC address (expected 6 bytes, got {len(b)})")
    return b

CHARSET_PRESETS = {
    "digits":  string.digits,                                             # 0123456789
    "lower":   string.ascii_lowercase,                                    # a-z
    "upper":   string.ascii_uppercase,                                    # A-Z
    "letters": string.ascii_lowercase + string.ascii_uppercase,           # a-z, A-Z
    "alnum":   string.digits + string.ascii_lowercase + string.ascii_uppercase,
    "special": string.punctuation,                                        # !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
    "all":     string.digits + string.ascii_lowercase + string.ascii_uppercase + string.punctuation,
}

def resolve_charset(value: str) -> str:
    """Expand preset name(s) like 'digits' or 'lower,special' into real characters.
    Anything not matching a known preset name is used literally, so a custom
    string like --charset abc123 still works exactly as before."""
    parts = [p.strip() for p in value.split(",")]
    if all(p in CHARSET_PRESETS for p in parts):
        seen, result = set(), ""
        for p in parts:
            for ch in CHARSET_PRESETS[p]:
                if ch not in seen:
                    seen.add(ch)
                    result += ch
        return result
    return value

def brute_force_guesses(charset: str, min_len: int, max_len: int):
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)

def _split_wordlist(wordlist: list[str], jobs: int) -> list[list[str]]:
    if jobs <= 1 or not wordlist:
        return [wordlist]
    jobs = min(jobs, len(wordlist))
    chunk_size = max(1, (len(wordlist) + jobs - 1) // jobs)
    return [wordlist[i:i + chunk_size] for i in range(0, len(wordlist), chunk_size)]

def _scan_wordlist_chunk(check, words: list[str]):
    for word in words:
        if check(word):
            return word
    return None

def crack_one(stored: str, wordlist: list[str], algo: str | None, label: str | None = None,
              jobs: int = 1):
    tag = f"[{label}] " if label else ""
    fmt = algo or detect_format(stored)
    check, info, warn = make_checker(stored, fmt)
    if check is None:
        print(f"{tag}[skip] {warn}")
        return None
    if warn: print(f"{tag}{warn}")
    print(f"{tag}target : {stored.strip()}")
    print(f"{tag}format : {info}   words: {len(wordlist)}   (press Enter any time for progress)")
    if jobs > 1:
        print(f"{tag}using {min(jobs, len(wordlist))} worker threads")
        chunks = _split_wordlist(wordlist, jobs)
        t0 = time.time()
        with ThreadPoolExecutor(max_workers=min(jobs, len(chunks))) as pool:
            futures = [pool.submit(_scan_wordlist_chunk, check, chunk) for chunk in chunks]
            for future in as_completed(futures):
                word = future.result()
                if word is not None:
                    dt = time.time() - t0
                    rate = len(wordlist) / dt if dt > 0 else float("inf")
                    print(f"{tag}CRACKED in {dt:.3f}s ({rate:.1f} g/s): password = '{word}'")
                    for f in futures:
                        if not f.done():
                            f.cancel()
                    return word
        dt = time.time() - t0
        print(f"{tag}not found ({dt:.3f}s, {len(wordlist)} guesses)")
        return None
    progress = start_progress_listener()
    t0 = time.time()
    i = 0
    try:
        for i, word in enumerate(wordlist, 1):
            if progress.is_set():
                progress.clear()
                dt = time.time() - t0
                rate = i / dt if dt > 0 else 0
                print(f"{tag}  ... {i:,}/{len(wordlist):,} words tried, {dt:.1f}s elapsed ({rate:,.0f} g/s)")
            if check(word):
                dt = time.time() - t0
                rate = i / dt if dt > 0 else float("inf")
                print(f"{tag}CRACKED after {i} guesses in {dt:.3f}s ({rate:.1f} g/s): password = '{word}'")
                return word
    except KeyboardInterrupt:
        dt = time.time() - t0
        rate = i / dt if dt > 0 else 0
        print(f"\n{tag}stopped by user after {i:,} guesses in {dt:.1f}s ({rate:,.0f} g/s)")
        raise SystemExit(130)
    print(f"{tag}not found ({time.time()-t0:.3f}s, {len(wordlist)} guesses)")
    return None

def crack_one_bruteforce(stored: str, algo: str | None, charset: str, min_len: int,
                          max_len: int, label: str | None = None):
    tag = f"[{label}] " if label else ""
    fmt = algo or detect_format(stored)
    check, info, warn = make_checker(stored, fmt)
    if check is None:
        print(f"{tag}[skip] {warn}")
        return None
    if warn: print(f"{tag}{warn}")
    total = sum(len(charset) ** n for n in range(min_len, max_len + 1))
    print(f"{tag}target  : {stored.strip()}")
    print(f"{tag}format  : {info}")
    print(f"{tag}charset : '{charset}' ({len(charset)} chars), lengths {min_len}-{max_len} "
          f"(up to {total:,} guesses)   (press Enter any time for progress)")
    progress = start_progress_listener()
    t0 = time.time()
    i, cur_len = 0, min_len
    try:
        for guess in brute_force_guesses(charset, min_len, max_len):
            if len(guess) != cur_len:
                cur_len = len(guess)
                print(f"{tag}  trying length {cur_len}...")
            i += 1
            if progress.is_set():
                progress.clear()
                dt = time.time() - t0
                rate = i / dt if dt > 0 else 0
                pct = 100 * i / total if total else 0
                print(f"{tag}  ... {i:,}/{total:,} guesses ({pct:.2f}%), length {cur_len}, "
                      f"{dt:.1f}s elapsed ({rate:,.0f} g/s), currently on '{guess}'")
            if check(guess):
                dt = time.time() - t0
                rate = i / dt if dt > 0 else float("inf")
                print(f"{tag}CRACKED after {i:,} guesses in {dt:.3f}s ({rate:.1f} g/s): password = '{guess}'")
                return guess
    except KeyboardInterrupt:
        dt = time.time() - t0
        rate = i / dt if dt > 0 else 0
        print(f"\n{tag}stopped by user after {i:,} guesses in {dt:.1f}s ({rate:,.0f} g/s), "
              f"was on length {cur_len}")
        raise SystemExit(130)
    print(f"{tag}not found after {i:,} guesses ({time.time()-t0:.3f}s)")
    return None

# ===================== WPA/WPA2 handshake cracking (.cap files) =====================
# Parses a classic (non-pcapng) pcap capture for an 802.11 4-way handshake,
# then checks candidate passphrases the same way aircrack-ng/hashcat mode
# 22000 do: PBKDF2-HMAC-SHA1 -> PMK, the 802.11i PRF-512 -> PTK, then an
# HMAC over the EAPOL frame -> MIC, compared against the MIC actually seen
# on the wire. Supports plain 802.11 (linktype 105), radiotap (127), and
# the common 144-byte Prism header (119) -- what airodump-ng/hcxdumptool
# normally produce. pcapng isn't supported; convert it first.

def _read_pcap_packets(data: bytes):
    if len(data) < 24:
        raise VenError("not a valid pcap file (too short to hold a header)")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        e = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        e = ">"
    elif magic.startswith(b"\x0a\x0d\x0d\x0a"):
        raise VenError("that's a pcapng file, not classic pcap -- convert it first, e.g.: "
                        "tshark -F pcap -r in.pcapng -w out.cap")
    else:
        raise VenError("not a recognized pcap file (unexpected header bytes)")
    try:
        _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(e + "HHiIII", data[4:24])
    except struct.error:
        raise VenError("not a valid pcap file (truncated header)")
    if linktype not in (105, 127, 119):
        raise VenError(f"unsupported pcap link-layer type {linktype} -- ven reads 802.11 "
                        "captures (type 105 plain, 127 radiotap, 119 prism)")
    packets, offset = [], 24
    while offset + 16 <= len(data):
        try:
            _ts, _tu, incl_len, _orig = struct.unpack(e + "IIII", data[offset:offset + 16])
        except struct.error:
            break
        offset += 16
        pkt = data[offset:offset + incl_len]
        offset += incl_len
        if len(pkt) < incl_len:
            break
        packets.append(pkt)
    return linktype, packets

def _strip_link_header(linktype: int, pkt: bytes):
    if linktype == 105:
        return pkt
    if linktype == 127:
        if len(pkt) < 4:
            return None
        rt_len = struct.unpack("<H", pkt[2:4])[0]
        return pkt[rt_len:] if rt_len <= len(pkt) else None
    if linktype == 119:
        return pkt[144:] if len(pkt) >= 144 else None
    return None

def _parse_80211_header(frame: bytes):
    if len(frame) < 24:
        return None
    try:
        fc = struct.unpack("<H", frame[0:2])[0]
    except struct.error:
        return None
    ftype, subtype = (fc >> 2) & 0x3, (fc >> 4) & 0xF
    to_ds, from_ds = (fc >> 8) & 0x1, (fc >> 9) & 0x1
    addr1, addr2, addr3 = frame[4:10], frame[10:16], frame[16:22]
    offset = 24
    if to_ds and from_ds:
        offset += 6  # addr4 present; we don't need its value here
    if ftype == 2 and (subtype & 0x08):
        offset += 2  # QoS control field
    if offset > len(frame):
        return None
    return {"type": ftype, "subtype": subtype, "to_ds": to_ds, "from_ds": from_ds,
            "addr1": addr1, "addr2": addr2, "body": frame[offset:]}

def _extract_ssid_from_mgmt(body: bytes):
    if len(body) < 12:
        return None
    tags, i = body[12:], 0
    while i + 2 <= len(tags):
        tag_num, tag_len = tags[i], tags[i + 1]
        val = tags[i + 2:i + 2 + tag_len]
        if tag_num == 0 and len(val) == tag_len:
            try: return val.decode("utf-8")
            except UnicodeDecodeError: return val.decode("latin-1", errors="replace")
        i += 2 + tag_len
    return None

def _extract_eapol(body: bytes):
    if len(body) < 8 or body[0:3] != b"\xaa\xaa\x03":
        return None
    if struct.unpack(">H", body[6:8])[0] != 0x888E:
        return None
    return body[8:]

def _parse_eapol_key(eapol: bytes):
    if len(eapol) < 4:
        return None
    etype = eapol[1]
    if etype != 3:
        return None
    body = eapol[4:]
    if len(body) < 95:
        return None
    return {
        "eapol_full": eapol,
        "key_info": struct.unpack(">H", body[1:3])[0],
        "key_nonce": body[13:45],
        "key_mic": body[77:93],
    }

def _pbkdf2_pmk(passphrase: str, ssid: str | bytes) -> bytes:
    ssid_bytes = ssid if isinstance(ssid, bytes) else ssid.encode("utf-8", "ignore")
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode("utf-8", "ignore"),
                                ssid_bytes, 4096, 32)

def _prf512(key: bytes, a: bytes, b: bytes) -> bytes:
    r, i = b"", 0
    while len(r) < 64:
        r += hmac.new(key, a + b"\x00" + b + bytes([i]), hashlib.sha1).digest()
        i += 1
    return r[:64]

def _mic_for(passphrase: str, ssid: str | bytes, ap: bytes, sta: bytes, anonce: bytes, snonce: bytes,
             eapol_frame: bytes, descriptor_version: int) -> bytes:
    pmk = _pbkdf2_pmk(passphrase, ssid)
    lo_mac, hi_mac = (ap, sta) if ap < sta else (sta, ap)
    lo_n, hi_n = (anonce, snonce) if anonce < snonce else (snonce, anonce)
    ptk = _prf512(pmk, b"Pairwise key expansion", lo_mac + hi_mac + lo_n + hi_n)
    kck = ptk[:16]
    mic_offset = 4 + 77  # 4-byte EAPOL header + offset of the MIC field within the key body
    zeroed = eapol_frame[:mic_offset] + b"\x00" * 16 + eapol_frame[mic_offset + 16:]
    algo = hashlib.md5 if descriptor_version == 1 else hashlib.sha1  # 1=WPA/TKIP, 2=WPA2/AES (common case)
    return hmac.new(kck, zeroed, algo).digest()[:16]

def load_handshake(path: str, essid_override: str | None, bssid_override: bytes | None):
    """Parses a .cap file and returns (ssid, handshake_dict) for one pairwise
    4-way handshake, raising VenError with a clear reason if none is usable."""
    linktype, raw_packets = _read_pcap_packets(read_bytes(path))
    ssid_by_bssid, m1s, handshakes = {}, {}, []
    for pkt in raw_packets:
        frame = _strip_link_header(linktype, pkt)
        if not frame:
            continue
        hdr = _parse_80211_header(frame)
        if not hdr:
            continue
        if hdr["type"] == 0 and hdr["subtype"] in (8, 5):  # beacon / probe response
            ssid = _extract_ssid_from_mgmt(hdr["body"])
            if ssid is not None:
                ssid_by_bssid[hdr["addr2"]] = ssid
            continue
        if hdr["type"] != 2:
            continue
        eapol = _extract_eapol(hdr["body"])
        if eapol is None:
            continue
        key = _parse_eapol_key(eapol)
        if key is None:
            continue
        ki = key["key_info"]
        if not (ki & 0x08):  # must be a Pairwise key, not Group
            continue
        ack, mic_flag, secure = bool(ki & 0x80), bool(ki & 0x100), bool(ki & 0x200)
        if ack and not mic_flag and not secure:                      # Message 1: AP -> STA
            m1s[(hdr["addr2"], hdr["addr1"])] = key["key_nonce"]
        elif (not ack) and mic_flag and not secure:                  # Message 2: STA -> AP
            ap, sta = hdr["addr1"], hdr["addr2"]
            anonce = m1s.get((ap, sta))
            if anonce is None:
                continue
            handshakes.append({"ap": ap, "sta": sta, "anonce": anonce, "snonce": key["key_nonce"],
                                "mic": key["key_mic"], "eapol_full": key["eapol_full"],
                                "descriptor_version": ki & 0x7})

    if not handshakes:
        raise VenError(f"no complete WPA handshake (message 1 + message 2) found in '{path}'")
    if bssid_override:
        handshakes = [h for h in handshakes if h["ap"] == bssid_override]
        if not handshakes:
            raise VenError(f"no handshake found for BSSID {bssid_override.hex(':')}")
    hs = handshakes[0]
    if len(handshakes) > 1:
        print(f"found {len(handshakes)} handshakes in the capture; using the first "
              f"(AP {hs['ap'].hex(':')}) -- pass --bssid to pick a different one")
    ssid = essid_override or ssid_by_bssid.get(hs["ap"])
    if ssid is None:
        raise VenError("couldn't find the network name (SSID) in the capture -- pass it "
                        "explicitly with --essid 'NetworkName'")
    return ssid, hs

def _scan_wpa_wordlist_chunk(words: list[str], ssid: str, hs: dict, descriptor_version: int):
    for word in words:
        if not (8 <= len(word) <= 63):
            continue
        mic = _mic_for(word, ssid, hs["ap"], hs["sta"], hs["anonce"], hs["snonce"],
                       hs["eapol_full"], descriptor_version)
        if mic == hs["mic"]:
            return word
    return None

def crack_cap(path: str, wordlist: list[str], essid_override: str | None = None,
              bssid_override: bytes | None = None, jobs: int = 1):
    ssid, hs = load_handshake(path, essid_override, bssid_override)
    print(f"network : {ssid!r}  (BSSID {hs['ap'].hex(':')}, client {hs['sta'].hex(':')})")
    print(f"format  : WPA{'2' if hs['descriptor_version'] != 1 else ''} handshake, "
          f"words: {len(wordlist)}   (press Enter any time for progress -- "
          "PBKDF2 is inherently slow, this can take a while)")
    if jobs > 1:
        print(f"using {min(jobs, len(wordlist))} worker threads")
        t0 = time.time()
        chunks = _split_wordlist(wordlist, jobs)
        with ThreadPoolExecutor(max_workers=min(jobs, len(chunks))) as pool:
            futures = [pool.submit(_scan_wpa_wordlist_chunk, chunk, ssid, hs, hs["descriptor_version"]) for chunk in chunks]
            for future in as_completed(futures):
                word = future.result()
                if word is not None:
                    dt = time.time() - t0
                    rate = len(wordlist) / dt if dt > 0 else float("inf")
                    print(f"CRACKED in {dt:.3f}s ({rate:.1f} g/s): password = '{word}'")
                    for f in futures:
                        if not f.done():
                            f.cancel()
                    return word
        dt = time.time() - t0
        print(f"not found ({dt:.3f}s, {len(wordlist)} words tried)")
        return None
    progress = start_progress_listener()
    t0, i = time.time(), 0
    try:
        for i, word in enumerate(wordlist, 1):
            if progress.is_set():
                progress.clear()
                dt = time.time() - t0
                rate = i / dt if dt > 0 else 0
                print(f"  ... {i:,}/{len(wordlist):,} words tried, {dt:.1f}s elapsed ({rate:,.1f} g/s)")
            if not (8 <= len(word) <= 63):
                continue  # WPA-PSK passphrases are always 8-63 characters
            mic = _mic_for(word, ssid, hs["ap"], hs["sta"], hs["anonce"], hs["snonce"],
                            hs["eapol_full"], hs["descriptor_version"])
            if mic == hs["mic"]:
                dt = time.time() - t0
                rate = i / dt if dt > 0 else float("inf")
                print(f"CRACKED after {i:,} guesses in {dt:.3f}s ({rate:.1f} g/s): password = '{word}'")
                return word
    except KeyboardInterrupt:
        dt = time.time() - t0
        rate = i / dt if dt > 0 else 0
        print(f"\nstopped by user after {i:,} guesses in {dt:.1f}s ({rate:,.1f} g/s)")
        raise SystemExit(130)
    print(f"not found ({time.time()-t0:.3f}s, {len(wordlist)} words tried)")
    return None

def _parse_hc22000(path: str, bssid_override: bytes | None = None) -> list[dict]:
    records = []
    for line_number, line in enumerate(load_lines(path), 1):
        fields = line.split("*")
        if len(fields) < 6 or fields[0] != "WPA":
            continue
        try:
            record_type = fields[1]
            if record_type == "01":
                record = {
                    "type": "pmkid",
                    "pmkid": bytes.fromhex(fields[2]),
                    "ap": parse_mac(fields[3]),
                    "sta": parse_mac(fields[4]),
                    "ssid": bytes.fromhex(fields[5]),
                }
                if len(record["pmkid"]) != 16:
                    raise ValueError("PMKID must be 16 bytes")
            elif record_type == "02" and len(fields) >= 9:
                record = {
                    "type": "eapol",
                    "mic": bytes.fromhex(fields[2]),
                    "ap": parse_mac(fields[3]),
                    "sta": parse_mac(fields[4]),
                    "ssid": bytes.fromhex(fields[5]),
                    "anonce": bytes.fromhex(fields[6]),
                    "eapol": bytes.fromhex(fields[7]),
                }
                if len(record["mic"]) != 16 or len(record["anonce"]) != 32 or len(record["eapol"]) < 99:
                    raise ValueError("invalid EAPOL record field length")
                record["snonce"] = record["eapol"][17:49]
                record["descriptor_version"] = struct.unpack(">H", record["eapol"][5:7])[0] & 7
            else:
                continue
        except (ValueError, IndexError) as e:
            raise VenError(f"malformed hc22000 record on line {line_number}: {e}")
        if bssid_override is None or record["ap"] == bssid_override:
            records.append(record)
    if not records:
        suffix = f" for BSSID {bssid_override.hex(':')}" if bssid_override else ""
        raise VenError(f"no supported WPA PMKID/EAPOL records found in '{path}'{suffix}")
    return records

def _check_hc22000_candidate(candidate: str, records: list[dict]) -> bool:
    if not (8 <= len(candidate) <= 63):
        return False
    for record in records:
        pmk = _pbkdf2_pmk(candidate, record["ssid"])
        if record["type"] == "pmkid":
            calculated = hmac.new(pmk, b"PMK Name" + record["ap"] + record["sta"], hashlib.sha1).digest()[:16]
            if hmac.compare_digest(calculated, record["pmkid"]):
                return True
        elif record["descriptor_version"] in (1, 2):
            calculated = _mic_for(candidate, record["ssid"], record["ap"], record["sta"],
                                   record["anonce"], record["snonce"], record["eapol"],
                                   record["descriptor_version"])
            if hmac.compare_digest(calculated, record["mic"]):
                return True
    return False

def _scan_hc22000_chunk(words: list[str], records: list[dict]):
    for word in words:
        if _check_hc22000_candidate(word, records):
            return word
    return None

def crack_hc22000(path: str, wordlist: list[str], jobs: int = 1,
                  bssid_override: bytes | None = None, charset: str | None = None,
                  min_len: int = 4, max_len: int = 6):
    records = _parse_hc22000(path, bssid_override)
    print(f"format  : Hashcat hc22000, {len(records)} WPA record(s)")
    if charset is not None:
        total = sum(len(charset) ** n for n in range(min_len, max_len + 1))
        print(f"charset : '{charset}' ({len(charset)} chars), lengths {min_len}-{max_len} ({total:,} guesses)")
        for index, guess in enumerate(brute_force_guesses(charset, min_len, max_len), 1):
            if _check_hc22000_candidate(guess, records):
                print(f"CRACKED after {index:,} guesses: password = '{guess}'")
                return guess
        print(f"not found after {total:,} guesses")
        return None
    print(f"words   : {len(wordlist)}   threads: {jobs}")
    if jobs > 1:
        chunks = _split_wordlist(wordlist, jobs)
        with ThreadPoolExecutor(max_workers=min(jobs, len(chunks))) as pool:
            futures = [pool.submit(_scan_hc22000_chunk, chunk, records) for chunk in chunks]
            for future in as_completed(futures):
                word = future.result()
                if word is not None:
                    print(f"CRACKED: password = '{word}'")
                    for pending in futures:
                        pending.cancel()
                    return word
    else:
        word = _scan_hc22000_chunk(wordlist, records)
        if word is not None:
            print(f"CRACKED: password = '{word}'")
            return word
    print(f"not found ({len(wordlist)} words tried)")
    return None

def crack_cap_bruteforce(path: str, charset: str, min_len: int, max_len: int,
                          essid_override: str | None = None, bssid_override: bytes | None = None):
    ssid, hs = load_handshake(path, essid_override, bssid_override)
    total = sum(len(charset) ** n for n in range(min_len, max_len + 1))
    print(f"network : {ssid!r}  (BSSID {hs['ap'].hex(':')}, client {hs['sta'].hex(':')})")
    print(f"format  : WPA{'2' if hs['descriptor_version'] != 1 else ''} handshake")
    print(f"charset : '{charset}' ({len(charset)} chars), lengths {min_len}-{max_len} "
          f"(up to {total:,} guesses -- PBKDF2 is slow, expect this to take a long time)")
    progress = start_progress_listener()
    t0, i, cur_len = time.time(), 0, min_len
    try:
        for guess in brute_force_guesses(charset, min_len, max_len):
            if len(guess) != cur_len:
                cur_len = len(guess)
                print(f"  trying length {cur_len}...")
            i += 1
            if progress.is_set():
                progress.clear()
                dt = time.time() - t0
                rate = i / dt if dt > 0 else 0
                pct = 100 * i / total if total else 0
                print(f"  ... {i:,}/{total:,} guesses ({pct:.4f}%), length {cur_len}, "
                      f"{dt:.1f}s elapsed ({rate:,.1f} g/s)")
            mic = _mic_for(guess, ssid, hs["ap"], hs["sta"], hs["anonce"], hs["snonce"],
                            hs["eapol_full"], hs["descriptor_version"])
            if mic == hs["mic"]:
                dt = time.time() - t0
                rate = i / dt if dt > 0 else float("inf")
                print(f"CRACKED after {i:,} guesses in {dt:.3f}s ({rate:.1f} g/s): password = '{guess}'")
                return guess
    except KeyboardInterrupt:
        dt = time.time() - t0
        rate = i / dt if dt > 0 else 0
        print(f"\nstopped by user after {i:,} guesses in {dt:.1f}s ({rate:,.1f} g/s), was on length {cur_len}")
        raise SystemExit(130)
    print(f"not found after {i:,} guesses ({time.time()-t0:.3f}s)")
    return None

# ===================== CLI =====================
ALGO_CHOICES = ["auto","am","bcrypt","pbkdf2-sha1","pbkdf2-sha256","pbkdf2-sha512",
                 "yescrypt","sha512crypt","sha256crypt",
                 "md5crypt","md4","md5","sha1","sha256","sha384","sha512"]

def _download_remote_file(name: str, destination: str) -> None:
    with urlopen(f"{REMOTE_RAW_BASE}/{name}", timeout=30) as response:
        with open(destination, "wb") as output:
            output.write(response.read())


def _same_file(first: str, second: str) -> bool:
    try:
        with open(first, "rb") as first_file, open(second, "rb") as second_file:
            return first_file.read() == second_file.read()
    except OSError:
        return False


def handle_update() -> int:
    current = APP_VERSION
    target = os.path.realpath(sys.argv[0])
    tmp = tempfile.mkdtemp(prefix="ven-update-")
    try:
        src = os.path.join(tmp, "ven.py")
        version_src = os.path.join(tmp, "VERSION")
        man_src = os.path.join(tmp, "ven.1")
        _download_remote_file("ven.py", src)
        _download_remote_file("VERSION", version_src)
        _download_remote_file("man/ven.1", man_src)
        remote = open(version_src, "r", encoding="utf-8").read().strip()
        target_dir = os.path.dirname(target)
        version_target = os.path.join(target_dir, "VERSION")
        man_target = os.path.join(os.path.dirname(target_dir), "share", "man", "man1", "ven.1")
        if _same_file(src, target) and _same_file(version_src, version_target) and _same_file(man_src, man_target):
            print(f"ven is up to date (version {current})")
            return 0
        targets = [target, version_target, man_target]
        sources = [src, version_src, man_src]
        if all(os.access(os.path.dirname(path), os.W_OK) for path in targets):
            os.makedirs(os.path.dirname(man_target), exist_ok=True)
            for source, destination in zip(sources, targets):
                shutil.copy2(source, destination)
            os.chmod(target, 0o755)
        else:
            # Use sudo when the installed program lives in a protected directory.
            subprocess.run(["sudo", "install", "-d", os.path.dirname(man_target)], check=True)
            for source, destination in zip(sources, targets):
                subprocess.run(["sudo", "cp", source, destination], check=True)
            subprocess.run(["sudo", "chmod", "755", target], check=True)
        if remote == current:
            print(f"ven updated with latest patches (version remains {current})")
        else:
            print(f"ven updated to version {remote}")
        return 0
    except Exception as exc:
        print(f"ven update failed: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)



def main():
    if len(sys.argv) > 1 and sys.argv[1] in {"update", "--update", "-U"}:
        raise SystemExit(handle_update())
    if len(sys.argv) > 1 and sys.argv[1] in {"--version", "-V"}:
        print(f"ven {APP_VERSION}")
        raise SystemExit(0)

    ap = argparse.ArgumentParser(prog="ven", description="Multi-format hash and WPA/WPA2 capture tool.")
    ap.add_argument("hash", nargs="?", help="a single hash string")
    ap.add_argument("wordlist_pos", nargs="?", help="wordlist file (old positional form)")
    ap.add_argument("-f", "--file", help="file containing one hash per line")
    ap.add_argument("-w", "--wordlist", help="file containing one candidate password per line")
    ap.add_argument("-j", "--jobs", type=int, default=1,
                     help="number of worker threads to use for wordlist/WPA attacks (default: 1)")
    ap.add_argument("-b", "--brute", action="store_true",
                     help="brute force instead of a wordlist, starting at --min-len")
    ap.add_argument("--min-len", type=int, default=4,
                     help="shortest password to try in brute-force mode (default: 4)")
    ap.add_argument("--max-len", type=int, default=6,
                     help="longest password to try in brute-force mode (default: 6)")
    ap.add_argument("-d", "--digits", action="store_true", help="include digits: 0-9")
    ap.add_argument("-l", "--lower", action="store_true", help="include lowercase letters: a-z")
    ap.add_argument("-u", "--upper", action="store_true", help="include uppercase letters: A-Z")
    ap.add_argument("-s", "--special", action="store_true",
                     help="include special characters: " + string.punctuation.replace("%", "%%"))
    ap.add_argument("--charset", default=None,
                     help="fall back for a fully custom charset, used only if none of "
                          "-d/-l/-u/-s are given (e.g. --charset abc123). "
                          "Default when nothing is specified: digits+lower (0-9a-z)")
    ap.add_argument("--algo", choices=ALGO_CHOICES, default="auto",
                     help="force the hash format instead of auto-detecting (default: auto)")
    ap.add_argument("-c", "--cap", help="crack WPA/WPA2 data from classic .cap pcap or Hashcat .hc22000 input")
    ap.add_argument("--essid", help="network name, if ven can't find it in the capture "
                                     "(no beacon/probe response seen)")
    ap.add_argument("--bssid", help="AP MAC address, to pick one network out of a capture "
                                     "with several (e.g. AA:BB:CC:DD:EE:FF)")
    ap.add_argument("--list-formats", action="store_true",
                     help="list hash formats and WPA capture inputs supported by ven")
    args = ap.parse_args()

    if args.list_formats:
        print("Hash formats:")
        for name in ALGO_CHOICES[1:]:
            print(f"  - {name}")
        print("WPA inputs: classic .cap pcap, Hashcat .hc22000 (PMKID/EAPOL)")
        print("WPA key derivation: PBKDF2-HMAC-SHA1")
        return

    algo = None if args.algo == "auto" else args.algo

    picked = []
    if args.digits:  picked.append(CHARSET_PRESETS["digits"])
    if args.lower:   picked.append(CHARSET_PRESETS["lower"])
    if args.upper:   picked.append(CHARSET_PRESETS["upper"])
    if args.special: picked.append(CHARSET_PRESETS["special"])
    if picked:
        args.charset = "".join(picked)
    elif args.charset is not None:
        args.charset = resolve_charset(args.charset)
    else:
        args.charset = CHARSET_PRESETS["digits"] + CHARSET_PRESETS["lower"]   # default: 0-9a-z

    if args.jobs < 1:
        raise VenError(f"--jobs must be 1 or greater (got {args.jobs})")
    if args.brute:
        if args.min_len < 1:
            raise VenError(f"--min-len must be 1 or greater (got {args.min_len})")
        if args.max_len < args.min_len:
            raise VenError(f"--max-len ({args.max_len}) can't be smaller than --min-len ({args.min_len})")
        if not args.charset:
            raise VenError("charset is empty -- pick at least one of -d/-l/-u/-s, "
                            "or pass --charset with something in it")
        if args.cap and args.min_len < 8:
            raise VenError("WPA/WPA2 passphrases are always 8-63 characters -- "
                            "use --min-len 8 or higher with -c/--cap -b")

    if args.cap:
        bssid = parse_mac(args.bssid) if args.bssid else None
        if os.path.splitext(args.cap)[1].lower() == ".hc22000":
            words = [] if args.brute else (load_lines(args.wordlist) if args.wordlist else
                                            (load_lines(args.wordlist_pos) if args.wordlist_pos else DEFAULT_WORDS))
            crack_hc22000(args.cap, words, args.jobs, bssid,
                          args.charset if args.brute else None, args.min_len, args.max_len)
        elif args.brute:
            crack_cap_bruteforce(args.cap, args.charset, args.min_len, args.max_len, args.essid, bssid)
        else:
            words = load_lines(args.wordlist) if args.wordlist else \
                    (load_lines(args.wordlist_pos) if args.wordlist_pos else DEFAULT_WORDS)
            crack_cap(args.cap, words, args.essid, bssid, args.jobs)
        return

    if not args.brute:
        words = load_lines(args.wordlist) if args.wordlist else \
                (load_lines(args.wordlist_pos) if args.wordlist_pos else DEFAULT_WORDS)

    if args.file:
        hashes = load_lines(args.file)
        if args.brute:
            print(f"loaded {len(hashes)} hash(es) from {args.file}, brute force mode\n")
        else:
            word_source = args.wordlist if args.wordlist else "built-in default list"
            print(f"loaded {len(hashes)} hash(es) from {args.file}, {len(words)} word(s) from {word_source}\n")
        found = 0
        t0 = time.time()
        for i, h in enumerate(hashes, 1):
            label = f"{i}/{len(hashes)}"
            ok = crack_one_bruteforce(h, algo, args.charset, args.min_len, args.max_len, label) \
                 if args.brute else crack_one(h, words, algo, label, args.jobs)
            if ok: found += 1
            print()
        print(f"=== done: {found}/{len(hashes)} cracked in {time.time()-t0:.2f}s ===")
    elif args.hash:
        if args.brute:
            crack_one_bruteforce(args.hash, algo, args.charset, args.min_len, args.max_len)
        else:
            crack_one(args.hash, words, algo, jobs=args.jobs)
    else:
        ap.print_help()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nstopped by user")
        _exit(130)
    except BrokenPipeError:
        # Downstream reader (e.g. `ven ... | head`) closed the pipe early.
        # Redirect stdout to devnull before exiting so Python's own
        # shutdown-time flush doesn't print a stray pipe error of its own.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        _exit(1)
    except VenError as e:
        print(f"error: {e}")
        _exit(1)
    except SystemExit as e:
        # Raised deliberately by crack_one / crack_one_bruteforce / crack_cap*
        # after a clean Ctrl+C summary -- just carry its exit code through.
        _exit(e.code if isinstance(e.code, int) else 1)
    except Exception as e:
        # Last-resort catch-all: whatever broke, the user sees one clean line,
        # never a Python traceback. (Set VEN_DEBUG=1 to see the real traceback
        # while developing.)
        if os.environ.get("VEN_DEBUG"):
            raise
        print(f"error: {type(e).__name__}: {e}")
        _exit(1)
    else:
        # main() finished normally -- exit right away instead of relying on
        # ordinary interpreter shutdown, which is exactly what can hang with
        # the listener thread still parked on input().
        _exit(0)
