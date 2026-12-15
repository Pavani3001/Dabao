#!/usr/bin/env python3
"""
vaultos_provision.py: VaultOS HOST-SIDE provisioning bundle tool (Batch 2 R6).

Copyright (c) 2026 Armstrong Subero
SPDX-License-Identifier: Apache-2.0

What it does
  Generates a VaultOS provisioning bundle (32-byte master secret, 32-byte
  salt, 16-byte vault ID) with the operating system CSPRNG, writes it as a
  versioned backup file, validates bundles, shows their NON-secret metadata
  and makes verified copies.

What it does NOT do
  It never opens a serial port, never talks to the board, never sends
  anything over USB and never touches RRAM. Writing a bundle is NOT device
  provisioning: a bundle file proves nothing about the state of any device.

Commands (secrets are never accepted on the command line, only file paths):
  generate --out FILE [--overwrite] [--allow-risky-location]
  validate FILE
  info FILE
  backup FILE --out COPY [--allow-risky-location]
  compare FILE_A FILE_B
  recovery-help

Exit status: 0 success, 1 invalid bundle or mismatch, 2 usage error,
3 refused or I/O error.

Device encoding (matches examples/vaultos_usb/vault_proto2.c):
  PROV BEGIN <vault_id: 32 hex> <salt: 64 hex>, PROV SECRET <master: 64 hex>
  The device accepts either hex case; bundles always store lowercase.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

FORMAT_ID = "vaultos-provisioning-bundle"
FORMAT_VERSION = 1
SUFFIX = ".vaultos-bundle.json"
TMP_PREFIX = ".vaultos-tmp-"
MAX_BUNDLE_BYTES = 4096

MASTER_BYTES = 32
SALT_BYTES = 32
VAULT_ID_BYTES = 16

WARNING_TEXT = (
    "SECRET. Anyone who has this file can potentially unlock the VaultOS vault "
    "it belongs to. Keep it offline, separate from the device. Losing the "
    "master secret can make the stored data permanently inaccessible. This "
    "file does not prove that any device was provisioned."
)

FIELDS = ("format", "version", "warning", "created_utc", "vault_id", "salt",
          "master_secret", "integrity_check")
HEX_FIELDS = {"vault_id": VAULT_ID_BYTES, "salt": SALT_BYTES,
              "master_secret": MASTER_BYTES}
_CHECK_DOMAIN = b"VaultOS-provisioning-bundle-v1\x00"
_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

EXIT_OK, EXIT_INVALID, EXIT_USAGE, EXIT_REFUSED = 0, 1, 2, 3


class BundleError(Exception):
    """Invalid bundle. Messages name fields and lengths, never values."""


class RefusedError(Exception):
    """An operation was refused for safety, or failed on I/O."""


# --------------------------------------------------------------------------
# Output. Every message goes through _say; no logging module is used and no
# function here ever passes a secret value to _say.
# --------------------------------------------------------------------------

def _say(msg: str, err: bool = False) -> None:
    print(msg, file=sys.stderr if err else sys.stdout)


# --------------------------------------------------------------------------
# Generation
# --------------------------------------------------------------------------

def _csprng(n: int) -> bytes:
    """n bytes from the OS CSPRNG (secrets -> os.urandom: BCryptGenRandom on
    Windows, getrandom()/urandom on Linux and macOS). Fails closed."""
    b = secrets.token_bytes(n)
    if not isinstance(b, bytes) or len(b) != n:
        raise RefusedError("random source returned the wrong length")
    return b


def generate_values() -> dict:
    """Three independent CSPRNG draws. No time, counter or seed is used."""
    master = _csprng(MASTER_BYTES)
    salt = _csprng(SALT_BYTES)
    vault_id = _csprng(VAULT_ID_BYTES)
    values = {"master_secret": master.hex(), "salt": salt.hex(),
              "vault_id": vault_id.hex()}
    # Sanity screen against a broken source (not a randomness test).
    for name, n in HEX_FIELDS.items():
        if values[name] == "00" * n or values[name] == "ff" * n:
            raise RefusedError("random source returned a degenerate value")
    if values["master_secret"] == values["salt"]:
        raise RefusedError("random source returned repeated values")
    return values


def _integrity_check(created_utc: str, vault_id: str, salt: str, master: str) -> str:
    """Accidental-corruption check ONLY. Anyone can recompute it; it is not
    an authenticity or tamper-proof check."""
    h = hashlib.sha256()
    h.update(_CHECK_DOMAIN)
    for part in (created_utc, vault_id, salt, master):
        h.update(part.encode("ascii"))
        h.update(b"\x00")
    return h.hexdigest()


def build_bundle(values: dict, now: Optional[datetime] = None) -> dict:
    """The timestamp is informational and is set AFTER the values exist."""
    now = now or datetime.now(timezone.utc)
    created = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    b = {
        "format": FORMAT_ID,
        "version": FORMAT_VERSION,
        "warning": WARNING_TEXT,
        "created_utc": created,
        "vault_id": values["vault_id"],
        "salt": values["salt"],
        "master_secret": values["master_secret"],
    }
    b["integrity_check"] = _integrity_check(created, b["vault_id"], b["salt"],
                                            b["master_secret"])
    validate_bundle(b)
    return b


def serialize(bundle: dict) -> bytes:
    ordered = {k: bundle[k] for k in FIELDS}
    return (json.dumps(ordered, indent=2, ensure_ascii=True) + "\n").encode("ascii")


# --------------------------------------------------------------------------
# Validation (never reveals values)
# --------------------------------------------------------------------------

def _no_duplicates(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise BundleError("duplicate field '%s'" % _safe_name(k))
        seen[k] = v
    return seen


def _safe_name(k) -> str:
    """A field NAME for messages. Unknown names are shown only if they look
    like identifiers, so a value pasted as a key is never echoed."""
    if isinstance(k, str) and re.fullmatch(r"[a-z_]{1,32}", k):
        return k
    return "<unprintable field name>"


def parse_bundle(data: bytes) -> dict:
    if len(data) > MAX_BUNDLE_BYTES:
        raise BundleError("file is larger than %d bytes" % MAX_BUNDLE_BYTES)
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise BundleError("file is not plain ASCII text") from None
    try:
        obj = json.loads(text, object_pairs_hook=_no_duplicates)
    except BundleError:
        raise
    except (ValueError, RecursionError):
        raise BundleError("file is not valid JSON") from None
    if not isinstance(obj, dict):
        raise BundleError("top level is not a JSON object")
    validate_bundle(obj)
    return obj


def validate_bundle(b: dict) -> None:
    for k in b:
        if k not in FIELDS:
            raise BundleError("unknown field '%s'" % _safe_name(k))
    for k in FIELDS:
        if k not in b:
            raise BundleError("missing field '%s'" % k)
    if b["format"] != FORMAT_ID:
        raise BundleError("not a VaultOS provisioning bundle (format field)")
    v = b["version"]
    if not isinstance(v, int) or isinstance(v, bool):
        raise BundleError("field 'version' must be an integer")
    if v != FORMAT_VERSION:
        raise BundleError("unsupported bundle version %d (this tool reads %d)"
                          % (v, FORMAT_VERSION))
    for k in ("warning", "created_utc", "integrity_check"):
        if not isinstance(b[k], str):
            raise BundleError("field '%s' must be a string" % k)
    if b["warning"] != WARNING_TEXT:
        raise BundleError("field 'warning' was changed or is missing its text")
    if not _TS_RE.match(b["created_utc"]):
        raise BundleError("field 'created_utc' is not YYYY-MM-DDTHH:MM:SSZ")
    try:
        datetime.strptime(b["created_utc"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise BundleError("field 'created_utc' is not a real date/time") from None
    for k, n in HEX_FIELDS.items():
        val = b[k]
        if not isinstance(val, str):
            raise BundleError("field '%s' must be a string" % k)
        if len(val) != 2 * n:
            raise BundleError("field '%s' has %d characters, expected %d"
                              % (k, len(val), 2 * n))
        if not re.fullmatch(r"[0-9a-f]*", val):
            raise BundleError("field '%s' must be lowercase hexadecimal (0-9, a-f)" % k)
        if val == "0" * (2 * n):
            raise BundleError("field '%s' is all zero" % k)
    if b["master_secret"] == b["salt"]:
        raise BundleError("fields 'master_secret' and 'salt' are identical")
    if not re.fullmatch(r"[0-9a-f]{64}", b["integrity_check"]):
        raise BundleError("field 'integrity_check' is malformed")
    expect = _integrity_check(b["created_utc"], b["vault_id"], b["salt"],
                              b["master_secret"])
    if not hmac.compare_digest(expect, b["integrity_check"]):
        raise BundleError("integrity check failed: the file is damaged or was edited")


def public_info(b: dict) -> list:
    """Lines that are safe to display. The master secret, the salt and the
    integrity check are never included."""
    return [
        "format:        %s version %d" % (b["format"], b["version"]),
        "created (UTC): %s (informational only)" % b["created_utc"],
        "vault_id:      %s (an identifier, not a secret)" % b["vault_id"],
        "salt:          present, %d hex characters (not shown)" % len(b["salt"]),
        "master_secret: present, %d hex characters (not shown)" % len(b["master_secret"]),
        "integrity:     OK (detects accidental damage only, not tampering)",
    ]


# --------------------------------------------------------------------------
# File safety
# --------------------------------------------------------------------------

def _is_windows() -> bool:
    return os.name == "nt"


def _inside_git_worktree(p: Path) -> bool:
    for parent in [p] + list(p.parents):
        if (parent / ".git").exists():
            return True
    return False


def _inside_cloud_sync(p: Path) -> bool:
    for var in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        root = os.environ.get(var)
        if root:
            try:
                p.relative_to(Path(root).resolve())
                return True
            except ValueError:
                pass
    return False


def check_target(path: Path, allow_risky: bool) -> Path:
    if not path.name.endswith(SUFFIX) or path.name == SUFFIX:
        raise RefusedError("the file name must end with '%s'" % SUFFIX)
    parent = path.parent.resolve()
    if not parent.is_dir():
        raise RefusedError("the folder does not exist (it is not created automatically)")
    target = parent / path.name
    if target.is_symlink():
        raise RefusedError("the target is a symbolic link")
    if not allow_risky:
        if _inside_git_worktree(parent):
            raise RefusedError("refusing to write a secret inside a git working tree "
                               "(use --allow-risky-location only if you are sure)")
        if _inside_cloud_sync(parent):
            raise RefusedError("refusing to write a secret inside a OneDrive folder "
                               "(cloud sync copies it off this machine)")
    return target


def _run_quiet(args: list) -> subprocess.CompletedProcess:
    # shell=False, arguments are paths and SIDs only, never secrets.
    return subprocess.run(args, capture_output=True, text=True, shell=False,
                          timeout=30, check=False)


def _current_user_sid() -> str:
    r = _run_quiet(["whoami", "/user", "/fo", "csv", "/nh"])
    m = re.search(r'"(S-1-[0-9-]+)"', r.stdout or "")
    if r.returncode != 0 or not m:
        raise RefusedError("could not determine the current Windows user SID")
    return m.group(1)


def restrict_permissions(path: Path) -> None:
    """POSIX: mode 0600. Windows: remove inherited ACEs and grant Full Control
    to the current user only (icacls). Fails closed."""
    if _is_windows():
        sid = _current_user_sid()
        r = _run_quiet(["icacls", str(path), "/inheritance:r",
                        "/grant:r", "*%s:(F)" % sid])
        if r.returncode != 0:
            raise RefusedError("could not restrict the file's Windows ACL")
        if not permissions_restricted(path):
            raise RefusedError("the file's Windows ACL is not restricted as expected")
    else:
        os.chmod(path, 0o600)


def permissions_restricted(path: Path) -> bool:
    """True if only the owner can read the file (best effort check)."""
    if _is_windows():
        r = _run_quiet(["icacls", str(path)])
        if r.returncode != 0:
            return False
        lines = [l for l in (r.stdout or "").splitlines() if ":(" in l]
        return len(lines) == 1 and "(I)" not in lines[0] and "(F)" in lines[0]
    return (os.stat(path).st_mode & 0o077) == 0


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError("short write")
        view = view[n:]


def atomic_write(target: Path, data: bytes, overwrite: bool) -> None:
    """Write via a restricted temp file in the same folder, then publish it
    atomically. Without `overwrite` an existing target is never replaced
    (Windows: rename refuses; POSIX: link refuses). The temp file is removed
    on every failure path that Python can run (not after a power loss)."""
    tmp = target.parent / (TMP_PREFIX + secrets.token_hex(8))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) \
        | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    published = False
    try:
        fd = os.open(tmp, flags, 0o600)
        if _is_windows():
            os.close(fd)
            fd = -1
            restrict_permissions(tmp)           # still empty: nothing to leak
            fd = os.open(tmp, os.O_WRONLY | getattr(os, "O_BINARY", 0))
        else:
            restrict_permissions(tmp)
        _write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if overwrite:
            os.replace(tmp, target)
        elif _is_windows():
            os.rename(tmp, target)              # FileExistsError if present
        else:
            os.link(tmp, target)                # FileExistsError if present
            os.unlink(tmp)
        published = True
        if not _is_windows():
            dfd = os.open(target.parent, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    except FileExistsError:
        raise RefusedError("a file with that name already exists; nothing was written") from None
    except RefusedError:
        raise
    except OSError as e:
        raise RefusedError("could not write the bundle (%s)" % type(e).__name__) from None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if not published or tmp.exists():
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                _say("WARNING: could not remove temporary file %s; delete it "
                     "manually (deleting does not securely erase it)" % tmp.name, err=True)


def stale_temp_files(folder: Path) -> list:
    try:
        return sorted(p.name for p in folder.iterdir() if p.name.startswith(TMP_PREFIX))
    except OSError:
        return []


def read_bundle(path: Path) -> dict:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BUNDLE_BYTES + 1)
    except OSError as e:
        raise RefusedError("could not read the file (%s)" % type(e).__name__) from None
    return parse_bundle(data)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

ConfirmFn = Callable[[str], str]


def _default_confirm(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise RefusedError("overwrite needs an interactive confirmation")
    return input(prompt)


def cmd_generate(out: Path, overwrite: bool, allow_risky: bool,
                 confirm: ConfirmFn = _default_confirm) -> int:
    target = check_target(out, allow_risky)
    stale = stale_temp_files(target.parent)
    if stale:
        _say("WARNING: %d leftover temporary file(s) named %s* exist in this folder. "
             "They may contain secrets from an interrupted run." % (len(stale), TMP_PREFIX),
             err=True)
    if target.exists():
        if not overwrite:
            raise RefusedError("a file with that name already exists; nothing was written "
                               "(use a new name, or --overwrite to replace it)")
        try:
            old = read_bundle(target)
            old_desc = "an existing bundle for vault_id %s" % old["vault_id"]
        except (BundleError, RefusedError):
            old_desc = "an existing file that is not a valid bundle"
        _say("WARNING: you are about to replace %s. If that vault was provisioned "
             "with it and you have no other copy, its data becomes permanently "
             "inaccessible." % old_desc, err=True)
        answer = confirm("Type the file name '%s' to confirm: " % target.name)
        if answer.strip() != target.name:
            raise RefusedError("overwrite not confirmed; nothing was written")
    values = generate_values()
    bundle = build_bundle(values)
    data = serialize(bundle)
    atomic_write(target, data, overwrite=overwrite)
    # Verify what is on disk (constant-time compare, nothing printed).
    try:
        with open(target, "rb") as f:
            back = f.read(MAX_BUNDLE_BYTES + 1)
    except OSError:
        raise RefusedError("the bundle was written but could not be read back") from None
    if not hmac.compare_digest(back, data):
        raise RefusedError("read-back verification FAILED; do not use this file")
    parse_bundle(back)
    restricted = permissions_restricted(target)
    _say("Bundle written and verified: %s" % target)
    for line in public_info(bundle):
        _say("  " + line)
    _say("  permissions:   %s" % ("restricted to the current user" if restricted
                                  else "NOT restricted, check them manually"))
    _say("Next: make a second copy with 'backup' on separate offline media.")
    _say("This did NOT provision any device.")
    return EXIT_OK


def cmd_validate(path: Path, verbose: bool) -> int:
    b = read_bundle(path)
    _say("VALID VaultOS provisioning bundle: %s" % path.name)
    if verbose:
        for line in public_info(b):
            _say("  " + line)
        _say("  permissions:   %s" % ("restricted to the current user"
                                      if permissions_restricted(path)
                                      else "NOT restricted to the current user"))
    return EXIT_OK


def cmd_backup(src: Path, out: Path, allow_risky: bool) -> int:
    b = read_bundle(src)
    data = serialize(b)
    target = check_target(out, allow_risky)
    if target.exists():
        raise RefusedError("a file with that name already exists; nothing was written")
    if target.resolve() == src.resolve():
        raise RefusedError("source and copy are the same file")
    atomic_write(target, data, overwrite=False)
    with open(target, "rb") as f:
        back = f.read(MAX_BUNDLE_BYTES + 1)
    if not hmac.compare_digest(back, data):
        raise RefusedError("read-back verification FAILED; do not use the copy")
    parse_bundle(back)
    _say("Backup copy written and verified: %s" % target)
    _say("  vault_id: %s" % b["vault_id"])
    return EXIT_OK


def cmd_compare(a: Path, b: Path) -> int:
    ba, bb = read_bundle(a), read_bundle(b)
    same = hmac.compare_digest(serialize(ba), serialize(bb))
    _say("MATCH: both files hold the same bundle" if same
         else "DIFFERENT: the files hold different bundles")
    return EXIT_OK if same else EXIT_INVALID


RECOVERY_TEXT = """\
VaultOS bundle recovery notes
- The bundle holds the master secret, the salt and the vault ID. Anyone who
  has it can potentially unlock the vault. Store copies offline and separate
  from the device.
- Losing every copy of the master secret can make the stored data
  permanently inaccessible. Nobody, including this tool, can recover it.
- Losing the salt or the vault ID can prevent the keys or the metadata from
  being reconstructed correctly.
- A bundle file is not proof that a device was provisioned with it.
- To restore: take a backup copy, run 'validate' on it, and if you need a
  working copy run 'backup' from it to a new file. Use 'compare' to check two
  copies hold the same bundle.
- Deleting a bundle file does not securely erase it from the disk, from
  backups, from cloud sync or from SSD wear levelling.
"""


class _QuietParser(argparse.ArgumentParser):
    """Never echoes the arguments it rejects (a mistakenly pasted secret must
    not be printed again)."""

    def error(self, message):  # noqa: D401
        self.print_usage(sys.stderr)
        _say("error: invalid arguments (they are not shown). See --help.", err=True)
        raise SystemExit(EXIT_USAGE)


def build_parser() -> argparse.ArgumentParser:
    p = _QuietParser(prog="vaultos_provision",
                     description="VaultOS host-side provisioning bundle tool. "
                                 "Never talks to a device.")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_QuietParser)
    g = sub.add_parser("generate", help="create a new bundle file")
    g.add_argument("--out", required=True, type=Path, help="new file ending in " + SUFFIX)
    g.add_argument("--overwrite", action="store_true",
                   help="replace an existing file (asks for confirmation)")
    g.add_argument("--allow-risky-location", action="store_true",
                   help="allow a git working tree or a OneDrive folder")
    v = sub.add_parser("validate", help="check a bundle file")
    v.add_argument("file", type=Path)
    i = sub.add_parser("info", help="show non-secret details of a bundle")
    i.add_argument("file", type=Path)
    b = sub.add_parser("backup", help="make a verified copy of a bundle")
    b.add_argument("file", type=Path)
    b.add_argument("--out", required=True, type=Path)
    b.add_argument("--allow-risky-location", action="store_true")
    c = sub.add_parser("compare", help="check that two files hold the same bundle")
    c.add_argument("file_a", type=Path)
    c.add_argument("file_b", type=Path)
    sub.add_parser("recovery-help", help="explain backup and recovery")
    return p


def main(argv: Optional[list] = None, confirm: ConfirmFn = _default_confirm) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "generate":
            return cmd_generate(args.out, args.overwrite, args.allow_risky_location, confirm)
        if args.cmd == "validate":
            return cmd_validate(args.file, verbose=False)
        if args.cmd == "info":
            return cmd_validate(args.file, verbose=True)
        if args.cmd == "backup":
            return cmd_backup(args.file, args.out, args.allow_risky_location)
        if args.cmd == "compare":
            return cmd_compare(args.file_a, args.file_b)
        _say(RECOVERY_TEXT)
        return EXIT_OK
    except BundleError as e:
        _say("INVALID bundle: %s" % e, err=True)
        return EXIT_INVALID
    except RefusedError as e:
        _say("REFUSED: %s" % e, err=True)
        return EXIT_REFUSED
    except KeyboardInterrupt:
        _say("cancelled", err=True)
        return EXIT_REFUSED
    except Exception as e:  # never print a traceback that could carry data
        _say("REFUSED: internal error (%s)" % type(e).__name__, err=True)
        return EXIT_REFUSED


if __name__ == "__main__":
    sys.exit(main())
