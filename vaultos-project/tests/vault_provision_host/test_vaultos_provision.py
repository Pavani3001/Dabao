"""
HOST tests for tools/vaultos_provision.py (VaultOS Batch 2 R6).

Synthetic values only. No device, no serial port, no USB, no RRAM.
Generated values are never printed: assertions compare them with
assertTrue(...) and fixed messages, never with assertEqual on secrets.

Run:  python -m unittest discover -s tests/vault_provision_host -v
"""
import ast
import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "vaultos_provision.py"
sys.path.insert(0, str(TOOL.parent))
import vaultos_provision as vp  # noqa: E402

SFX = vp.SUFFIX


def synthetic_source():
    """Deterministic SYNTHETIC byte source standing in for the CSPRNG."""
    calls = []

    def token_bytes(n):
        k = len(calls) + 1
        calls.append(n)
        return bytes(((0x5A * k) + 7 * i + 1) % 256 for i in range(n))
    return token_bytes, calls


def _no_terminal(prompt):
    """Behaves like the tool's default confirmation without a terminal."""
    raise vp.RefusedError("overwrite needs an interactive confirmation")


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="vp_test_"))
        self.assertFalse(vp._inside_git_worktree(self.dir), "temp dir is inside a git tree")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, name="v"):
        return self.dir / (name + SFX)

    def run_main(self, argv, confirm=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = vp.main(argv, confirm=confirm or _no_terminal)
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue() + err.getvalue()

    def make(self, name="v", synthetic=True):
        p = self.path(name)
        if synthetic:
            tb, _ = synthetic_source()
            with mock.patch.object(vp.secrets, "token_bytes", tb):
                rc, _o = self.run_main(["generate", "--out", str(p)])
        else:
            rc, _o = self.run_main(["generate", "--out", str(p)])
        self.assertEqual(rc, 0)
        return p

    def load(self, p):
        return json.loads(p.read_bytes().decode("ascii"))

    def write_obj(self, obj, name="edited", raw=None):
        p = self.path(name)
        p.write_bytes(raw if raw is not None else json.dumps(obj).encode("ascii"))
        return p

    def assert_no_leak(self, text, values):
        for v in values:
            if v and (v in text or v.upper() in text):
                self.fail("a secret value appeared in output")

    def no_temp_files(self):
        return not any(x.name.startswith(vp.TMP_PREFIX) for x in self.dir.iterdir())

    def fresh_valid(self):
        tb, _ = synthetic_source()
        with mock.patch.object(vp.secrets, "token_bytes", tb):
            return vp.build_bundle(vp.generate_values())


# 1-3 lengths ---------------------------------------------------------------
class TestLengths(Base):
    def test_01_master_length(self):
        v = vp.generate_values()
        self.assertTrue(len(v["master_secret"]) == 64 and len(bytes.fromhex(v["master_secret"])) == 32)

    def test_02_salt_length(self):
        v = vp.generate_values()
        self.assertTrue(len(v["salt"]) == 64 and len(bytes.fromhex(v["salt"])) == 32)

    def test_03_vault_id_length(self):
        v = vp.generate_values()
        self.assertTrue(len(v["vault_id"]) == 32 and len(bytes.fromhex(v["vault_id"])) == 16)

    def test_lowercase_and_device_encoding(self):
        v = vp.generate_values()
        for k in ("master_secret", "salt", "vault_id"):
            self.assertTrue(v[k] == v[k].lower() and all(c in "0123456789abcdef" for c in v[k]))
        # the device grammar: PROV BEGIN <32 hex> <64 hex>, PROV SECRET <64 hex>
        self.assertEqual((vp.VAULT_ID_BYTES, vp.SALT_BYTES, vp.MASTER_BYTES), (16, 32, 32))


# 4-5 independence and CSPRNG ------------------------------------------------
class TestRandomness(Base):
    def test_04_independent_calls(self):
        tb, calls = synthetic_source()
        with mock.patch.object(vp.secrets, "token_bytes", tb):
            v = vp.generate_values()
        self.assertEqual(calls, [32, 32, 16])                 # three separate draws
        expect = [bytes(((0x5A * k) + 7 * i + 1) % 256 for i in range(n)).hex()
                  for k, n in ((1, 32), (2, 32), (3, 16))]
        self.assertTrue([v["master_secret"], v["salt"], v["vault_id"]] == expect,
                        "values are not exactly the independent draws")
        seen = set()
        for _ in range(200):                                    # real CSPRNG
            w = vp.generate_values()
            for k in ("master_secret", "salt", "vault_id"):
                self.assertFalse(w[k] in seen, "a generated value repeated")
                seen.add(w[k])

    def test_05_uses_os_csprng(self):
        # CPython: secrets.token_bytes -> SystemRandom.randbytes -> random._urandom,
        # which IS os.urandom (the OS CSPRNG). Spy on that exact binding.
        import random as _random_mod
        self.assertTrue(_random_mod._urandom is os.urandom)
        real = os.urandom
        sizes = []

        def spy(n):
            sizes.append(n)
            return real(n)
        with mock.patch.object(_random_mod, "_urandom", spy):
            vp.generate_values()
        self.assertEqual(sizes, [32, 32, 16])                  # three OS CSPRNG draws
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        self.assertNotIn("random", imported)
        self.assertNotIn("numpy", imported)
        self.assertNotIn("serial", imported)
        self.assertNotIn("logging", imported)
        gen = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "generate_values")
        names = {n.id for n in ast.walk(gen) if isinstance(n, ast.Name)}
        self.assertFalse(names & {"datetime", "time", "timezone"}, "time feeds generation")

    def test_timestamp_does_not_contribute(self):
        values = []
        for now in (datetime(2001, 1, 1, tzinfo=timezone.utc), datetime(2030, 6, 6, tzinfo=timezone.utc)):
            tb, _ = synthetic_source()
            with mock.patch.object(vp.secrets, "token_bytes", tb):
                b = vp.build_bundle(vp.generate_values(), now=now)
            values.append((b["master_secret"], b["salt"], b["vault_id"]))
        self.assertTrue(values[0] == values[1], "the timestamp changed a secret value")

    def test_degenerate_or_short_source_fails_closed(self):
        with mock.patch.object(vp.secrets, "token_bytes", lambda n: bytes(n)):
            with self.assertRaises(vp.RefusedError):
                vp.generate_values()
        with mock.patch.object(vp.secrets, "token_bytes", lambda n: b"\x01" * (n - 1)):
            with self.assertRaises(vp.RefusedError):
                vp.generate_values()
        with mock.patch.object(vp.secrets, "token_bytes", lambda n: b"\x42" * n):
            with self.assertRaises(vp.RefusedError):           # master == salt
                vp.generate_values()


# 6-10 validation ------------------------------------------------------------
class TestValidation(Base):
    def expect_invalid(self, data_or_obj, fragment):
        raw = data_or_obj if isinstance(data_or_obj, bytes) else json.dumps(data_or_obj).encode("ascii")
        with self.assertRaises(vp.BundleError) as cm:
            vp.parse_bundle(raw)
        self.assertIn(fragment, str(cm.exception))
        return str(cm.exception)

    def test_valid_roundtrip(self):
        b = self.fresh_valid()
        vp.parse_bundle(vp.serialize(b))

    def test_06_invalid_formats(self):
        b = self.fresh_valid()
        self.expect_invalid(b"not json", "not valid JSON")
        self.expect_invalid(b"[1,2]", "not a JSON object")
        self.expect_invalid("{\"a\":\"\u00e9\"}".encode("utf-8"), "not plain ASCII")
        self.expect_invalid(b" " * (vp.MAX_BUNDLE_BYTES + 1), "larger than")
        dup = vp.serialize(b).decode("ascii").replace('"version": 1,', '"version": 1,\n  "version": 1,')
        self.expect_invalid(dup.encode("ascii"), "duplicate field 'version'")
        x = dict(b); x["format"] = "other"
        self.expect_invalid(x, "format field")
        x = dict(b); x["warning"] = "keep safe"
        self.expect_invalid(x, "warning")
        x = dict(b); x["created_utc"] = "2026-13-40T99:00:00Z"
        self.expect_invalid(x, "real date")
        x = dict(b); x["created_utc"] = "yesterday"
        self.expect_invalid(x, "created_utc")
        x = dict(b); x["extra"] = 1
        self.expect_invalid(x, "unknown field 'extra'")
        x = dict(b); x[b["salt"]] = 1                         # a value pasted as a key
        msg = self.expect_invalid(x, "unprintable field name")
        self.assertFalse(b["salt"] in msg, "value echoed")
        x = dict(b)
        flip = "1" if x["salt"][5] != "1" else "2"
        x["salt"] = x["salt"][:5] + flip + x["salt"][6:]       # still valid hex
        self.expect_invalid(x, "integrity check failed")
        x = dict(b); x["integrity_check"] = "zz"
        self.expect_invalid(x, "integrity_check")
        x = dict(b); x["master_secret"] = x["salt"]
        x["integrity_check"] = vp._integrity_check(x["created_utc"], x["vault_id"], x["salt"], x["master_secret"])
        self.expect_invalid(x, "identical")

    def test_07_missing_fields(self):
        b = self.fresh_valid()
        for k in vp.FIELDS:
            x = dict(b); del x[k]
            self.expect_invalid(x, "missing field '%s'" % k)

    def test_08_invalid_hex(self):
        b = self.fresh_valid()
        for field in ("master_secret", "salt", "vault_id"):
            for bad in ("g", "G", " ", "-", "\u00e9"):
                x = dict(b)
                x[field] = bad + x[field][1:]
                raw = json.dumps(x, ensure_ascii=False).encode("utf-8")
                with self.assertRaises(vp.BundleError) as cm:
                    vp.parse_bundle(raw)
                self.assertFalse(b[field][1:] in str(cm.exception), "value echoed")
            x = dict(b); x[field] = x[field].upper() if any(c in "abcdef" for c in x[field]) else "A" + x[field][1:]
            self.expect_invalid(x, "lowercase hexadecimal")
            x = dict(b); x[field] = 12345
            self.expect_invalid(x, "must be a string")
            x = dict(b); x[field] = "0" * len(b[field])
            self.expect_invalid(x, "all zero")

    def test_09_incorrect_lengths(self):
        b = self.fresh_valid()
        for field, n in (("master_secret", 64), ("salt", 64), ("vault_id", 32)):
            for L in (0, 1, n - 2, n - 1, n + 1, n + 2, 2 * n):
                x = dict(b); x[field] = ("ab" * n)[:L]
                msg = self.expect_invalid(x, "has %d characters, expected %d" % (L, n))
                self.assertNotIn("abab", msg)

    def test_10_unsupported_versions(self):
        b = self.fresh_valid()
        for v in (0, 2, 999, -1):
            x = dict(b); x["version"] = v
            self.expect_invalid(x, "unsupported bundle version")
        for v in (True, "1", 1.0, None):
            x = dict(b); x["version"] = v
            self.expect_invalid(x, "must be an integer")


# 11-13 file safety ----------------------------------------------------------
class TestFileSafety(Base):
    def test_11_overwrite_prevention(self):
        p = self.make()
        before = p.read_bytes()
        rc, out = self.run_main(["generate", "--out", str(p)])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertTrue(p.read_bytes() == before, "existing backup changed")
        # --overwrite without an interactive terminal: refused
        rc, out = self.run_main(["generate", "--out", str(p), "--overwrite"])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertTrue(p.read_bytes() == before, "existing backup changed")
        # wrong confirmation
        rc, out = self.run_main(["generate", "--out", str(p), "--overwrite"], confirm=lambda _p: "yes")
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertTrue(p.read_bytes() == before, "existing backup changed")
        self.assertIn("permanently", out)
        # explicit confirmation replaces it atomically
        rc, out = self.run_main(["generate", "--out", str(p), "--overwrite"], confirm=lambda _p: p.name)
        self.assertEqual(rc, 0)
        self.assertTrue(p.read_bytes() != before, "not replaced")
        vp.read_bundle(p)
        # the publish step itself never clobbers without overwrite (race)
        cur = p.read_bytes()
        with self.assertRaises(vp.RefusedError):
            vp.atomic_write(p, b"{}", overwrite=False)
        self.assertTrue(p.read_bytes() == cur and self.no_temp_files())

    def test_12_permissions(self):
        p = self.make()
        self.assertTrue(vp.permissions_restricted(p))
        if os.name == "nt":
            r = vp._run_quiet(["icacls", str(p)])
            aces = [l for l in r.stdout.splitlines() if ":(" in l]
            self.assertEqual(len(aces), 1)
            self.assertNotIn("(I)", aces[0])
            sid = vp._current_user_sid()
            self.assertTrue(sid.startswith("S-1-"))
        else:
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
        # failure to restrict permissions fails closed, nothing left behind
        q = self.path("perm_fail")
        fake = mock.Mock(return_value=mock.Mock(returncode=1, stdout="", stderr=""))
        if os.name == "nt":
            with mock.patch.object(vp, "_run_quiet", fake), mock.patch.object(vp, "_current_user_sid", lambda: "S-1-5-21-1"):
                rc, out = self.run_main(["generate", "--out", str(q)])
        else:
            with mock.patch.object(vp.os, "chmod", mock.Mock(side_effect=PermissionError())):
                rc, out = self.run_main(["generate", "--out", str(q)])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertFalse(q.exists())
        self.assertTrue(self.no_temp_files())

    def test_13_atomic_creation_failure(self):
        # the publish step this platform really uses for a NEW file
        publish = "rename" if os.name == "nt" else "link"
        for name in (publish, "write", "fsync", "open"):
            q = self.path("fail_" + name)
            with mock.patch.object(vp.os, name, mock.Mock(side_effect=OSError("injected"))):
                rc, out = self.run_main(["generate", "--out", str(q)])
            self.assertEqual(rc, vp.EXIT_REFUSED, name)
            self.assertFalse(q.exists(), name)
            self.assertTrue(self.no_temp_files(), name)
        # the overwrite path publishes with os.replace: a failure keeps the old file
        p = self.make("keep")
        before = p.read_bytes()
        with mock.patch.object(vp.os, "replace", mock.Mock(side_effect=OSError("injected"))):
            rc, out = self.run_main(["generate", "--out", str(p), "--overwrite"], confirm=lambda _p: p.name)
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertTrue(p.read_bytes() == before, "old backup damaged by a failed replace")
        self.assertTrue(self.no_temp_files())
        # a short write (partial) also fails closed
        calls = {"n": 0}
        real_write = os.write

        def short_write(fd, data):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_write(fd, bytes(data[:10]))
            return 0
        q = self.path("short")
        with mock.patch.object(vp.os, "write", short_write):
            rc, out = self.run_main(["generate", "--out", str(q)])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertFalse(q.exists())
        self.assertTrue(self.no_temp_files())

    def test_location_rules(self):
        rc, out = self.run_main(["generate", "--out", str(self.dir / "noext.json")])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        rc, out = self.run_main(["generate", "--out", str(self.dir / "missing" / ("a" + SFX))])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertFalse((self.dir / "missing").exists())
        repo = self.dir / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / "sub").mkdir()
        rc, out = self.run_main(["generate", "--out", str(repo / "sub" / ("a" + SFX))])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertIn("git working tree", out)
        cloud = self.dir / "cloud"
        cloud.mkdir()
        with mock.patch.dict(os.environ, {"OneDrive": str(cloud)}):
            rc, out = self.run_main(["generate", "--out", str(cloud / ("a" + SFX))])
            self.assertEqual(rc, vp.EXIT_REFUSED)
            self.assertIn("OneDrive", out)
            rc, out = self.run_main(["generate", "--out", str(cloud / ("a" + SFX)), "--allow-risky-location"])
            self.assertEqual(rc, 0)


# 14 backup verification -----------------------------------------------------
class TestBackup(Base):
    def test_14_backup_and_compare(self):
        a = self.make("a")
        b = self.path("b")
        rc, out = self.run_main(["backup", str(a), "--out", str(b)])
        self.assertEqual(rc, 0)
        self.assertTrue(a.read_bytes() == b.read_bytes(), "copy differs")
        self.assertTrue(vp.permissions_restricted(b))
        rc, out = self.run_main(["compare", str(a), str(b)])
        self.assertEqual(rc, 0)
        self.assertIn("MATCH", out)
        c = self.make("c", synthetic=False)
        rc, out = self.run_main(["compare", str(a), str(c)])
        self.assertEqual(rc, vp.EXIT_INVALID)
        # refusals: existing copy, same file, invalid source
        rc, _ = self.run_main(["backup", str(a), "--out", str(b)])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        rc, _ = self.run_main(["backup", str(a), "--out", str(a)])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        bad = self.write_obj(None, "bad", raw=b"{}")
        rc, _ = self.run_main(["backup", str(bad), "--out", str(self.path("d"))])
        self.assertEqual(rc, vp.EXIT_INVALID)
        self.assertFalse(self.path("d").exists())
        # a read-back mismatch is detected
        real = vp.atomic_write

        def corrupting(target, data, overwrite):
            real(target, data.replace(b'"version": 1', b'"version": 2'), overwrite)
        with mock.patch.object(vp, "atomic_write", corrupting):
            rc, out = self.run_main(["backup", str(a), "--out", str(self.path("e"))])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertIn("verification FAILED", out)
        # validate and info
        rc, out = self.run_main(["validate", str(a)])
        self.assertEqual(rc, 0)
        rc, out = self.run_main(["info", str(a)])
        self.assertEqual(rc, 0)
        self.assertIn("not shown", out)
        rc, out = self.run_main(["validate", str(self.path("nope"))])
        self.assertEqual(rc, vp.EXIT_REFUSED)


# 15-17 leaks and cleanup ----------------------------------------------------
class TestLeaks(Base):
    def test_15_no_secret_in_any_output(self):
        tb, _ = synthetic_source()
        p = self.path("leak")
        with mock.patch.object(vp.secrets, "token_bytes", tb):
            rc, out = self.run_main(["generate", "--out", str(p)])
        self.assertEqual(rc, 0)
        b = self.load(p)
        secret_vals = [b["master_secret"], b["salt"], b["integrity_check"]]
        self.assert_no_leak(out, secret_vals)
        outputs = []
        for argv in (["validate", str(p)], ["info", str(p)],
                     ["backup", str(p), "--out", str(self.path("leak2"))],
                     ["compare", str(p), str(self.path("leak2"))], ["recovery-help"]):
            outputs.append(self.run_main(argv)[1])
        # error paths with secret-bearing but broken files
        for mut in ("hexchar", "length", "integrity", "upper"):
            x = dict(b)
            if mut == "hexchar":
                x["master_secret"] = "g" + x["master_secret"][1:]
            elif mut == "length":
                x["master_secret"] = x["master_secret"] + "0"
            elif mut == "integrity":
                x["salt"] = ("1" if x["salt"][0] != "1" else "2") + x["salt"][1:]
            else:
                x["master_secret"] = x["master_secret"].upper()
            q = self.write_obj(x, "broken_" + mut)
            outputs.append(self.run_main(["info", str(q)])[1])
            outputs.append(self.run_main(["generate", "--out", str(q), "--overwrite"], confirm=lambda _p: "no")[1])
        for o in outputs:
            self.assert_no_leak(o, secret_vals)
            self.assert_no_leak(o, [b["master_secret"][1:], b["salt"][1:]])
        # the tool source has no logging and never prints a secret variable
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("_say", "print"):
                text = ast.unparse(n)
                for bad in ("master", "['salt']", "[\"salt\"]", "values", "integrity_check"):
                    self.assertNotIn(bad, text.replace("integrity:", ""), "print of a secret-bearing value")

    def test_16_no_command_line_secrets(self):
        parser = vp.build_parser()
        opts = []
        for a in parser._actions:
            if isinstance(a, vp.argparse._SubParsersAction):
                for sp in a.choices.values():
                    opts += [s for x in sp._actions for s in x.option_strings] + [x.dest for x in sp._actions]
        for o in opts:
            for word in ("secret", "master", "salt", "vault-id", "vault_id", "key", "hex"):
                self.assertNotIn(word, o)
        pasted = "a1" * 32
        p = self.make()
        rc, out = self.run_main(["validate", str(p), pasted])
        self.assertEqual(rc, vp.EXIT_USAGE)
        self.assertFalse(pasted in out, "rejected argument echoed")
        rc, out = self.run_main(["generate", "--out", str(self.path("z")), "--master", pasted])
        self.assertEqual(rc, vp.EXIT_USAGE)
        self.assertFalse(pasted in out, "rejected argument echoed")
        self.assertFalse(self.path("z").exists())
        # no environment variable carries secrets into the tool
        src = TOOL.read_text(encoding="utf-8")
        self.assertNotIn("os.environ[", src)
        self.assertNotIn("getenv", src)

    def test_17_temp_cleanup_and_stale_warning(self):
        self.make("ok")
        self.assertTrue(self.no_temp_files())
        stale = self.dir / (vp.TMP_PREFIX + "deadbeef")
        stale.write_bytes(b"x")
        rc, out = self.run_main(["generate", "--out", str(self.path("ok2"))])
        self.assertEqual(rc, 0)
        self.assertIn("leftover temporary", out)
        self.assertTrue(stale.exists(), "the tool must not silently delete files")

    def test_internal_error_no_traceback(self):
        with mock.patch.object(vp, "generate_values", mock.Mock(side_effect=ValueError("x" * 64))):
            rc, out = self.run_main(["generate", "--out", str(self.path("ie"))])
        self.assertEqual(rc, vp.EXIT_REFUSED)
        self.assertNotIn("Traceback", out)
        self.assertNotIn("x" * 64, out)

    def test_no_device_access_in_source(self):
        src = TOOL.read_text(encoding="utf-8").lower()
        for bad in ("import serial", "pyserial", "com4", "com5", "/dev/tty", "usb.core", "socket"):
            self.assertNotIn(bad, src)


if __name__ == "__main__":
    unittest.main()
