"""Tests for the command line interface (pydex.cli)."""
import contextlib
import io
import os
import tempfile
import unittest

from support import build_sample_dex, corpus_dex_bytes, has_corpus

from pydex.cli import main


def run_cli(*argv):
    """Run the CLI, returning ``(exit_code, stdout, stderr)``."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dex_path = os.path.join(self._tmp.name, "classes.dex")
        with open(self.dex_path, "wb") as handle:
            handle.write(build_sample_dex())


class InfoTests(CliTestCase):
    def test_info(self):
        code, out, _err = run_cli("info", self.dex_path)
        self.assertEqual(code, 0)
        self.assertIn("classes", out.lower())

    def test_verify_ok(self):
        code, out, _err = run_cli("verify", self.dex_path)
        self.assertEqual(code, 0)
        self.assertIn("ok", out.lower())

    def test_verify_detects_corruption(self):
        path = os.path.join(self._tmp.name, "broken.dex")
        data = bytearray(build_sample_dex())
        data[-6] ^= 0xFF
        with open(path, "wb") as handle:
            handle.write(bytes(data))
        code, out, _err = run_cli("verify", path)
        self.assertNotEqual(code, 0)
        self.assertIn("checksum", out.lower())

    def test_stats(self):
        code, out, _err = run_cli("stats", self.dex_path)
        self.assertEqual(code, 0)
        self.assertIn("instructions", out)
        self.assertIn("classes", out)


class ListingTests(CliTestCase):
    def test_list_classes(self):
        code, out, _err = run_cli("list", self.dex_path, "classes")
        self.assertEqual(code, 0)
        self.assertIn("Lcom/example/Probe;", out)
        self.assertIn("# 1 item", out)

    def test_list_methods(self):
        code, out, _err = run_cli("list", self.dex_path, "methods")
        self.assertEqual(code, 0)
        self.assertIn("answer", out)

    def test_list_fields(self):
        code, out, _err = run_cli("list", self.dex_path, "fields")
        self.assertEqual(code, 0)
        self.assertIn("counter", out)

    def test_list_filter(self):
        code, out, _err = run_cli("list", self.dex_path, "methods", "--filter", "ANSWER")
        self.assertEqual(code, 0)
        self.assertIn("# 1 item", out)


class DumpTests(CliTestCase):
    def test_dump_by_name(self):
        code, out, _err = run_cli("dump", self.dex_path, "answer")
        self.assertEqual(code, 0)
        self.assertIn("const/16", out)
        self.assertIn("return", out)

    def test_dump_by_descriptor(self):
        code, out, _err = run_cli("dump", self.dex_path, "Lcom/example/Probe;->double(I)I")
        self.assertEqual(code, 0)
        self.assertIn("add-int/lit8", out)

    def test_missing_method(self):
        code, out, _err = run_cli("dump", self.dex_path, "nope")
        self.assertEqual(code, 2)
        self.assertIn("not found", _err)


class RebuildTests(CliTestCase):
    def test_rebuild(self):
        output = os.path.join(self._tmp.name, "out.dex")
        code, _out, _err = run_cli("rebuild", self.dex_path, "-o", output)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(output))
        with open(output, "rb") as handle:
            rebuilt = handle.read()
        self.assertEqual(rebuilt[:4], b"dex\n")
        code, out, _err = run_cli("verify", output)
        self.assertEqual(code, 0, out + _err)

    def test_diff_identical(self):
        code, out, _err = run_cli("diff", self.dex_path, self.dex_path)
        self.assertEqual(code, 0)
        self.assertIn("0", out)

    def test_diff_changed(self):
        patched = os.path.join(self._tmp.name, "patched.dex")
        import pydex

        dex = pydex.DexFile.from_bytes(build_sample_dex())
        implementation = dex.get_class("Lcom/example/Probe;").find_method("answer").implementation()
        pydex.patch_opcode(implementation, 0, "const/16", lit=7)
        with open(patched, "wb") as handle:
            handle.write(dex.to_bytes())
        code, out, _err = run_cli("diff", self.dex_path, patched)
        self.assertEqual(code, 0)
        self.assertIn("methods with different bytecode: 1", out)

    def test_strings(self):
        code, out, _err = run_cli("strings", self.dex_path)
        self.assertEqual(code, 0)
        self.assertIn("com/example/Probe", out)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_file(self):
        code, _out, err = run_cli("info", "/nonexistent/file.dex")
        self.assertNotEqual(code, 0)
        self.assertTrue(err)

    def test_not_a_dex(self):
        with tempfile.NamedTemporaryFile(suffix=".dex", delete=False) as handle:
            handle.write(b"not a dex file at all")
            path = handle.name
        self.addCleanup(os.unlink, path)
        code, _out, err = run_cli("info", path)
        self.assertNotEqual(code, 0)
        self.assertTrue(err)


@unittest.skipUnless(has_corpus(), "corpus DEX not available")
class CorpusCliTests(CliTestCase):
    def setUp(self):
        super().setUp()
        with open(self.dex_path, "wb") as handle:
            handle.write(corpus_dex_bytes())

    def test_verify_real_apk_dex(self):
        code, out, _err = run_cli("verify", self.dex_path)
        self.assertEqual(code, 0)
        self.assertIn("ok", out.lower())

    def test_list_real_classes(self):
        code, out, _err = run_cli("list", self.dex_path, "classes")
        self.assertEqual(code, 0)
        self.assertIn("# 1129 item(s)", out)


if __name__ == "__main__":
    unittest.main()
