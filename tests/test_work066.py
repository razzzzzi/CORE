"""CLI help completeness (round 44).

Measured before this guard existed: 51 of 126 ``add_argument`` calls carried no
``help=``, so ``core3 get --help`` printed ``--k K``, ``--address ADDRESS``,
``--include-pending`` and ``--json`` with no explanation at all.  Subcommands
were fully covered (25/25); only options were bare.

``--help`` is the primary discovery surface for a CLI, so a flag a user cannot
understand is a usability defect even when the code works.  These tests pin
both dimensions so a newly added flag cannot ship undocumented.
"""

import ast
import pathlib
import unittest

WORKSPACE = pathlib.Path(__file__).resolve().parent.parent


def _cli_source_path() -> pathlib.Path:
    """Locate ``cli.py`` in either layout.

    The flat workspace keeps it at ``core3/cli.py``; the publish tree uses the
    ``src/`` layout at ``src/core3/cli.py``.  Resolve through the imported
    package so the guard works in both (round 44: a hardcoded path made this
    test pass locally and fail in the publish sweep).
    """
    import core3

    return pathlib.Path(core3.__file__).resolve().parent / "cli.py"


CLI = _cli_source_path()


def _argparse_calls(attr: str):
    """Yield every ``<something>.add_argument/add_parser(...)`` AST call."""
    tree = ast.parse(CLI.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == attr
        ):
            yield node


class CliHelpCoverageTests(unittest.TestCase):
    def test_every_option_documents_itself(self):
        missing = []
        total = 0
        for call in _argparse_calls("add_argument"):
            total += 1
            if not any(kw.arg == "help" for kw in call.keywords):
                flags = [a.value for a in call.args if isinstance(a, ast.Constant)]
                missing.append((flags, call.lineno))
        self.assertGreater(total, 100, "the CLI should have many options")
        self.assertEqual(
            missing, [],
            f"{len(missing)} option(s) print bare in --help: {missing[:6]}",
        )

    def test_every_subcommand_has_a_summary(self):
        missing = []
        for call in _argparse_calls("add_parser"):
            if not any(kw.arg == "help" for kw in call.keywords):
                name = call.args[0].value if call.args else "?"
                missing.append((name, call.lineno))
        self.assertEqual(missing, [], f"subcommand(s) without help=: {missing}")

    def test_the_common_flags_explain_themselves(self):
        # Spot-check the flags that were actually blank in the shipped help,
        # so a regression is caught by meaning and not only by AST counting.
        text = CLI.read_text(encoding="utf-8")
        for flag, hint in (
            ("--json", "JSON"),
            ("--k", "number of hits"),
            ("--address", "boost"),
            ("--include-pending", "pending"),
            ("--include-expired", "ttl"),
            ("--allow-unsigned", "dry run"),
        ):
            with self.subTest(flag=flag):
                idx = text.find(f'.add_argument("{flag}"')
                self.assertNotEqual(idx, -1, f"{flag} not found in cli.py")
                # The help string for this option is on the same call.
                window = text[idx: idx + 240]
                self.assertIn("help=", window, f"{flag} has no help=")
                self.assertIn(hint, window, f"{flag} help lacks {hint!r}")

    def test_help_output_is_actually_rendered(self):
        # AST says every option has help=; prove the user sees it.
        import subprocess
        import sys

        proc = subprocess.run(
            [sys.executable, "-m", "core3", "get", "--help"],
            cwd=str(WORKSPACE), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr[-500:])
        out = proc.stdout
        self.assertIn("emit machine-readable JSON", out)
        self.assertIn("number of hits to return", out)
        self.assertIn("include entries still pending verification", out)
        # argparse renders an option whose help is empty as a line holding
        # only the flag/usage text, with the next line being another option
        # or a blank line.  Assert no option line is left undescribed.
        lines = out.splitlines()
        bare = []
        for i, line in enumerate(lines):
            stripped = line.strip()
            if not stripped.startswith("-") or stripped.endswith(":"):
                continue
            # An argparse help entry starts at a small indent and wraps its
            # description either onto the same line or the following ones.
            nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
            same_line_described = "  " in stripped[2:]
            continued = bool(nxt) and not nxt.startswith("-") and ":" not in nxt[:1]
            if not (same_line_described or continued):
                bare.append(stripped)
        self.assertEqual(bare, [], f"options printed with no description: {bare}")


if __name__ == "__main__":
    unittest.main()
