"""Concurrent bootstrap: one key must win; fill must tolerate the race.

Two processes bootstrapping one fresh root raced three ways (round 55,
measured with spawn storms):

* key creation used replace-over: both creators installed their own key
  (last replace won) while each kept signing with its ephemeral key, so
  every stored signature was unverifiable against the surviving key;
* the loser's seed fill hit the strictly-greater version gate because the
  winner landed entries between its check and its put;
* a hard-link install initially left ``.key-*.tmp`` litter behind.

Contract now: key installation is create-only (link into place; losers
adopt the winner's key, explicit keys refuse mismatches), and seed fill
reloads-and-skips only when a competitor's version now satisfies the seed.
"""

import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry, generate_key, load_key
from tests.helpers import FIXED_KEY, cleanup, tmp_root


class ConcurrentBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("bootconc")

    def tearDown(self):
        cleanup(self.root)

    def test_create_only_key_install_adopts_the_winner(self):
        """Simulate the race: a rival key lands between check and install."""
        import core3.registry as registry_module

        target = self.root / "core3.key"
        rival = bytes(range(32, 64))
        # Rival creator installs first (as if it won the race).
        (self.root / "core3.key").write_text(rival.hex(), encoding="utf-8")

        key = generate_key(target)
        self.assertEqual(key, rival)
        self.assertEqual(load_key(target), rival)
        self.assertEqual(list(self.root.glob(".key-*.tmp")), [])

        # Structural pin: install is link-based create-only, never replace-over
        # on the success path.
        source = pathlib.Path(registry_module.__file__).read_text(encoding="utf-8")
        install = source.split("def _install_key_create_only", 1)[1].split(
            "\n\ndef ", 1
        )[0]
        self.assertIn("os.link(tmp_path, target)", install)
        self.assertIn("tmp_path.unlink(missing_ok=True)", install)

    def test_concurrent_fill_conflict_converges(self):
        """A competitor landing entries mid-fill must not fault the loser."""
        from core3.errors import ConflictError

        # Fresh root: the fill will put every seed entry.  The injector
        # lands the first entry itself (as a racing process would) and then
        # raises ConflictError, forcing the reload-and-skip path.
        real_put = Registry.put
        fired = {"yes": False}

        def racing_put(self_reg, entry, *args, **kwargs):
            if not fired["yes"]:
                fired["yes"] = True
                # Competitor writes the same address/version first.
                real_put(self_reg, entry, *args, **kwargs)
                raise ConflictError("simulated race: competitor landed first")
            return real_put(self_reg, entry, *args, **kwargs)

        Registry.put = racing_put
        try:
            report = bootstrap(self.root, key=FIXED_KEY)
        finally:
            Registry.put = real_put

        self.assertTrue(fired["yes"], "race injector never fired")
        self.assertEqual(report["entries"], 17)
        reopened = Registry.open(self.root, key=FIXED_KEY)
        self.assertTrue(reopened.verify_integrity()["ok"])


if __name__ == "__main__":
    unittest.main()
