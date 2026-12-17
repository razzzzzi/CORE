"""Single source of the CORE3 package version.

Kept in its own module so two things hold at once:

* ``core3/__init__.py`` can import it as an ordinary top-level import -- the
  package module then has *no* code before its imports (previously
  ``__version__ = ...`` sat above them, which is what ruff E402 flags 21 times
  in that file); and
* ``core3/cli.py`` can import it directly instead of reaching into a
  partially initialised package with ``from . import __version__``, which only
  worked because ``__init__`` happened to assign it before importing ``cli``.

The release gate reads this file for the package version
(``core3.cli._release_version_and_seed``), with a fallback to ``__init__.py``
so older publish trees still verify.
"""

__version__ = "1.4.0"
