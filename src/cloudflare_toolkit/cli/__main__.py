"""Allow `python -m cloudflare_toolkit.cli` to invoke the `cft` entry point.

A package (a directory with `__init__.py`) is not directly executable via `-m`
without a `__main__.py` submodule -- `python -m cloudflare_toolkit.cli` fails with
"cannot be directly executed" otherwise.
"""
from __future__ import annotations

import sys

from cloudflare_toolkit.cli import main

if __name__ == "__main__":
    sys.exit(main())
