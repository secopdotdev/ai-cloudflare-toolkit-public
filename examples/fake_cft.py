"""`cft` against the fake API, for trying the shell recipes offline.

    CFT="python examples/fake_cft.py" sh examples/dns.sh
"""
from __future__ import annotations

import sys

import fake_cloudflare

from cloudflare_toolkit import cli

if __name__ == "__main__":
    fake_cloudflare.install()
    sys.exit(cli.main(sys.argv[1:]))
