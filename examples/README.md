# Examples

Each recipe comes as a `cft` shell script and a Python API script, and each runs on its own. By
default they send no write to Cloudflare: they read or preview. The firewall recipes do write
local files: they append new events to `firewall-out/events.log` and save their cursor in
`firewall-out/state.json` (change the directory with `OUT=` for the script, `--out` for Python).

| Topic | CLI | Python API |
|---|---|---|
| DNS records | `dns.sh` | `dns_records.py` |
| Firewall events | `firewall.sh` | `firewall_events.py` |
| HSTS and origin TLS | `hsts_tls.sh` | `hsts_tls.py` |
| Credential resolution | `credentials.sh` | `resolve_credentials.py` |

Run them from the repository root, with the package installed (`pip install .`).

## Offline, against a fake

No account, token or network is needed. `fake_cft.py` is `cft` with a canned API that knows only
the zone `example.com`; the Python recipes take `--fake`.

```bash
CFT="python examples/fake_cft.py" sh examples/dns.sh
python examples/dns_records.py --fake
```

## Against your zone

The token comes from the environment or the credential store, never from the command line (see
[`../docs/automation-quickstart.md`](../docs/automation-quickstart.md)).

`dns.sh` previews an update and a delete of `app.<your domain>`; name one of your CNAME records as
its second argument if you have no such record.

```bash
sh examples/dns.sh your-domain.example www.your-domain.example
python examples/dns_records.py --fqdn your-domain.example
```
