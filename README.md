
# DNS Blocklists

Automatically generated DNS blocklists for OPNsense,
Unbound DNS and compatible DNS filtering systems.

## Available Blocklists

| Category | File | Description |
|---|---|---|
| Gaming | [gaming.txt](lists/gaming.txt) | Gaming platforms and related services |
| Streaming | [streaming.txt](lists/streaming.txt) | Video and music streaming services, excluding YouTube |

## Raw URLs

### Gaming

https://raw.githubusercontent.com/zeus2056/dns-blocklists/main/lists/gaming.txt

### Streaming

https://raw.githubusercontent.com/zeus2056/dns-blocklists/main/lists/streaming.txt

## Features

- Automatic daily updates using GitHub Actions.
- DNS domain and wildcard format.
- Duplicate entry removal.
- Unsupported rule filtering.
- YouTube exclusion and domain overlap checks.
- Filtering of selected shared infrastructure domains.
- Separate gaming and streaming blocklists.

## Update Schedule

The blocklists are scheduled to update daily at
03:00 UTC (06:00 Turkey time).

Manual updates are also supported through GitHub Actions.

## Upstream Source

This project uses service definitions from:

- AdGuard HostlistsRegistry
- https://github.com/AdguardTeam/HostlistsRegistry

Original service data:

https://adguardteam.github.io/HostlistsRegistry/assets/services.json

All credit for the original service definitions belongs
to AdGuard and the respective contributors.

## Modifications

The upstream service definitions are modified by:

- Converting supported Adblock rules into DNSBL entries.
- Separating gaming and streaming categories.
- Excluding YouTube and selected unrelated services.
- Filtering selected domains to reduce collateral blocking.
- Removing unsupported rule formats and duplicate entries.

The generation source code is available in
scripts/generate.py.

## Limitations

DNS-based filtering cannot guarantee complete application
blocking. Applications may use shared infrastructure,
encrypted DNS, direct IP connections or alternative domains.

False positives and incomplete blocking are possible.
Review and test the lists before production deployment.

## License

This repository is licensed under the GNU General
Public License v3.0.

See the LICENSE file for the full license text.

Upstream project:
https://github.com/AdguardTeam/HostlistsRegistry

This is an independent project and is not officially
affiliated with AdGuard or OPNsense.
