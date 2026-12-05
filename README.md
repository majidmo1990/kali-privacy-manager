# Kali Privacy Manager (KPM)

A modular command-line toolkit for privacy auditing on Kali Linux.

KPM is currently in its early development stage (v0.1.0).
The initial release focuses on read-only system and network auditing.

## Current Features

- System information audit
- Network interface inspection
- Default route inspection
- DNS configuration inspection
- Proxy environment variable inspection
- Basic network privacy findings
- JSON report generation
- Optional redaction of IP addresses, MAC addresses, and proxy hosts in network reports

## Requirements

- Kali Linux or a compatible Linux distribution
- Python 3.11 or newer
- pipx (recommended for installation)

## Installation

Install with pipx:

```bash
pipx install .
```

For development:

    python -m venv .venv
    source .venv/bin/activate
    pip install -e ".[dev]"

## Usage

    kpm --help
    kpm version
    kpm info
    kpm system
    kpm system --output system-report.json
    kpm network
    kpm network --json
    kpm network --json --redact
    kpm network --output network-report.json --redact

The `--redact` option requires `--json` or `--output`.

## Security and Privacy

- The current implementation is designed for read-only auditing.
- KPM does not intentionally modify network, DNS, firewall, or system configuration.
- Network auditing uses locally available system information and commands.
- KPM does not claim that system traffic is routed through Tor.
- A detected DNS resolver or proxy configuration does not prove that traffic is private or anonymous.
- Redaction is a convenience feature, not a guarantee of complete anonymization.

Network report redaction currently covers IP address values, MAC addresses, and proxy host values. Other metadata, such as interface names, timestamps, and configuration details, may remain in reports.

System reports may contain identifying information such as the hostname and username. Review reports before publishing or sharing them.

## Development and Tests

Run the test suite:

    python -m pytest -v

## Current Limitations

The following capabilities are planned but are not yet implemented:

- Dedicated Tor routing verification
- Browser privacy assessment
- Firewall security analysis
- Privacy profiles
- Configuration changes and automated hardening
- Backup and rollback workflows

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
