# Kali Privacy Manager (KPM)

A modular command-line toolkit for privacy auditing and controlled network configuration management on Kali Linux.

KPM combines system and network auditing with controlled MAC and DNS management, transaction confirmation, and automatic recovery mechanisms.

**Version:** 0.1.0
**Status:** Early development

## Features

### System Auditing
- System information inspection
- Operating system and environment information
- Read-only system auditing

### Network Auditing
- Network interface inspection
- Default route inspection
- DNS configuration inspection
- Proxy environment variable inspection
- Network privacy findings
- Network configuration analysis

### DNS Management
- DNS configuration inspection
- DNS integrity checks
- DNS-over-TLS (DoT) checks
- DNS-over-HTTPS (DoH) checks
- DNS configuration dry-run
- Cloudflare IPv4 DNS application
- Transaction confirmation
- Automatic rollback and recovery

### MAC Address Management
- Network interface MAC inspection
- MAC address generation
- MAC change preview
- Controlled MAC address management
- Transaction confirmation
- Automatic rollback and recovery

### Firewall and Traffic Routing
- Firewall configuration inspection
- Firewall security analysis
- Traffic routing inspection
- Network route and interface analysis

### Tor
- Local Tor service inspection
- Tor process and SOCKS listener checks
- Tor bootstrap status inspection
- Explicit connection testing through Tor SOCKS

### Reports and Privacy
- JSON network report generation
- Optional redaction of IP addresses, MAC addresses, and proxy hosts
- Local inspection without sending audit reports to an external service

Redaction is a convenience feature, not a guarantee of complete anonymization. Review reports before sharing them.

## Requirements

- Kali Linux or a compatible Linux distribution
- Python 3.11 or newer
- NetworkManager for related network management features
- systemd for automatic recovery services
- pipx (recommended for CLI installation)

The privileged recovery installer also checks for required system utilities, including `systemd-run`, `systemctl`, `nmcli`, `ip`, and `resolvectl`.

## Installation

### Install the Python CLI

Install the CLI with pipx from the project root:

```bash
pipx install .
```

This installs the Python application and its dependencies. It does not install the privileged recovery helpers.

### Development Installation

For development and testing:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### Privileged Recovery Helpers

MAC and DNS automatic recovery require privileged helper scripts and systemd recovery services.

These files are provided in the project's `scripts/` directory and are not included in the Python wheel.

To install them:

1. Obtain the project source and keep the `scripts/` directory intact.
2. Open a terminal in the project's root directory.
3. Make sure no MAC or DNS transaction is pending.
4. Run:

```bash
sudo python3 scripts/locked-install.py
```

The installer validates protected paths, installs root-owned recovery helpers, and enables the recovery services.

**Important:** Do not run this command from the pipx installation directory. Run it from the original project source directory, where `scripts/locked-install.py` and the related helper files are available.

Do not run the installer while a MAC or DNS transaction is pending. Resolve pending transactions first.

## Usage

Show available commands:

```bash
kpm --help
```

Show the application version:

```bash
kpm version
```

Show system information:

```bash
kpm info
```

Run a system audit:

```bash
kpm system
```

Run a network audit:

```bash
kpm network
```

Display network information in JSON format:

```bash
kpm network --json
```

Generate a redacted JSON network report:

```bash
kpm network --json --redact
```

Save a network report:

```bash
kpm network --output network-report.json
```

Inspect and manage MAC addresses:

```bash
kpm mac
```

Preview a MAC address change:

```bash
kpm mac-dry-run --interface wlan0 --generate
```

Run DNS integrity checks:

```bash
kpm dns-integrity
```

Preview DNS configuration changes:

```bash
kpm dns-dry-run
```

Apply Cloudflare IPv4 DNS:

```bash
sudo kpm dns-apply
```

Confirm a pending MAC transaction:

```bash
sudo kpm mac-confirm --transaction-id YOUR_TRANSACTION_ID
```

Confirm a pending DNS transaction:

```bash
sudo kpm dns-confirm --transaction-id YOUR_TRANSACTION_ID
```

Roll back a pending DNS transaction:

```bash
sudo kpm dns-rollback --transaction-id YOUR_TRANSACTION_ID
```

Inspect local Tor status:

```bash
kpm tor-status
```

Test a connection through Tor SOCKS:

```bash
kpm tor-test
```

Use `kpm COMMAND --help` to inspect the available options for each command.

## Security and Recovery

KPM uses transaction-based mechanisms for supported MAC and DNS changes.

- Changes can be previewed before application.
- Pending transactions require confirmation.
- Automatic recovery mechanisms are provided for supported operations.
- Recovery helpers are installed with restricted permissions.
- Protected state files are stored under `/var/lib/kpm`.

Do not interrupt an active network transaction without understanding its recovery state.

## Limitations

- KPM is under active development.
- Some features depend on NetworkManager, systemd, and system utilities available on the host.
- DNS application currently targets Cloudflare IPv4 DNS.
- Tor testing requires a locally available Tor SOCKS service.
- Redaction does not guarantee complete anonymization.
- Not every network configuration or Linux distribution is supported.

Always review the proposed changes and understand the recovery process before applying network configuration changes.

## License

MIT License
