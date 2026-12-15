import json
from pathlib import Path

import typer

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from kpm import __version__
from kpm.modules.system import get_system_info
from kpm.modules.network import get_network_info
from kpm.modules.network_analysis import analyze_network
from kpm.modules import connection_manager, mac_transaction
from kpm.modules.mac_manager import (
    list_interfaces,
    get_interface_info,
    generate_random_mac,
    build_change_plan,
    apply_mac_change,
)
from kpm.reports.system_json import (
    generate_system_report,
    export_system_report,
)
from kpm.reports.network_json import (
    generate_network_report,
    export_network_report,
)

app = typer.Typer(
    name="kpm",
    help="Kali Privacy Manager - Privacy auditing and network configuration management",
    no_args_is_help=False,
    rich_markup_mode="rich"
)

console = Console()


def show_banner():
    console.print(
        Panel(
            "[bold green]KALI PRIVACY MANAGER[/bold green]\n"
            "[dim]PRIVACY AUDITING & NETWORK MANAGEMENT[/dim]\n"
            f"[dim]Version {__version__}[/dim]",
            border_style="green",
            expand=False
        )
    )


def show_system_info():
    info = get_system_info()

    table = Table(title="System Audit", border_style="green")
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="white")

    rows = [
        ("Operating System", info["os"]),
        ("Kernel", info["kernel"]),
        ("Architecture", info["architecture"]),
        ("Python", info["python"]),
        ("Hostname", info["hostname"]),
        ("Username", info["username"]),
        ("Package Manager", info["package_manager"]),
        ("Root Access", "Yes" if info["is_root"] else "No"),
    ]

    for key, value in rows:
        table.add_row(key, str(value))

    console.print(table)



def show_system_audit():
    info = get_system_info()

    show_system_info()

    cpu = Table(title="CPU", border_style="green")
    cpu.add_column("Property", style="cyan")
    cpu.add_column("Value")
    cpu.add_row("Model", str(info["cpu"]["model"]))
    cpu.add_row("Logical Cores", str(info["cpu"]["logical_cores"]))
    console.print(cpu)

    memory = Table(title="Memory", border_style="green")
    memory.add_column("Property", style="cyan")
    memory.add_column("Value")
    for key, label in (
        ("total_bytes", "Total"),
        ("used_bytes", "Used"),
        ("available_bytes", "Available"),
    ):
        memory.add_row(label, f'{info["memory"][key] / (1024 ** 3):.2f} GiB')

    memory_warning = info["memory"]["status"] == "warning"
    memory.add_row("Available %", f'{info["memory"]["available_percent"]:.1f}%')
    memory.add_row(
        "Status",
        "[bold red]WARNING[/bold red]" if memory_warning else "[green]OK[/green]",
    )
    console.print(memory)

    if memory_warning:
        console.print(
            f'[bold red]WARNING:[/bold red] Low available memory '
            f'({info["memory"]["available_percent"]:.1f}% available).'
        )

    storage = Table(title="Storage", border_style="green")
    storage.add_column("Device", style="cyan")
    storage.add_column("Mount")
    storage.add_column("Filesystem")
    storage.add_column("Total")
    storage.add_column("Used")
    storage.add_column("Free")
    storage.add_column("Free %")
    storage.add_column("Status")

    for item in info["storage"]:
        total = item["total_bytes"]
        free = item["free_bytes"]
        free_percent = item["free_percent"]
        warning = item["status"] == "warning"

        storage.add_row(
            item["device"],
            item["mountpoint"],
            item["filesystem"],
            f'{total / (1024 ** 3):.2f} GiB',
            f'{item["used_bytes"] / (1024 ** 3):.2f} GiB',
            f'{free / (1024 ** 3):.2f} GiB',
            f"{free_percent:.1f}%",
            "[bold red]WARNING[/bold red]" if warning else "[green]OK[/green]",
        )
    console.print(storage)

    low_space = [
        item for item in info["storage"]
        if item["status"] == "warning"
    ]
    if low_space:
        for item in low_space:
            percent = item["free_percent"]
            console.print(
                f'[bold red]WARNING:[/bold red] Low disk space on '
                f'{item["mountpoint"]} ({percent:.1f}% free).'
            )

def show_network_info(firewall_root=False):
    info = get_network_info(firewall_root=firewall_root)

    interfaces = Table(title="Network Interfaces", border_style="green")
    interfaces.add_column("Interface", style="cyan")
    interfaces.add_column("State")
    interfaces.add_column("IP Addresses")

    for item in info["interfaces"]:
        addresses = [
            f'{addr["address"]}/{addr["prefix_length"]}'
            for addr in item["addresses"]
            if addr.get("address")
        ]

        interfaces.add_row(
            item["name"],
            item["state"],
            ", ".join(addresses) if addresses else "None",
        )

    console.print(interfaces)

    routes = Table(title="Default Routes", border_style="blue")
    routes.add_column("Interface", style="cyan")
    routes.add_column("Gateway")
    routes.add_column("Metric")

    for route in info["default_routes"]:
        routes.add_row(
            route["interface"] or "Unknown",
            route["gateway"] or "Not specified",
            str(route["metric"] if route["metric"] is not None else "-"),
        )

    console.print(routes)

    dns = Table(title="DNS Configuration", border_style="yellow")
    dns.add_column("Source", style="cyan")
    dns.add_column("DNS Servers")

    dns.add_row(
        info["dns"]["source"],
        ", ".join(info["dns"]["servers"]) or "Not detected",
    )

    console.print(dns)

    proxies = Table(title="Proxy Environment", border_style="magenta")
    proxies.add_column("Variable", style="cyan")
    proxies.add_column("Scheme")
    proxies.add_column("Host")
    proxies.add_column("Port")

    for proxy in info["proxies"]:
        proxies.add_row(
            proxy["variable"],
            proxy["scheme"],
            proxy["host"] or "Unknown",
            str(proxy["port"] or "-"),
        )

    if info["proxies"]:
        console.print(proxies)
    else:
        console.print("[dim]No proxy environment variables detected.[/dim]")


    show_network_findings(info)


def show_network_findings(info):
    findings = analyze_network(info)

    table = Table(
        title="Network Privacy Analysis",
        border_style="green",
        show_lines=True,
    )
    table.add_column("Severity", width=10)
    table.add_column("Finding", style="bold")
    table.add_column("Evidence")
    table.add_column("Explanation")

    severity_styles = {
        "INFO": "cyan",
        "LOW": "green",
        "MEDIUM": "yellow",
        "HIGH": "red",
    }

    for finding in findings:
        severity = finding.get("severity", "INFO")
        style = severity_styles.get(severity, "white")

        table.add_row(
            f"[{style}]{severity}[/{style}]",
            finding.get("title", "Unknown finding"),
            finding.get("evidence", "-"),
            finding.get("explanation", "-"),
        )

    console.print(table)



def show_mac_manager(interface=None, generate=False):
    selected = [interface] if interface else list_interfaces()

    table = Table(title="MAC Address Manager", border_style="green")
    table.add_column("Interface", style="cyan")
    table.add_column("MAC Address")
    table.add_column("State")
    table.add_column("Type")

    for name in selected:
        try:
            info = get_interface_info(name)
        except (ValueError, OSError) as exc:
            console.print(f"[red]{exc}[/red]")
            continue

        table.add_row(
            info["name"],
            info["mac"] or "Unknown",
            info["state"] or "Unknown",
            "Wireless" if info["is_wireless"] else "Wired/Other",
        )

    console.print(table)

    if generate:
        if not interface:
            raise typer.BadParameter(
                "--generate requires --interface."
            )

        candidate = generate_random_mac()
        plan = build_change_plan(interface, candidate)

        plan_table = Table(title="MAC Change Plan", border_style="yellow")
        plan_table.add_column("Property", style="cyan")
        plan_table.add_column("Value")

        for key, value in plan.items():
            plan_table.add_row(key, str(value))

        console.print(plan_table)
        console.print(
            "[yellow]Plan only: no network settings were changed.[/yellow]"
        )

def show_menu():
    show_banner()

    table = Table(title="Main Menu", border_style="green")
    table.add_column("Option", style="bold green")
    table.add_column("Module")

    table.add_row("1", "System Audit")
    table.add_row("2", "Network & DNS Audit")
    table.add_row("3", "MAC Address Manager")
    table.add_row("0", "Exit")

    console.print(table)


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is not None:
        return

    show_menu()
    choice = typer.prompt("Select an option", default="0")

    if choice == "1":
        show_system_info()
    elif choice == "2":
        show_network_info()
    elif choice == "3":
        interface = typer.prompt("Interface", default="wlan0")
        show_mac_manager(interface, generate=True)
    elif choice == "0":
        console.print("[dim]Goodbye.[/dim]")
    else:
        console.print("[yellow]This module is not implemented yet.[/yellow]")


@app.command()
def mac_dry_run(
    interface: str = typer.Option(..., "--interface", "-i"),
    address: str = typer.Option(None, "--address"),
    generate: bool = typer.Option(False, "--generate"),
):
    """Preview a MAC change without modifying network settings."""
    try:
        if generate and address:
            raise typer.BadParameter(
                "Choose --generate or --address, not both."
            )

        candidate = generate_random_mac() if generate else address

        if not candidate:
            raise typer.BadParameter(
                "Specify --address or --generate."
            )

        plan = connection_manager.build_mac_dry_run(
            interface, candidate
        )

        table = Table(title="MAC Change Dry Run", border_style="yellow")
        table.add_column("Property", style="cyan")
        table.add_column("Value")

        for key, value in plan.items():
            table.add_row(key, str(value))

        console.print(table)
        console.print(
            "[yellow]Preview only: no network settings were changed.[/yellow]"
        )

    except (ValueError, RuntimeError, PermissionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@app.command()
def version():
    """Show application version."""
    console.print(f"Kali Privacy Manager [green]{__version__}[/green]")


@app.command()
def info():
    """Show system information."""
    show_system_info()


@app.command()
def system(
    json_output: bool = typer.Option(
        False, "--json", help="Print the audit report as JSON."
    ),
    output: Path = typer.Option(
        None, "--output", "-o", help="Save the JSON report to a file."
    ),
):
    """Run a read-only system audit."""

    if output is not None:
        try:
            path = export_system_report(output)
            console.print(f"[green]Report saved:[/green] {path}")
        except OSError as exc:
            console.print(f"[red]Could not save report:[/red] {exc}")
            raise typer.Exit(code=1)

    elif json_output:
        console.print_json(
            json.dumps(generate_system_report(), ensure_ascii=False)
        )
    else:
        show_system_audit()


@app.command()
def network(
    json_output: bool = typer.Option(
        False, "--json", help="Print the network audit as JSON."
    ),
    output: Path = typer.Option(
        None, "--output", "-o", help="Save the JSON report to a file."
    ),
    redact: bool = typer.Option(
        False,
        "--redact",
        help="Redact IP, MAC, and proxy host values in JSON reports.",
    ),
    include_dns_integrity: bool = typer.Option(
        False,
        "--include-dns-integrity",
        help="Run explicit active DNS, DoT, and DoH integrity checks.",
    ),
    include_tor_test: bool = typer.Option(
        False,
        "--include-tor-test",
        help="Test one request through the local Tor SOCKS proxy.",
    ),
    firewall_root: bool = typer.Option(
        False,
        "--firewall-root",
        help="Read firewall rules using non-interactive sudo.",
    ),
):
    """Run a read-only network and DNS audit."""

    if redact and output is None and not json_output:
        raise typer.BadParameter(
            "--redact requires either --json or --output."
        )
    if include_dns_integrity and output is None and not json_output:
        raise typer.BadParameter(
            "--include-dns-integrity requires either --json or --output."
        )
    if include_tor_test and output is None and not json_output:
        raise typer.BadParameter(
            "--include-tor-test requires either --json or --output."
        )

    if output is not None:
        try:
            path = export_network_report(
                output,
                redact=redact,
                include_dns_integrity=include_dns_integrity,
                include_tor_test=include_tor_test,
                firewall_root=firewall_root,
            )
            console.print(f"[green]Report saved:[/green] {path}")
        except OSError as exc:
            console.print(f"[red]Could not save report:[/red] {exc}")
            raise typer.Exit(code=1)

    elif json_output:
        console.print_json(
            json.dumps(
                generate_network_report(
                    redact=redact,
                    include_dns_integrity=include_dns_integrity,
                    include_tor_test=include_tor_test,
                    firewall_root=firewall_root,
                ),
                ensure_ascii=False,
            )
        )
    else:
        show_network_info(firewall_root=firewall_root)



@app.command()
def mac(
    interface: str = typer.Option(
        None, "--interface", "-i",
        help="Network interface."
    ),
    generate: bool = typer.Option(
        False, "--generate",
        help="Generate a random locally administered MAC."
    ),
    address: str = typer.Option(
        None, "--address",
        help="Specify the new MAC address."
    ),
    apply: bool = typer.Option(
        False, "--apply",
        help="Apply the MAC change."
    ),
    allow_disconnect: bool = typer.Option(
        False, "--allow-disconnect",
        help="Permit changing an interface with the default route."
    ),
):
    """Inspect, generate, and manage interface MAC addresses."""
    try:
        if not apply:
            show_mac_manager(interface, generate)
            if address:
                console.print("[yellow]Use --apply to apply an address.[/yellow]")
            return

        if not interface:
            raise typer.BadParameter("--apply requires --interface.")

        if generate and address:
            raise typer.BadParameter("Choose --generate or --address, not both.")

        new_mac = generate_random_mac() if generate else address

        if not new_mac:
            raise typer.BadParameter(
                "--apply requires --generate or --address."
            )

        interface_info = get_interface_info(interface)

        managed = connection_manager.is_device_managed(interface)

        if managed and not interface_info["is_wireless"]:
            raise RuntimeError(
                "This NetworkManager-managed interface is not yet supported "
                "by the profile MAC manager. No changes were made."
            )

        if interface_info["is_wireless"] and managed:
            active_profile = connection_manager.get_managed_active_profile(
                interface
            )
        else:
            active_profile = None

        if active_profile:
            plan = connection_manager.build_connection_plan(
                active_profile["uuid"], new_mac
            )

            if plan["interface"] != interface:
                raise RuntimeError("Selected profile belongs to another interface.")

            current_mac = interface_info["mac"]
            method = "NetworkManager profile"
            profile_name = active_profile["uuid"]
        else:
            plan = build_change_plan(interface, new_mac)
            current_mac = plan["current_mac"]
            method = "Direct interface configuration"
            profile_name = "Not applicable"

        if current_mac.lower() == new_mac.lower():
            console.print("[yellow]The interface already uses this MAC.[/yellow]")
            return

        console.print(Panel(
            f"[cyan]Interface:[/cyan] {interface}\\n"
            f"[cyan]Current MAC:[/cyan] {current_mac}\\n"
            f"[cyan]New MAC:[/cyan] {new_mac}\\n"
            f"[cyan]Method:[/cyan] {method}\\n"
            f"[cyan]Profile:[/cyan] {profile_name}\\n"
            f"[cyan]Allow disconnect:[/cyan] {allow_disconnect}",
            title="MAC Change Confirmation",
            border_style="yellow",
        ))

        if not typer.confirm("Apply this change?", default=False):
            console.print("[yellow]Cancelled.[/yellow]")
            return

        if active_profile:
            result = connection_manager.apply_profile_mac(
                active_profile["uuid"],
                new_mac,
                allow_disconnect=allow_disconnect,
            )
        else:
            result = apply_mac_change(
                interface,
                new_mac,
                allow_disconnect=allow_disconnect,
            )

        console.print_json(data=result)

        if result.get("confirmation_required"):
            transaction_id = result["transaction_id"]
            console.print(
                "[yellow]MAC/network verification passed. "
                "Rollback timer is active.[/yellow]"
            )
            console.print(
                "[bold cyan]After confirming connectivity, run:[/bold cyan]"
            )
            console.print(
                f"[bold]sudo kpm mac-confirm "
                f"--transaction-id {transaction_id}[/bold]"
            )
        else:
            console.print("[green]MAC change verified.[/green]")

    except (ValueError, RuntimeError, PermissionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)




@app.command("dns-integrity")
def dns_integrity():
    """Run active DNS, DNS-over-TLS and DNS-over-HTTPS integrity checks."""
    from kpm.modules import dns_integrity as integrity

    try:
        result = integrity.run_integrity_check()
        console.print_json(json.dumps(result, indent=2, ensure_ascii=False))
    except (ValueError, RuntimeError, PermissionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@app.command("dns-dry-run")
def dns_dry_run(
    interface: str = typer.Option("wlan0", "--interface", "-i"),
):
    """Preview DNS settings without changing the network."""
    from kpm.modules import dns_manager

    try:
        result = dns_manager.build_dns_dry_run(
            interface,
            ipv4_dns=["1.1.1.1", "1.0.0.1"],
            ipv6_dns=[],
            ignore_auto_dns=True,
        )
        console.print_json(json.dumps(result, indent=2))
    except (ValueError, RuntimeError, PermissionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@app.command("dns-apply")
def dns_apply(
    interface: str = typer.Option("wlan0", "--interface", "-i"),
    allow_disconnect: bool = typer.Option(
        False,
        "--allow-disconnect",
        help="Allow reconnecting the active network profile.",
    ),
):
    """Apply Cloudflare IPv4 DNS with automatic rollback."""
    from kpm.modules import dns_manager

    try:
        result = dns_manager.apply_dns_settings(
            interface,
            ipv4_dns=["1.1.1.1", "1.0.0.1"],
            ipv6_dns=[],
            ignore_auto_dns=True,
            allow_disconnect=allow_disconnect,
            rollback_seconds=120,
        )
        console.print_json(json.dumps(result, indent=2))

        if result.get("status") == "pending_confirmation":
            console.print(
                "[bold yellow]Verify connectivity, then confirm with:[/bold yellow]"
            )
            console.print(
                "[bold]sudo kpm dns-confirm --transaction-id "
                f"{result['transaction_id']}[/bold]"
            )
    except (ValueError, RuntimeError, PermissionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@app.command("dns-confirm")
def dns_confirm(
    transaction_id: str = typer.Option(
        ...,
        "--transaction-id",
        help="Pending DNS transaction UUID.",
    ),
):
    """Confirm DNS settings and cancel automatic rollback."""
    from kpm.modules import dns_transaction

    try:
        result = dns_transaction.confirm_transaction(transaction_id)
        console.print(result or "[green]DNS transaction confirmed.[/green]")
    except (ValueError, RuntimeError, PermissionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@app.command("dns-rollback")
def dns_rollback(
    transaction_id: str = typer.Option(
        ...,
        "--transaction-id",
        help="Pending DNS transaction UUID.",
    ),
):
    """Restore the previous DNS profile settings."""
    from kpm.modules import dns_transaction

    try:
        result = dns_transaction.rollback_transaction(transaction_id)
        console.print(result or "[green]DNS rollback completed.[/green]")
    except (ValueError, RuntimeError, PermissionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@app.command("mac-confirm")
def mac_confirm(
    transaction_id: str = typer.Option(
        ...,
        "--transaction-id",
        help="Pending MAC transaction UUID.",
    ),
):
    """Confirm a pending MAC change and cancel automatic rollback."""
    try:
        result = mac_transaction.confirm_transaction(transaction_id)
        console.print(result or "[green]MAC transaction confirmed.[/green]")
    except (ValueError, RuntimeError, PermissionError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)


@app.command("tor-status")
def tor_status():
    """Inspect local Tor services, process, SOCKS listener and bootstrap."""
    from kpm.modules.tor_manager import get_tor_status
    console.print_json(json.dumps(get_tor_status(), ensure_ascii=False))


@app.command("tor-test")
def tor_test():
    """Explicitly test a request through Tor SOCKS using Tor Project API."""
    from kpm.modules.tor_manager import test_tor_proxy
    result = test_tor_proxy()
    console.print_json(json.dumps(result, ensure_ascii=False))
    if not result.get("verified"):
        raise typer.Exit(code=1)



# KPM TOOL EXECUTION MANAGER CLI
tools_app = typer.Typer(
    name="tools",
    help="Discover and assess installed terminal tools. Does not execute them.",
    invoke_without_command=True,
)


@tools_app.callback(invoke_without_command=True)
def tools_list(
    ctx: typer.Context,
    available: bool = typer.Option(
        False, "--available", help="Show only installed tools."
    ),
    category: str = typer.Option(
        None, "--category", help="Filter by tool category."
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Print JSON output."
    ),
):
    """List known tools and assess their execution readiness."""
    if ctx.invoked_subcommand is not None:
        return

    from kpm.modules.tool_registry import TOOL_CATALOG, discover_tools
    from kpm.modules.tool_analysis import assess_tool_readiness

    if category and category not in {
        item["category"] for item in TOOL_CATALOG.values()
    }:
        console.print(f"[red]Unknown category: {category}[/red]")
        console.print(
            "Available categories: "
            + ", ".join(sorted({item["category"] for item in TOOL_CATALOG.values()}))
        )
        raise typer.Exit(code=2)

    try:
        tools = discover_tools()
    except (ValueError, OSError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    if category:
        tools = [tool for tool in tools if tool.category == category]

    if available:
        tools = [tool for tool in tools if tool.status.value == "available"]

    results = []
    for tool in tools:
        results.append({
            **tool.to_dict(),
            "readiness": assess_tool_readiness(tool),
        })

    if json_output:
        console.print_json(json.dumps(results, ensure_ascii=False))
        return

    table = Table(title="KPM Tool Registry", border_style="green")
    table.add_column("Tool", style="cyan")
    table.add_column("Category")
    table.add_column("Status")
    table.add_column("Risk")
    table.add_column("Readiness")

    for item in results:
        readiness = item["readiness"]["state"]
        readiness_style = {
            "ready": "green",
            "unknown": "yellow",
            "review_required": "yellow",
            "blocked": "red",
        }.get(readiness, "white")

        table.add_row(
            item["name"],
            item["category"],
            item["status"],
            item["risk"],
            f"[{readiness_style}]{readiness}[/{readiness_style}]",
        )

    console.print(table)
    console.print(f"\nTotal: {len(results)}")
    console.print(
        "[dim]Discovery and assessment only. No external tool was executed.[/dim]"
    )


@tools_app.command("inspect")
def tools_inspect(name: str = typer.Argument(..., help="Tool name to inspect.")):
    """Inspect one tool and its execution readiness."""
    from kpm.modules.tool_registry import discover_tools
    from kpm.modules.tool_analysis import assess_tool_readiness

    try:
        tools = discover_tools([name])
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)

    tool = tools[0]
    readiness = assess_tool_readiness(tool)

    console.print(Panel(
        f"[bold cyan]{tool.name}[/bold cyan]\n"
        f"{tool.description}",
        title="Tool Details",
        border_style="green",
    ))

    details = Table(show_header=False, border_style="blue")
    details.add_column("Property", style="cyan")
    details.add_column("Value")

    details.add_row("Executable", tool.executable or "Not found")
    details.add_row("Status", tool.status.value)
    details.add_row("Category", tool.category)
    details.add_row("Risk", tool.risk.value)
    details.add_row(
        "Read-only",
        str(tool.read_only) if tool.read_only is not None else "Unknown",
    )
    details.add_row(
        "Requires root",
        str(tool.requires_root) if tool.requires_root is not None else "Unknown",
    )
    details.add_row(
        "Network required",
        str(tool.network_required)
        if tool.network_required is not None else "Unknown",
    )
    details.add_row("Readiness", readiness["state"])
    details.add_row("Execution allowed", str(readiness["execution_allowed"]))
    details.add_row("Execution performed", str(readiness["execution_performed"]))

    console.print(details)

    if readiness["reasons"]:
        console.print("\n[bold yellow]Assessment notes:[/bold yellow]")
        for reason in readiness["reasons"]:
            console.print(f" • {reason}")

    if tool.limitations:
        console.print("\n[bold yellow]Limitations:[/bold yellow]")
        for limitation in tool.limitations:
            console.print(f" • {limitation}")

    console.print(
        "\n[dim]Inspection only. This command never executes the selected tool.[/dim]"
    )


# KPM TOOL OPERATIONS CLI
operations_app = typer.Typer(
    name="operations",
    help="List and assess known tool operations. Never executes tools.",
    invoke_without_command=True,
)


@operations_app.callback(invoke_without_command=True)
def operations_list(
    ctx: typer.Context,
    tool: str = typer.Option(None, "--tool", help="Filter by tool name."),
    json_output: bool = typer.Option(False, "--json", help="Print JSON output."),
):
    """List operation profiles and assess their readiness."""
    if ctx.invoked_subcommand is not None:
        return

    from kpm.modules.tool_operations import list_operation_profiles
    from kpm.modules.tool_registry import discover_tools
    from kpm.modules.tool_operation_analysis import assess_operation_readiness
    from kpm.modules.tool_context import (
        collect_operation_context,
        collect_system_snapshot,
    )

    profiles = list_operation_profiles(tool)
    if tool and not profiles:
        console.print(f"[red]No operation profiles found for tool: {tool}[/red]")
        raise typer.Exit(code=2)

    results = []
    system_snapshot = collect_system_snapshot()

    for profile in profiles:
        try:
            discovered = discover_tools([profile.tool_name])
        except (ValueError, OSError) as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=1)

        collected = collect_operation_context(
            profile.operation_id,
            snapshot=system_snapshot,
        )
        readiness = assess_operation_readiness(
            profile,
            context=collected["context"],
            tool=discovered[0],
        )
        results.append({
            **profile.to_dict(),
            "readiness": readiness,
            "evidence": collected["evidence"],
            "context_limitations": collected["limitations"],
        })

    if json_output:
        console.print_json(json.dumps(results, ensure_ascii=False))
        return

    table = Table(title="KPM Tool Operations", border_style="green")
    table.add_column("Operation", style="cyan")
    table.add_column("Tool")
    table.add_column("Risk")
    table.add_column("Local Change")
    table.add_column("Network")
    table.add_column("Root")
    table.add_column("Readiness")

    for item in results:
        state = item["readiness"]["state"]
        style = {
            "ready": "green",
            "unknown": "yellow",
            "review_required": "yellow",
            "blocked": "red",
        }.get(state, "white")

        table.add_row(
            item["operation_id"],
            item["tool_name"],
            item["risk"],
            str(item["modifies_local_state"]),
            str(item["network_interaction"]),
            (
                str(item["requires_root"])
                if item["requires_root"] is not None else "Unknown"
            ),
            f"[{style}]{state}[/{style}]",
        )

    console.print(table)
    console.print(f"Total operations: {len(results)}")
    console.print(
        "[dim]Assessment only. No external tool was executed; "
        "execution permission is never granted.[/dim]"
    )


@operations_app.command("plan")
def operation_plan(
    operation_id: str = typer.Argument(..., help="Operation ID to preview."),
    json_output: bool = typer.Option(False, "--json", help="Print JSON output."),
):
    """Build a fixed execution preview. Never launches a process."""
    from kpm.modules.tool_operations import get_operation_profile
    from kpm.modules.tool_registry import discover_tools
    from kpm.modules.tool_operation_analysis import assess_operation_readiness
    from kpm.modules.tool_context import collect_operation_context
    from kpm.modules.execution_engine import build_execution_plan, ExecutionPlanError

    profile = get_operation_profile(operation_id)
    if profile is None:
        console.print(f"[red]Unknown operation: {operation_id}[/red]")
        raise typer.Exit(code=2)

    try:
        discovered = discover_tools([profile.tool_name])
        if not discovered:
            raise ValueError("Tool discovery returned no result.")
        tool = discovered[0]
        collected = collect_operation_context(operation_id)
        readiness = assess_operation_readiness(
            profile, context=collected["context"], tool=tool
        )
        plan = build_execution_plan(profile, tool, readiness)
    except (ValueError, OSError, ExecutionPlanError) as exc:
        console.print(f"[red]Cannot build execution plan: {exc}[/red]")
        raise typer.Exit(code=1)

    result = {
        "plan": plan.to_dict(),
        "tool_status": tool.status.value,
        "evidence": collected["evidence"],
        "context_limitations": collected["limitations"],
        "read_only": collected["read_only"],
        "commands_executed": collected["commands_executed"],
        "system_modified": collected["system_modified"],
    }

    if json_output:
        console.print_json(json.dumps(result, ensure_ascii=False))
        return

    table = Table(title=f"Execution Plan: {operation_id}", show_header=False)
    table.add_column("Property", style="cyan")
    table.add_column("Value")
    table.add_row("Tool", plan.tool)
    table.add_row("Executable", plan.executable)
    table.add_row("Arguments", repr(list(plan.argv[1:])))
    table.add_row("Readiness", plan.readiness_state)
    table.add_row("Timeout", f"{plan.timeout_seconds}s")
    table.add_row("Output limit", f"{plan.max_output_bytes} bytes")
    table.add_row("Shell", str(plan.shell))
    table.add_row("Dry run", str(plan.dry_run))
    table.add_row("Execution allowed", str(plan.execution_allowed))
    table.add_row("Execution performed", str(plan.execution_performed))
    console.print(table)

    for reason in plan.reasons:
        console.print(f" • {reason}")

    console.print("[bold yellow]DRY RUN — NO COMMAND EXECUTED[/bold yellow]")


@operations_app.command("run")
def operation_run(
    operation_id: str = typer.Argument(..., help="Approved operation ID."),
    json_output: bool = typer.Option(False, "--json", help="Print execution result as JSON."),
):
    """Run one approved read-only operation after fresh assessment and confirmation."""
    from kpm.modules.tool_operations import get_operation_profile
    from kpm.modules.tool_registry import discover_tools
    from kpm.modules.tool_operation_analysis import assess_operation_readiness
    from kpm.modules.tool_context import collect_operation_context
    from kpm.modules.execution_engine import (
        build_execution_plan, execute_plan, ExecutionPlanError, ExecutionError,
    )

    profile = get_operation_profile(operation_id)
    if profile is None:
        console.print(f"[red]Unknown operation: {operation_id}[/red]")
        raise typer.Exit(code=2)

    try:
        discovered = discover_tools([profile.tool_name])
        if not discovered:
            raise ValueError("Tool discovery returned no result.")

        tool = discovered[0]
        collected = collect_operation_context(operation_id)
        readiness = assess_operation_readiness(
            profile, context=collected["context"], tool=tool
        )
        plan = build_execution_plan(profile, tool, readiness)

        if plan.readiness_state != "ready":
            console.print(f"[yellow]Execution blocked: readiness={plan.readiness_state}[/yellow]")
            for reason in plan.reasons:
                console.print(f" • {reason}")
            raise typer.Exit(code=1)

        table = Table(title=f"Execution Preview: {operation_id}", show_header=False)
        table.add_column("Property", style="cyan")
        table.add_column("Value")
        table.add_row("Tool", plan.tool)
        table.add_row("Executable", plan.executable)
        table.add_row("Arguments", repr(list(plan.argv[1:])))
        table.add_row("Readiness", plan.readiness_state)
        table.add_row("Timeout", f"{plan.timeout_seconds}s")
        table.add_row("Maximum retained output", f"{plan.max_output_bytes} bytes")
        table.add_row("Shell", "Disabled")
        console.print(table)
        console.print("[bold yellow]Only this fixed read-only command will be executed.[/bold yellow]")

        if not typer.confirm("Do you explicitly authorize this execution?", default=False):
            console.print("[dim]Execution cancelled. No command was run.[/dim]")
            if json_output:
                console.print_json(json.dumps({"status": "cancelled", "execution_performed": False}))
            return

        result = execute_plan(plan, confirmed=True)

    except typer.Exit:
        raise
    except (ValueError, OSError, RuntimeError) as exc:
        console.print(f"[red]Execution refused: {exc}[/red]")
        raise typer.Exit(code=1)

    if json_output:
        console.print_json(json.dumps(result.to_dict(), ensure_ascii=False))
        return

    console.print(f"[bold]Status:[/bold] {result.status}")
    console.print(f"[bold]Return code:[/bold] {result.returncode}")
    console.print(f"[bold]Duration:[/bold] {result.duration_seconds}s")
    console.print(f"[bold]Output bytes:[/bold] {result.output_bytes}")
    if result.stdout:
        console.print(Panel(result.stdout, title="Standard output"))
    if result.stderr:
        console.print(Panel(result.stderr, title="Standard error"))
    console.print("[dim]Execution was limited to the approved fixed command.[/dim]")


@operations_app.command("inspect")
def operation_inspect(
    operation_id: str = typer.Argument(..., help="Operation ID to inspect."),
    json_output: bool = typer.Option(False, "--json", help="Print JSON output."),
    grant_id: str | None = typer.Option(
        None, "--grant-id", help="Stored authorization grant UUID."
    ),
    scope_value: str | None = typer.Option(
        None, "--scope", help="Exact authorized target or destination path."
    ),
):
    """Inspect one operation profile and its readiness."""
    from kpm.modules.tool_operations import get_operation_profile
    from kpm.modules.tool_registry import discover_tools
    from kpm.modules.tool_operation_analysis import assess_operation_readiness
    from kpm.modules.tool_context import collect_operation_context
    from kpm.modules.tool_authorization_assessment import (
        assess_stored_authorization,
    )

    profile = get_operation_profile(operation_id)
    if profile is None:
        console.print(f"[red]Unknown operation: {operation_id}[/red]")
        raise typer.Exit(code=2)

    try:
        tool = discover_tools([profile.tool_name])[0]
    except (ValueError, OSError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)

    collected = collect_operation_context(operation_id)

    try:
        authorization = assess_stored_authorization(
            profile,
            grant_id=grant_id,
            scope_value=scope_value,
        )
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)

    readiness_context = dict(collected["context"])
    readiness_context["authorization"] = authorization

    if authorization["valid"] is not None:
        if authorization["scope_kind"] == "target":
            readiness_context["target_authorized"] = authorization["valid"]
        elif authorization["scope_kind"] == "path":
            readiness_context["change_authorized"] = authorization["valid"]

    readiness = assess_operation_readiness(
        profile,
        context=readiness_context,
        tool=tool,
    )

    result = {
        **profile.to_dict(),
        "tool_status": tool.status.value,
        "executable": tool.executable,
        "readiness": readiness,
        "authorization": authorization,
        "evidence": collected["evidence"],
        "context_limitations": collected["limitations"],
        "read_only": collected["read_only"],
        "commands_executed": collected["commands_executed"],
        "system_modified": collected["system_modified"],
    }

    if json_output:
        console.print_json(json.dumps(result, ensure_ascii=False))
        return

    details = Table(title=f"Operation: {operation_id}", show_header=False)
    details.add_column("Property", style="cyan")
    details.add_column("Value")

    details.add_row("Description", profile.description)
    details.add_row("Tool", profile.tool_name)
    details.add_row("Tool status", tool.status.value)
    details.add_row("Executable", tool.executable or "Not found")
    details.add_row("Risk", profile.risk.value)
    details.add_row("Modifies local state", str(profile.modifies_local_state))
    details.add_row("Network interaction", str(profile.network_interaction))
    details.add_row(
        "Requires root",
        str(profile.requires_root)
        if profile.requires_root is not None else "Unknown",
    )
    details.add_row(
        "Target authorization",
        str(profile.requires_target_authorization),
    )
    details.add_row("Readiness", readiness["state"])
    details.add_row("Execution allowed", str(readiness["execution_allowed"]))
    details.add_row("Execution performed", str(readiness["execution_performed"]))

    console.print(details)

    evidence_table = Table(title="Collected System Evidence", show_header=False)
    evidence_table.add_column("Evidence", style="cyan")
    evidence_table.add_column("Value")
    evidence_table.add_row("Effective UID", str(collected["evidence"]["effective_uid"]))
    evidence_table.add_row("Root available", str(collected["evidence"]["root_available"]))
    evidence_table.add_row(
        "Default IPv4 route",
        str(collected["evidence"]["default_ipv4_route_present"]),
    )
    evidence_table.add_row(
        "Network connectivity verified",
        str(collected["evidence"]["network_connectivity_verified"]),
    )
    evidence_table.add_row(
        "Interfaces",
        ", ".join(
            f'{item["name"]}: {item["state"]}'
            for item in collected["evidence"]["interfaces"]
        ) or "Unavailable",
    )
    console.print(evidence_table)

    if readiness["reasons"]:
        console.print("\\n[bold yellow]Assessment notes:[/bold yellow]")
        for reason in readiness["reasons"]:
            console.print(f" • {reason}")

    if authorization["reasons"]:
        console.print("\\n[bold yellow]Authorization notes:[/bold yellow]")
        for reason in authorization["reasons"]:
            console.print(f" • {reason}")

    all_limitations = list(profile.limitations) + collected["limitations"]
    if all_limitations:
        console.print("\\n[bold yellow]Limitations:[/bold yellow]")
        for limitation in all_limitations:
            console.print(f" • {limitation}")

    console.print(
        "\\n[dim]Inspection only. The selected operation was not executed.[/dim]"
    )



@tools_app.command("authorize")
def tools_authorize(
    operation_id: str = typer.Argument(..., help="Operation ID to authorize."),
    target: str | None = typer.Option(None, "--target", help="Exact authorized target."),
    path: str | None = typer.Option(None, "--path", help="Exact authorized destination path."),
    ttl: int = typer.Option(300, "--ttl", min=30, max=3600, help="Grant lifetime in seconds."),
    confirm: bool = typer.Option(False, "--confirm", help="Explicitly confirm authorization."),
):
    """Create a scoped, time-limited authorization grant."""
    from kpm.modules.tool_operations import get_operation_profile
    from kpm.modules.tool_authorization import create_authorization_grant
    from kpm.modules.tool_authorization_store import AuthorizationStore

    profile = get_operation_profile(operation_id)
    if profile is None:
        console.print(f"[red]Unknown operation: {operation_id}[/red]")
        raise typer.Exit(code=2)

    supplied = [("target", target), ("path", path)]
    supplied = [(kind, value) for kind, value in supplied if value is not None]

    if len(supplied) != 1:
        console.print("[red]Supply exactly one of --target or --path.[/red]")
        raise typer.Exit(code=2)

    scope_kind, scope_value = supplied[0]

    if not confirm:
        console.print("[red]Explicit confirmation required. Add --confirm.[/red]")
        raise typer.Exit(code=2)

    try:
        grant = create_authorization_grant(
            operation_id,
            scope_kind,
            scope_value,
            confirmed=True,
            ttl_seconds=ttl,
        )
        AuthorizationStore().save(grant)
    except (ValueError, PermissionError, OSError, RuntimeError) as exc:
        console.print(f"[red]Authorization failed: {exc}[/red]")
        raise typer.Exit(code=1)

    console.print("[green]Authorization grant stored.[/green]")
    console.print(f"Grant ID: {grant.grant_id}")
    console.print(f"Operation: {grant.operation_id}")
    console.print(f"Scope: {grant.scope_kind} = {grant.scope_value}")
    console.print(f"Expires at: {grant.expires_at}")
    console.print("[dim]Grant creation does not execute or launch the tool.[/dim]")


@tools_app.command("authorizations")
def tools_authorizations(
    json_output: bool = typer.Option(False, "--json", help="Print JSON output."),
):
    """List stored authorization grants."""
    import time
    from kpm.modules.tool_authorization_store import AuthorizationStore

    try:
        grants = AuthorizationStore().list()
    except (OSError, RuntimeError) as exc:
        console.print(f"[red]Cannot read authorizations: {exc}[/red]")
        raise typer.Exit(code=1)

    now = int(time.time())
    results = []
    for grant in grants:
        status = (
            "revoked" if grant.revoked
            else "expired" if now >= grant.expires_at
            else "active"
        )
        results.append({**grant.to_dict(), "status": status})

    if json_output:
        console.print_json(json.dumps(results, ensure_ascii=False))
        return

    table = Table(title="KPM Authorization Grants", border_style="green")
    table.add_column("Grant ID", style="cyan")
    table.add_column("Operation")
    table.add_column("Scope")
    table.add_column("Status")
    table.add_column("Expires", justify="right")

    for item in results:
        table.add_row(
            item["grant_id"],
            item["operation_id"],
            f'{item["scope_kind"]}: {item["scope_value"]}',
            item["status"],
            str(item["expires_at"]),
        )

    console.print(table)
    console.print(f"Total grants: {len(results)}")


@tools_app.command("revoke")
def tools_revoke(
    grant_id: str = typer.Argument(..., help="Authorization grant UUID."),
):
    """Revoke a stored authorization grant."""
    from kpm.modules.tool_authorization_store import (
        AuthorizationStore,
        AuthorizationStoreError,
    )

    try:
        grant = AuthorizationStore().revoke(grant_id)
    except (AuthorizationStoreError, OSError) as exc:
        console.print(f"[red]Cannot revoke authorization: {exc}[/red]")
        raise typer.Exit(code=1)

    console.print("[green]Authorization revoked.[/green]")
    console.print(f"Grant ID: {grant.grant_id}")
    console.print(f"Operation: {grant.operation_id}")
    console.print("[dim]The grant remains stored with revoked status.[/dim]")


tools_app.add_typer(operations_app, name="operations")


app.add_typer(tools_app, name="tools")
