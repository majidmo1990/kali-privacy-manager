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
    help="Kali Privacy Manager - Privacy auditing toolkit",
    no_args_is_help=False,
    rich_markup_mode="rich"
)

console = Console()


def show_banner():
    console.print(
        Panel(
            "[bold green]KALI PRIVACY MANAGER[/bold green]\n"
            "[dim]READ-ONLY PRIVACY & NETWORK AUDITING[/dim]\n"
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


def show_network_info():
    info = get_network_info()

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


def show_menu():
    show_banner()

    table = Table(title="Main Menu", border_style="green")
    table.add_column("Option", style="bold green")
    table.add_column("Module")

    table.add_row("1", "System Audit")
    table.add_row("2", "Network & DNS Audit")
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
    elif choice == "0":
        console.print("[dim]Goodbye.[/dim]")
    else:
        console.print("[yellow]This module is not implemented yet.[/yellow]")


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
        show_system_info()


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
):
    """Run a read-only network and DNS audit."""

    if redact and output is None and not json_output:
        raise typer.BadParameter(
            "--redact requires either --json or --output."
        )

    if output is not None:
        try:
            path = export_network_report(output, redact=redact)
            console.print(f"[green]Report saved:[/green] {path}")
        except OSError as exc:
            console.print(f"[red]Could not save report:[/red] {exc}")
            raise typer.Exit(code=1)

    elif json_output:
        console.print_json(
            json.dumps(generate_network_report(redact=redact), ensure_ascii=False)
        )
    else:
        show_network_info()
