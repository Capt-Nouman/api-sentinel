"""CLI: `python -m api_sentinel --target ... --spec ... --authorized --scope-file ...`

Safety gate runs first — see scope.py. Nothing is sent to a target
until authorisation is proven.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys

import httpx
from rich.console import Console
from rich.table import Table

from . import __version__
from .checks import CHECK_NAMES, run_all_checks
from .checks.all_checks import ALL_CHECKS
from .config import SentinelConfig
from .discovery import crawl_endpoints
from .findings import sort_findings
from .http_client import build_client
from .parser import DEFAULT_WORDLIST, Endpoint, load_spec_file, parse_manual_list
from .reporter import summary_counts, to_html, to_json, to_markdown
from .scope import Scope, ScopeError, check_scope, load_scope_file

console = Console()

DISCLAIMER = (
    "API Sentinel is for authorized security assessments only. "
    "Test only APIs you own or have explicit written permission to test."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="api-sentinel",
        description="Full OWASP API Security Top 10 2023 auditor. " + DISCLAIMER)
    p.add_argument("--version", action="version", version=f"api-sentinel {__version__}")
    p.add_argument("--target", required=True, help="Base URL, e.g. http://127.0.0.1:8000")
    p.add_argument("--spec", dest="spec_file", help="OpenAPI/Swagger JSON or YAML file")
    p.add_argument("--endpoints", dest="endpoints_file",
                   help="Manual endpoint list, one 'METHOD /path' per line")
    p.add_argument("--wordlist", action="store_true",
                   help="Also probe the built-in endpoint wordlist (safe GETs only)")
    p.add_argument("--no-crawl", action="store_true",
                   help="Skip homepage/robots.txt/sitemap discovery of real API paths")
    p.add_argument("--scope-file", help="File with one allowed host per line (required unless --i-own-this-lab)")
    p.add_argument("--authorized", action="store_true",
                   help="Confirm you have explicit written authorisation for this target")
    p.add_argument("--i-own-this-lab", action="store_true",
                   help="Confirm the target is your own localhost lab")
    p.add_argument("--config", help="JSON config file (see examples/config-example.json)")
    p.add_argument("--max-ids", type=int, default=5, help="Max object IDs probed (1-20, default 5)")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--concurrency", type=int, default=5)
    p.add_argument("--min-severity", default="info",
                   choices=["critical", "high", "medium", "low", "info"])
    p.add_argument("--output", help="Report stem, e.g. report -> report.json/.md/.html")
    p.add_argument("--format", dest="formats", default="json,md,html",
                   help="Comma list: json,md,html (default all three)")
    p.add_argument("--dry-run", action="store_true",
                   help="List what WOULD be tested; send no attack traffic")
    p.add_argument("--verbose", action="store_true")
    return p


def load_endpoints(cfg: SentinelConfig) -> list[Endpoint]:
    endpoints: list[Endpoint] = []
    if cfg.spec_file:
        endpoints.extend(load_spec_file(cfg.spec_file))
    if cfg.endpoints_file:
        with open(cfg.endpoints_file, encoding="utf-8") as fh:
            endpoints.extend(parse_manual_list(fh.read()))
    return endpoints


def _discover_endpoints(endpoints: list[Endpoint]) -> list[Endpoint]:
    seen = {(e.method, e.path) for e in endpoints}
    extra = [Endpoint(method="GET", path=p, has_id_param="{id}" in p)
             for p in DEFAULT_WORDLIST if ("GET", p) not in seen]
    return endpoints + extra


def print_dry_run(target: str, endpoints: list[Endpoint]) -> None:
    console.print(f"[bold]Dry run — nothing will be sent to {target}[/bold]")
    table = Table(title="Planned checks (OWASP API Top 10 2023)")
    table.add_column("Check"); table.add_column("What would be tested")
    for code, _fn in ALL_CHECKS:
        table.add_row(code, CHECK_NAMES[code])
    console.print(table)
    console.print(f"Endpoints in scope: {len(endpoints)}")
    for ep in endpoints:
        console.print(f"  {ep.method} {ep.path}")
    console.print("[dim]At run time, crawling may add real endpoints found on the "
                  "target's homepage / robots.txt / sitemap.xml (same host only; "
                  "--no-crawl to skip).[/dim]")
    console.print("[dim]Re-run without --dry-run (with --authorized/--i-own-this-lab) to execute.[/dim]")


async def _run_async(cfg: SentinelConfig, endpoints: list[Endpoint]):
    async with build_client(cfg.timeout, cfg.concurrency) as client:
        if cfg.crawl:
            # Discover the target's REAL API paths from its own pages
            # (homepage links, robots.txt, sitemap.xml — same host only).
            # This is what makes a real-site scan test real endpoints
            # instead of only the generic wordlist.
            discovered = await crawl_endpoints(client, cfg.target)
            seen = {(e.method, e.path) for e in endpoints}
            added = [Endpoint(method="GET", path=p, has_id_param="{id}" in p)
                     for p in discovered if ("GET", p) not in seen]
            if added:
                console.print(f"[dim]Crawl found {len(added)} real endpoint(s) "
                              f"on the target's own pages: "
                              f"{', '.join(e.path for e in added[:8])}"
                              f"{' …' if len(added) > 8 else ''}[/dim]")
                endpoints = endpoints + added
        return await run_all_checks(client, cfg.target, endpoints, cfg)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = SentinelConfig.from_env()
    if args.config:
        cfg = SentinelConfig.from_file(args.config)
        # CLI flags win over the file for the safety-critical fields.
        cfg.target = args.target or cfg.target
    cfg.target = args.target
    cfg.spec_file = args.spec_file or cfg.spec_file
    cfg.endpoints_file = args.endpoints_file or cfg.endpoints_file
    cfg.scope_file = args.scope_file or cfg.scope_file
    cfg.authorized = args.authorized or cfg.authorized
    cfg.own_lab = args.i_own_this_lab or cfg.own_lab
    cfg.max_ids = args.max_ids
    cfg.timeout = args.timeout
    cfg.concurrency = args.concurrency
    cfg.min_severity = args.min_severity
    cfg.output = args.output or cfg.output
    cfg.dry_run = args.dry_run
    cfg.crawl = not args.no_crawl

    console.print(f"[bold]API Sentinel v{__version__}[/bold] — {DISCLAIMER}")

    # ---- Safety gate FIRST -------------------------------------------------
    allowed: set[str] = set()
    if cfg.scope_file:
        try:
            allowed = load_scope_file(cfg.scope_file)
        except OSError as exc:
            console.print(f"[red]Cannot read scope file: {exc}[/red]")
            return 2
    try:
        check_scope(Scope(target=cfg.target, allowed_hosts=allowed,
                          authorized=cfg.authorized, own_lab=cfg.own_lab,
                          max_ids=cfg.max_ids))
    except ScopeError as exc:
        console.print(f"[red]Safety gate refused this run:[/red] {exc}")
        console.print("[dim]See README.md 'Authorised use only'.[/dim]")
        return 2

    try:
        endpoints = load_endpoints(cfg)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Cannot load endpoints: {exc}[/red]")
        return 2
    if args.wordlist:
        endpoints = _discover_endpoints(endpoints)
    if not endpoints:
        console.print("[yellow]No endpoints supplied — use --spec, --endpoints or --wordlist.[/yellow]")
        return 2

    if cfg.dry_run:
        print_dry_run(cfg.target, endpoints)
        return 0

    token_problems = cfg.validate_tokens_for_bola()
    if token_problems:
        console.print("[yellow]Note: " + " ".join(token_problems) +
                      " API1/API5 checks will be skipped; other checks still run.[/yellow]")

    findings = asyncio.run(_run_async(cfg, endpoints))

    rank = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    shown = [f for f in sort_findings(findings) if rank[f.severity.value] >= rank[cfg.min_severity]]
    counts = summary_counts(findings)

    table = Table(title=f"Results — {cfg.target}")
    table.add_column("Severity"); table.add_column("Check"); table.add_column("Finding")
    for f in shown:
        table.add_row(f.severity.value.upper(), f.check_id, f.title)
    console.print(table)
    console.print(f"Total: {counts['total']} (critical {counts['critical']}, high {counts['high']}, "
                  f"medium {counts['medium']}, low {counts['low']}, info {counts['info']}) · "
                  f"confirmed: {counts['confirmed']}")

    if cfg.output:
        formats = [f.strip() for f in args.formats.split(",") if f.strip()]
        if "json" in formats:
            with open(f"{cfg.output}.json", "w", encoding="utf-8") as fh:
                fh.write(to_json(findings, cfg.target))
        if "md" in formats:
            with open(f"{cfg.output}.md", "w", encoding="utf-8") as fh:
                fh.write(to_markdown(findings, cfg.target))
        if "html" in formats:
            with open(f"{cfg.output}.html", "w", encoding="utf-8") as fh:
                fh.write(to_html(findings, cfg.target))
        console.print(f"[green]Reports written: {cfg.output}.{{json,md,html}} (per --format)[/green]")

    # Exit 1 when a confirmed high/critical finding exists — useful for CI gates.
    return 1 if any(f.confirmed and f.severity.value in {"critical", "high"} for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
