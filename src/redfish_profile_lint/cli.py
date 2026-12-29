"""Command-line interface for redfish-profile-lint."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from redfish_profile_lint import __version__
from redfish_profile_lint.config import CONFIG_NAME, FAIL_LEVELS, ConfigError, apply, load_config, write_baseline
from redfish_profile_lint.engine import lint
from redfish_profile_lint.fetch import DEFAULT_REF, FetchError, fetch_redfish
from redfish_profile_lint.models import Maturity, RuleId, Severity
from redfish_profile_lint.output import RENDERERS
from redfish_profile_lint.rules import RULES
from redfish_profile_lint.schemas import SchemaIndex

PROG = "redfish-profile-lint"
LEVELS = [Severity.INFO, Severity.WARNING, Severity.ERROR]


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=PROG,
                                 description="Lint Redfish Interoperability Profiles against the Redfish schemas.")
    ap.add_argument("target", nargs="*", type=Path, default=[Path(".")],
                    help="profile files or directories (default: current directory)")
    ap.add_argument("--redfish", type=Path,
                    help="Redfish-Publications checkout (default: $REDFISH_PUBLICATIONS, the config file, "
                         "or ./Redfish-Publications)")
    ap.add_argument("--fetch-redfish", nargs="?", const=DEFAULT_REF, metavar="REF",
                    help="download and cache Redfish-Publications at REF (default: a pinned commit)")
    ap.add_argument("--config", type=Path, help=f"configuration file (default: ./{CONFIG_NAME} if present)")
    ap.add_argument("--no-config", action="store_true", help="ignore any configuration file")
    ap.add_argument("--format", choices=sorted(RENDERERS), default="json", help="output format (default: json)")
    ap.add_argument("-o", "--output", type=Path, help="write the report to this file instead of stdout")
    ap.add_argument("--sarif", type=Path, metavar="FILE", help="also write a SARIF report to FILE")
    ap.add_argument("--rule", action="append", choices=[r.value for r in RuleId],
                    help="run only this rule; may be repeated")
    ap.add_argument("--disable", action="append", default=[], choices=[r.value for r in RuleId],
                    help="disable this rule; may be repeated")
    ap.add_argument("--maturity", choices=[m.value for m in Maturity],
                    help="override the maturity of every scanned profile")
    ap.add_argument("--fail-on", choices=FAIL_LEVELS,
                    help="exit with status 1 when a diagnostic at or above this severity is found (default: never)")
    ap.add_argument("--baseline", type=Path, help="hide diagnostics recorded in this baseline file")
    ap.add_argument("--write-baseline", type=Path, metavar="FILE",
                    help="record the current diagnostics in FILE and exit")
    ap.add_argument("--list-rules", action="store_true", help="list the available rules and exit")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _error(message: str) -> int:
    print(f"{PROG}: {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_rules:
        for r in RULES:
            print(f"{r.id.value}\t{r.description}")
        return 0
    for t in args.target:
        if not t.exists():
            return _error(f"{t} does not exist")
    try:
        cfg = None
        if not args.no_config:
            path = args.config or (Path(CONFIG_NAME) if Path(CONFIG_NAME).is_file() else None)
            cfg = load_config(path) if path else None

        if args.redfish:
            redfish = args.redfish
        elif args.fetch_redfish:
            redfish = fetch_redfish(args.fetch_redfish)
        elif env := os.environ.get("REDFISH_PUBLICATIONS"):
            redfish = Path(env)
        elif cfg and cfg.redfish:
            redfish = cfg.redfish
        elif Path("Redfish-Publications").is_dir():
            redfish = Path("Redfish-Publications")
        else:
            return _error("no Redfish schemas given; pass --redfish DIR or --fetch-redfish")
        schemas = SchemaIndex(redfish)

        rules = {RuleId(r) for r in args.rule} if args.rule else set(RuleId)
        rules -= {RuleId(r) for r in args.disable} | (cfg.disable if cfg else set())
        schema_root = redfish.resolve()
        nested = not any(t.resolve().is_relative_to(schema_root) for t in args.target)

        def exclude(path: Path) -> bool:
            return (nested and path.resolve().is_relative_to(schema_root)) or bool(cfg and cfg.excluded(path))

        report = lint(args.target, schemas, rules=rules,
                      maturity=Maturity(args.maturity) if args.maturity else None, exclude=exclude)
        baseline = None if args.write_baseline else (args.baseline or (cfg.baseline if cfg else None))
        stale = 0
        if (cfg and cfg.suppress) or baseline:
            report, stale = apply(report, cfg, baseline)
    except (FileNotFoundError, ConfigError, FetchError) as e:
        return _error(str(e))

    if args.write_baseline:
        n = write_baseline(report, args.write_baseline)
        print(f"recorded {n} diagnostics in {args.write_baseline}", file=sys.stderr)
        return 0

    text = RENDERERS[args.format](report)
    if args.output:
        _write(args.output, text)
        print(f"{len(report.profiles)} profiles, {len(report.diagnostics)} diagnostics -> {args.output}",
              file=sys.stderr)
    else:
        sys.stdout.write(text)
    if args.sarif:
        _write(args.sarif, RENDERERS["sarif"](report))
    if report.suppressed:
        print(f"{len(report.suppressed)} diagnostics suppressed or baselined", file=sys.stderr)
    if stale:
        print(f"{stale} baseline entries no longer match; regenerate the baseline to drop them", file=sys.stderr)

    fail_on = args.fail_on or (cfg.fail_on if cfg else None) or "never"
    if fail_on != "never":
        floor = LEVELS.index(Severity(fail_on))
        if any(LEVELS.index(d.severity) >= floor for d in report.diagnostics):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
