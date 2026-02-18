from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

ADVISORY_API_URL = "https://packages.drupal.org/8/security-advisories"
SA_PREFIXES = ("SA-CORE-", "SA-CONTRIB-")


def load_composer_packages(lock_file: Path, include_dev: bool = True) -> list[str]:
    data = json.loads(lock_file.read_text(encoding="utf-8"))
    packages = [pkg["name"] for pkg in data.get("packages", [])]
    if include_dev:
        packages.extend(pkg["name"] for pkg in data.get("packages-dev", []))
    return sorted(set(packages))


def fetch_advisories(package_names: list[str], api_url: str = ADVISORY_API_URL) -> dict:
    query = urlencode([("packages[]", name) for name in package_names])
    with urlopen(f"{api_url}?{query}") as response:  # noqa: S310 - fixed trusted endpoint by default
        return json.loads(response.read().decode("utf-8"))


def map_sa_to_packages(advisory_payload: dict) -> dict[str, list[str]]:
    matches: dict[str, set[str]] = defaultdict(set)
    advisories = advisory_payload.get("advisories", {})
    for package_name, package_advisories in advisories.items():
        for advisory in package_advisories:
            advisory_id = advisory.get("advisoryId", "")
            if advisory_id.startswith(SA_PREFIXES):
                matches[advisory_id].add(package_name)
    return {advisory_id: sorted(pkgs) for advisory_id, pkgs in sorted(matches.items())}


def render_table(sa_map: dict[str, list[str]]) -> str:
    if not sa_map:
        return "No SA-CORE/SA-CONTRIB advisories found for installed packages."

    rows = [(sa, ", ".join(packages)) for sa, packages in sa_map.items()]
    left = max(len("ADVISORY"), *(len(sa) for sa, _ in rows))
    right = max(len("INSTALLED PACKAGES"), *(len(packages) for _, packages in rows))
    divider = f"+-{'-' * left}-+-{'-' * right}-+"
    lines = [divider, f"| {'ADVISORY'.ljust(left)} | {'INSTALLED PACKAGES'.ljust(right)} |", divider]
    lines.extend(f"| {sa.ljust(left)} | {packages.ljust(right)} |" for sa, packages in rows)
    lines.append(divider)
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Map Drupal SA-CORE/SA-CONTRIB advisories to installed Composer packages."
    )
    parser.add_argument("--lock-file", default="composer.lock", help="Path to composer.lock")
    parser.add_argument(
        "--format", choices=("table", "json"), default="table", help="Output format (table|json)"
    )
    parser.add_argument(
        "--no-dev", action="store_true", help="Exclude packages from packages-dev in composer.lock"
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    lock_file = Path(args.lock_file)
    if not lock_file.exists():
        raise SystemExit(f"composer.lock not found: {lock_file}")

    packages = load_composer_packages(lock_file=lock_file, include_dev=not args.no_dev)
    advisory_payload = fetch_advisories(packages)
    sa_map = map_sa_to_packages(advisory_payload)

    if args.format == "json":
        print(json.dumps(sa_map, indent=2))
    else:
        print(render_table(sa_map))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

