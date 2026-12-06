import argparse
import getpass
import json
import os
import re
import subprocess
import uuid
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

DOMAIN_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
TEAM_RE = re.compile(r"^[a-z0-9-]+$")


def render(database: str, domain: str, environment: str) -> Path:
    database = str(uuid.UUID(database))
    domain = domain.lower().strip()
    if environment not in {"test", "production"}:
        raise SystemExit("Choose test or production")
    if uuid.UUID(database).int == 0 or not DOMAIN_RE.fullmatch(domain):
        raise SystemExit("Provide a nonzero D1 UUID and custom hostname")

    base = Path("wrangler.toml").read_text()
    marker = f"[env.{environment}]\n"
    before, after = base.split(marker, 1)
    name, remainder = after.split("\n", 1)
    rendered = remainder.replace("00000000-0000-0000-0000-000000000000", database, 1)
    route = f'routes = [{{ pattern = "{domain}", custom_domain = true }}]\n'
    target = Path("wrangler.deploy.toml")
    target.write_text(before + marker + name + "\n" + route + rendered)
    return target


def confirm(prompt: str) -> bool:
    return input(f"{prompt} [y/N]: ").strip().lower() in {"y", "yes"}


def run_wrangler(*args: str, secret_value: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["npx", "wrangler", *args],
        input=secret_value,
        text=True,
        check=True,
    )


def wizard() -> None:
    print("KernVigil Cloudflare Deployment Wizard")
    print("No remote resources will be created or modified without your explicit approval.\n")

    auth = subprocess.run(["npx", "wrangler", "whoami"], capture_output=True, text=True, check=False)
    if auth.returncode != 0:
        print("Wrangler is not currently authenticated.")
        if not confirm("Run 'npx wrangler login' now?"):
            raise SystemExit("Authenticate Wrangler first, then re-run --wizard.")
        run_wrangler("login")

    environment = input("Target environment [test/production] (default: test): ").strip() or "test"
    if environment not in {"test", "production"}:
        raise SystemExit("Environment must be 'test' or 'production'.")

    db_id = input("Existing D1 database UUID (leave blank to create a new D1 database): ").strip()
    if not db_id:
        db_name = "kernvigil-test" if environment == "test" else "kernvigil"
        if not confirm(f"Create remote D1 database '{db_name}'?"):
            raise SystemExit("D1 database UUID is required.")
        created = subprocess.run(
            ["npx", "wrangler", "d1", "create", db_name],
            capture_output=True,
            text=True,
            check=True,
        )
        match = re.search(r"database_id\s*=\s*\"([0-9a-fA-F-]+)\"", created.stdout)
        if not match:
            raise SystemExit("Created D1 database, but could not parse database_id from Wrangler output.")
        db_id = match.group(1)
        print(f"Created D1 database {db_name} ({db_id}).")

    domain = input("Custom Worker hostname (e.g. kernvigil-test.example.com): ").strip()
    config_path = render(db_id, domain, environment)
    print(f"Rendered {config_path} (gitignored).")

    print("\nConfigure Cloudflare Access Service Auth for /api/v1/admin/* before continuing.")
    if confirm("Configure Worker secrets (ACCESS_TEAM, ACCESS_AUD, ADMIN_CLIENT_IDS) now?"):
        team = input("ACCESS_TEAM (Cloudflare Access team subdomain): ").strip()
        if not TEAM_RE.fullmatch(team):
            raise SystemExit("ACCESS_TEAM must match ^[a-z0-9-]+$.")
        aud = getpass.getpass("ACCESS_AUD (Access application AUD tag, hidden): ").strip()
        client_ids = getpass.getpass("ADMIN_CLIENT_IDS (comma-separated Service Token client IDs, hidden): ").strip()
        if not aud or not client_ids:
            raise SystemExit("ACCESS_AUD and ADMIN_CLIENT_IDS are required.")
        for key, value in (("ACCESS_TEAM", team), ("ACCESS_AUD", aud), ("ADMIN_CLIENT_IDS", client_ids)):
            run_wrangler("secret", "put", key, "--env", environment, "--config", str(config_path), secret_value=value)

    if confirm(f"Apply remote D1 migrations to '{environment}'?"):
        db_name = "kernvigil-test" if environment == "test" else "kernvigil"
        run_wrangler("d1", "migrations", "apply", db_name, "--remote", "--env", environment, "--config", str(config_path))

    if confirm(f"Deploy Worker to '{environment}' ({domain})?"):
        run_wrangler("deploy", "--env", environment, "--config", str(config_path))
        try:
            with urlopen(f"https://{domain}/health", timeout=10) as response:
                payload = json.load(response)
            print(f"Health check passed: {payload}")
        except (URLError, ValueError) as error:
            print(f"Warning: health check at https://{domain}/health failed ({type(error).__name__}).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Render or interactively deploy KernVigil Cloudflare Worker.")
    parser.add_argument("--wizard", action="store_true", help="Run the interactive Cloudflare deployment wizard.")
    args = parser.parse_args()
    if args.wizard:
        wizard()
        return
    render(os.environ["KERNVIGIL_D1_ID"], os.environ["KERNVIGIL_DOMAIN"], os.environ.get("KERNVIGIL_DEPLOY_ENV", "production"))


if __name__ == "__main__":
    main()
