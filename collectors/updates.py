"""Read cached distribution update metadata without refreshing or installing packages."""

import re


APT_UPGRADE = re.compile(r"^Inst (\S+) .*\(")
APT_SECURITY = re.compile(r"\b[A-Za-z0-9._-]+-security\b|\bDebian-Security\b")
DNF_SECURITY = re.compile(r"^\s*(\S+)\s+\S*[Ss]ec\S*\s+(\S+)")


def package_updates(family, run):
    """Return general and security counts, using None for unavailable metadata."""
    if family == "apt":
        output = run("apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade")
        if output is None:
            return None, None
        rows = [(match[1], line) for line in output.splitlines() if (match := APT_UPGRADE.match(line))]
        affected = {name for name, line in rows if APT_SECURITY.search(line)}
        sources = run("apt-cache", "policy") if not affected else None
        security_available = bool(affected or (sources and APT_SECURITY.search(sources)))
        return len({name for name, _ in rows}), len(affected) if security_available else None
    if family == "dnf":
        general = run("dnf", "-q", "--cacheonly", "repoquery", "--upgrades", "--qf", "%{name}.%{arch}")
        security = run("dnf", "-q", "--cacheonly", "updateinfo", "list", "--security", "--available")
        security_rows = {
            match[2] for line in (security or "").splitlines() if (match := DNF_SECURITY.match(line))
        }
        # Empty updateinfo output cannot establish that enabled repositories publish advisories.
        return (None if general is None else len(set(general.splitlines()))), (len(security_rows) or None)
    if family == "pacman":
        output = run("pacman", "-Qu")
        return (None if output is None else len(output.splitlines())), None
    return None, None
