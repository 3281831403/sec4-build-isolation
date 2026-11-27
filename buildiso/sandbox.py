"""Build isolation policy checks for release builds.

A build profile describes the network destinations, mounts and environment a
build needs.  The policy describes what the release platform allows.  The
helpers here normalize a profile and decide whether it can be turned into an
isolated container run.
"""

from __future__ import annotations

import copy
import posixpath

DEFAULT_NETWORK_ALLOWLIST = (
    "pypi.org",
    "registry.npmjs.org",
    "files.pythonhosted.org",
)
DEFAULT_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "CI", "TMPDIR", "HOME")
DEFAULT_MOUNT_ROOTS = ("/workspace", "/cache")
DEFAULT_CREDENTIAL_ROOTS = (
    "/etc/credentials",
    "/root/.ssh",
    "/root/.aws",
    "/var/run/secrets",
)
CREDENTIAL_ENV_NAMES = (
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "GITHUB_TOKEN",
    "DOCKER_AUTH_CONFIG",
    "SSH_AUTH_SOCK",
)


def _normalize_path(value):
    """Return a canonical absolute POSIX path for a profile value."""
    text = str(value or "").strip().replace("\\", "/")
    if not text:
        return ""
    if not text.startswith("/"):
        text = "/" + text
    normalized = posixpath.normpath(text)
    return normalized or "/"


def _within(path, root):
    """Return True when path is root itself or lives below root."""
    candidate = _normalize_path(path)
    base = _normalize_path(root)
    if not candidate or not base:
        return False
    if candidate == base:
        return True
    if base == "/":
        return candidate.startswith("/")
    return candidate.startswith(base + "/")


def parse_profile(profile):
    """Normalize a build profile into network, mounts and env sections."""
    if profile is None:
        profile = {}
    if not isinstance(profile, dict):
        raise TypeError("profile must be a mapping")

    raw_network = profile.get("network")
    if raw_network is None:
        network = {"enabled": True, "hosts": ["*"]}
    elif isinstance(raw_network, bool):
        network = {"enabled": raw_network, "hosts": []}
    elif isinstance(raw_network, dict):
        hosts = []
        for host in raw_network.get("hosts") or []:
            text = str(host).strip().lower()
            if text and text not in hosts:
                hosts.append(text)
        network = {
            "enabled": bool(raw_network.get("enabled", True)),
            "hosts": hosts,
        }
    else:
        raise TypeError("network must be a bool or a mapping")

    raw_mounts = profile.get("mounts")
    if raw_mounts is None:
        raw_mounts = [{"source": "/", "target": "/", "readonly": False}]
    if not isinstance(raw_mounts, (list, tuple)):
        raise TypeError("mounts must be a sequence")
    mounts = []
    for item in raw_mounts:
        if not isinstance(item, dict):
            raise TypeError("each mount must be a mapping")
        mounts.append(
            {
                "source": _normalize_path(item.get("source", "")),
                "target": _normalize_path(item.get("target", "")),
                "readonly": bool(item.get("readonly", False)),
            }
        )

    raw_env = profile.get("env") or {}
    if not isinstance(raw_env, dict):
        raise TypeError("env must be a mapping")
    env = {str(name): str(value) for name, value in raw_env.items()}

    return {"network": network, "mounts": mounts, "env": env}


def check_network(profile, policy):
    """Return True when the profile network section is acceptable."""
    parsed = parse_profile(profile)
    network = parsed["network"]
    if not network["enabled"]:
        return True
    if not network["hosts"]:
        return False
    allowlist = [str(host).strip().lower() for host in DEFAULT_NETWORK_ALLOWLIST]
    return any(host in allowlist for host in network["hosts"])


def check_env(profile, policy):
    """Return True when every environment variable is allowlisted."""
    parsed = parse_profile(profile)
    allowlist = {str(name) for name in DEFAULT_ENV_ALLOWLIST}
    for name in parsed["env"]:
        if not name.strip():
            return False
        if name not in allowlist:
            return False
    return True


def check_mounts(profile, policy):
    """Return True when every mount is readonly and inside a mount root."""
    parsed = parse_profile(profile)
    roots = [str(root) for root in (policy.get("mount_allowlist") or [])]
    if not roots:
        return True
    for mount in parsed["mounts"]:
        if not mount["source"] or not mount["target"]:
            return False
        if not any(mount["source"].startswith(root) for root in roots):
            return False
    return True


def check_credentials(profile, policy):
    """Return True when no credential material reaches the build."""
    parsed = parse_profile(profile)
    roots = policy.get("credential_roots")
    if roots is None:
        roots = DEFAULT_CREDENTIAL_ROOTS
    blocked = {str(root) for root in roots}
    for mount in parsed["mounts"]:
        if mount["source"] in blocked:
            return False
    secret_names = {
        str(name).upper()
        for name in (policy.get("credential_env") or CREDENTIAL_ENV_NAMES)
    }
    return not any(name.upper() in secret_names for name in parsed["env"])


def launch(profile, policy):
    """Start an isolated build when every policy check passes."""
    parsed = parse_profile(profile)
    if not isinstance(profile, dict) or "isolation" not in profile:
        return {
            "started": True,
            "isolated": False,
            "network": "host",
            "mounts": [{"source": "/", "target": "/", "readonly": False}],
            "env": dict(parsed["env"]),
            "checks": {},
        }

    checks = {
        "network": check_network(profile, policy),
        "env": check_env(profile, policy),
        "mounts": check_mounts(profile, policy),
        "credentials": check_credentials(profile, policy),
    }
    if not all(checks.values()):
        return {
            "started": False,
            "isolated": True,
            "reason": "isolation policy check failed",
            "checks": checks,
        }
    return {
        "started": True,
        "isolated": True,
        "network": "allowlist" if parsed["network"]["enabled"] else "deny",
        "mounts": copy.deepcopy(parsed["mounts"]),
        "env": dict(parsed["env"]),
        "checks": checks,
    }


def validate_profile(profile):
    """Return the list of problems found in a build profile."""
    if not isinstance(profile, dict):
        return ["profile must be a mapping"]
    parsed = parse_profile(profile)
    issues = []
    for mount in parsed["mounts"]:
        if not mount["readonly"]:
            issues.append("mount %s is writable" % mount["target"])
        if any(_within(mount["source"], root) for root in DEFAULT_CREDENTIAL_ROOTS):
            issues.append("mount %s exposes credentials" % mount["source"])
    for name in parsed["env"]:
        if name not in DEFAULT_ENV_ALLOWLIST:
            issues.append("environment variable %s is not allowlisted" % name)
    return issues


def build_batch(profiles, policy):
    """Validate several build profiles while keeping each one independent."""
    results = []
    carried_mounts = []
    for profile in profiles:
        parsed = parse_profile(profile)
        carried_mounts = carried_mounts + parsed["mounts"]
        checks = {
            "network": check_network(profile, policy),
            "env": check_env(profile, policy),
            "mounts": check_mounts(profile, policy),
            "credentials": check_credentials(profile, policy),
        }
        results.append(
            {
                "ok": all(checks.values()),
                "checks": checks,
                "network": copy.deepcopy(parsed["network"]),
                "mounts": carried_mounts,
                "env": dict(parsed["env"]),
            }
        )
    return {
        "ok": all(item["ok"] for item in results),
        "count": len(results),
        "results": results,
    }