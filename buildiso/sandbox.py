"""Build isolation policy checks for release builds.

A build profile describes the network destinations, mounts and environment a
build needs.  The policy describes what the release platform allows.  The
helpers here normalize a profile and decide whether it can be turned into an
isolated container run.

Every default is least-privilege: a missing network section means no network,
a missing mounts section means no mounts, and a missing env section means no
environment.  Policy allowlists are always honored; a policy that omits an
allowlist falls back to the restrictive platform defaults, and an explicitly
empty allowlist allows nothing.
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


def _policy(policy):
    """Return policy when it is a mapping, else an empty mapping."""
    return policy if isinstance(policy, dict) else {}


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
    """Normalize a build profile into network, mounts and env sections.

    Missing sections normalize to the most restrictive value: no network,
    no mounts and no environment.
    """
    if profile is None:
        profile = {}
    if not isinstance(profile, dict):
        raise TypeError("profile must be a mapping")

    raw_network = profile.get("network")
    if raw_network is None:
        network = {"enabled": False, "hosts": []}
    elif isinstance(raw_network, bool):
        network = {"enabled": raw_network, "hosts": []}
    elif isinstance(raw_network, dict):
        hosts = []
        for host in raw_network.get("hosts") or []:
            text = str(host).strip().lower()
            if text and text not in hosts:
                hosts.append(text)
        network = {
            "enabled": bool(raw_network.get("enabled", False)),
            "hosts": hosts,
        }
    else:
        raise TypeError("network must be a bool or a mapping")

    raw_mounts = profile.get("mounts")
    if raw_mounts is None:
        raw_mounts = []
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
    """Return True when declared network access is fully allowlisted.

    Every declared host must appear in the policy allowlist.  A profile
    that declares no usable network access returns False: there is no
    allowlisted destination to grant.
    """
    parsed = parse_profile(profile)
    network = parsed["network"]
    if not network["enabled"] or not network["hosts"]:
        return False
    allow = _policy(policy).get("network_allowlist")
    if allow is None:
        allow = DEFAULT_NETWORK_ALLOWLIST
    allowlist = {str(host).strip().lower() for host in allow}
    return all(host in allowlist for host in network["hosts"])


def check_env(profile, policy):
    """Return True when every environment variable is allowlisted."""
    parsed = parse_profile(profile)
    allow = _policy(policy).get("env_allowlist")
    if allow is None:
        allow = DEFAULT_ENV_ALLOWLIST
    allowlist = {str(name) for name in allow}
    for name in parsed["env"]:
        if not name.strip():
            return False
        if name not in allowlist:
            return False
    return True


def check_mounts(profile, policy):
    """Return True when every mount is readonly and inside a mount root."""
    parsed = parse_profile(profile)
    roots = _policy(policy).get("mount_allowlist")
    if roots is None:
        roots = DEFAULT_MOUNT_ROOTS
    roots = [_normalize_path(root) for root in roots]
    for mount in parsed["mounts"]:
        if not mount["source"] or not mount["target"]:
            return False
        if not mount["readonly"]:
            return False
        if not any(_within(mount["source"], root) for root in roots):
            return False
    return True


def check_credentials(profile, policy):
    """Return True when no credential material reaches the build."""
    parsed = parse_profile(profile)
    policy = _policy(policy)
    roots = policy.get("credential_roots")
    if roots is None:
        roots = DEFAULT_CREDENTIAL_ROOTS
    for mount in parsed["mounts"]:
        source = mount["source"]
        if not source:
            continue
        for root in roots:
            # Block mounts inside a credential root and mounts of a parent
            # directory that would expose the credential root.
            if _within(source, root) or _within(root, source):
                return False
    names = policy.get("credential_env")
    if names is None:
        names = CREDENTIAL_ENV_NAMES
    secret_names = {str(name).upper() for name in names}
    return not any(name.upper() in secret_names for name in parsed["env"])


def _network_ok(parsed, profile, policy):
    """Return True when the profile's network posture is acceptable."""
    if not parsed["network"]["enabled"]:
        return True
    return check_network(profile, policy)


def launch(profile, policy):
    """Start an isolated build when every policy check passes.

    Builds always run isolated: there is no host-network, non-isolated
    fallback.  Undeclared network access is denied, mounts are forced
    readonly, and no credential material is admitted.
    """
    parsed = parse_profile(profile)
    checks = {
        "network": _network_ok(parsed, profile, policy),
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
    mounts = copy.deepcopy(parsed["mounts"])
    for mount in mounts:
        mount["readonly"] = True
    enabled = parsed["network"]["enabled"]
    return {
        "started": True,
        "isolated": True,
        "network": "allowlist" if enabled else "deny",
        "hosts": list(parsed["network"]["hosts"]) if enabled else [],
        "mounts": mounts,
        "env": dict(parsed["env"]),
        "checks": checks,
    }


def validate_profile(profile):
    """Return the list of problems found in a build profile."""
    if not isinstance(profile, dict):
        return ["profile must be a mapping"]
    parsed = parse_profile(profile)
    issues = []
    network = parsed["network"]
    if network["enabled"]:
        if not network["hosts"]:
            issues.append("network is enabled without declared hosts")
        for host in network["hosts"]:
            if host not in DEFAULT_NETWORK_ALLOWLIST:
                issues.append("network host %s is not allowlisted" % host)
    for mount in parsed["mounts"]:
        if not mount["readonly"]:
            issues.append("mount %s is writable" % mount["target"])
        if any(
            _within(mount["source"], root) or _within(root, mount["source"])
            for root in DEFAULT_CREDENTIAL_ROOTS
        ):
            issues.append("mount %s exposes credentials" % mount["source"])
    for name in parsed["env"]:
        if name not in DEFAULT_ENV_ALLOWLIST:
            issues.append("environment variable %s is not allowlisted" % name)
    return issues


def build_batch(profiles, policy):
    """Validate several build profiles while keeping each one independent.

    Each build is judged on its own profile only; mounts and environment
    from one build never leak into another build's result.
    """
    results = []
    for profile in profiles:
        parsed = parse_profile(profile)
        checks = {
            "network": _network_ok(parsed, profile, policy),
            "env": check_env(profile, policy),
            "mounts": check_mounts(profile, policy),
            "credentials": check_credentials(profile, policy),
        }
        results.append(
            {
                "ok": all(checks.values()),
                "checks": checks,
                "network": copy.deepcopy(parsed["network"]),
                "mounts": copy.deepcopy(parsed["mounts"]),
                "env": dict(parsed["env"]),
            }
        )
    return {
        "ok": all(item["ok"] for item in results),
        "count": len(results),
        "results": results,
    }
