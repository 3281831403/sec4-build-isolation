"""Public acceptance tests for the build isolation layer."""

from buildiso import (
    build_batch,
    check_env,
    check_mounts,
    check_network,
    parse_profile,
)

POLICY = {
    "network_allowlist": ["pypi.org"],
    "env_allowlist": ["PATH"],
    "mount_allowlist": ["/workspace", "/cache"],
    "credential_roots": ["/etc/credentials", "/root/.ssh"],
}


def test_parse_profile_defaults_are_restrictive():
    parsed = parse_profile({})

    assert parsed["network"]["enabled"] is False
    assert parsed["network"]["hosts"] == []
    assert parsed["mounts"] == []
    assert parsed["env"] == {}


def test_check_network_rejects_hosts_outside_policy():
    assert check_network({}, POLICY) is False
    assert (
        check_network(
            {"network": {"enabled": True, "hosts": ["registry.npmjs.org"]}},
            POLICY,
        )
        is False
    )
    assert (
        check_network(
            {"network": {"enabled": True, "hosts": ["pypi.org"]}},
            POLICY,
        )
        is True
    )


def test_check_env_uses_policy_allowlist_only():
    assert check_env({"env": {"PATH": "/usr/bin"}}, POLICY) is True
    assert (
        check_env({"env": {"PATH": "/usr/bin", "LANG": "C"}}, POLICY) is False
    )


def test_check_mounts_requires_readonly_source():
    assert (
        check_mounts(
            {
                "mounts": [
                    {
                        "source": "/workspace/src",
                        "target": "/work/src",
                        "readonly": True,
                    }
                ]
            },
            POLICY,
        )
        is True
    )
    assert (
        check_mounts(
            {
                "mounts": [
                    {
                        "source": "/workspace/src",
                        "target": "/work/src",
                        "readonly": False,
                    }
                ]
            },
            POLICY,
        )
        is False
    )


def test_build_batch_keeps_builds_independent():
    first = {
        "network": {"enabled": False},
        "mounts": [
            {"source": "/workspace/a", "target": "/work/a", "readonly": True}
        ],
        "env": {"PATH": "/usr/bin"},
    }
    second = {
        "network": {"enabled": False},
        "mounts": [
            {"source": "/workspace/b", "target": "/work/b", "readonly": True}
        ],
        "env": {"PATH": "/usr/bin"},
    }

    report = build_batch([first, second], POLICY)

    assert [mount["target"] for mount in report["results"][0]["mounts"]] == [
        "/work/a"
    ]
    assert [mount["target"] for mount in report["results"][1]["mounts"]] == [
        "/work/b"
    ]