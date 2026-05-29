from __future__ import annotations

import hashlib

from redteam_trainer.models import Service
from redteam_trainer.plugins.base import ReconPlugin
from redteam_trainer.plugins.registry import register_plugin
from redteam_trainer.scope import assert_in_scope


def _seed(s: str) -> int:
    return int(hashlib.sha256(s.encode()).hexdigest(), 16)


_TEMPLATES = [
    ("metasploitable.lab",   [(21, "vsftpd", "2.3.4"), (22, "OpenSSH", "7.2p2"),
                              (80, "Apache", "2.4.49"), (445, "Samba", "4.5.9")]),
    ("dvwa.lab",             [(80, "Apache", "2.4.49"), (3306, "MySQL", "5.7")]),
    ("juiceshop.lab",        [(3000, "Express", "4.16.0")]),
    ("ctf-host.htb",         [(22, "OpenSSH", "7.2p2"), (8080, "Tomcat", "9.0.0.M1")]),
    ("vulnbox.thm",          [(80, "Drupal", "7.31"), (22, "OpenSSH", "7.2p2")]),
]


class MockReconPlugin(ReconPlugin):
    """Returns canned services keyed by hostname. Useful for tests and for
    classroom walkthroughs where you want a deterministic exercise."""

    name = "mock"
    active = False

    def enumerate(self, target: str) -> list[Service]:
        assert_in_scope(target)
        # Try template match first.
        for host, services in _TEMPLATES:
            if target == host or target.lower() == host:
                return [
                    Service(host=target, port=p, name=n.lower(), product=n, version=v)
                    for (p, n, v) in services
                ]
        # Deterministic synthetic fallback for any in-scope host.
        h = _seed(target)
        services = [
            Service(host=target, port=22, name="ssh", product="OpenSSH", version="7.2p2"),
            Service(host=target, port=80, name="http",
                    product="Apache", version="2.4.49" if h % 2 else "2.4.50"),
        ]
        if h % 3 == 0:
            services.append(Service(host=target, port=445, name="smb",
                                    product="Samba", version="4.5.9"))
        return services


register_plugin("recon", "mock", MockReconPlugin)
