from __future__ import annotations

from redteam_trainer.scope import validate


def test_loopback_allowed():
    d = validate("127.0.0.1")
    assert d.allowed, d.reason


def test_rfc1918_in_engagement_scope_allowed():
    d = validate("10.10.10.5")
    assert d.allowed, d.reason


def test_lab_hostname_allowed():
    assert validate("metasploitable.lab").allowed
    assert validate("dvwa.lab").allowed
    assert validate("juiceshop.lab").allowed


def test_public_ip_refused_by_hard_floor():
    d = validate("8.8.8.8")
    assert not d.allowed
    assert "hard-floor" in d.reason


def test_public_hostname_refused_by_hard_floor():
    d = validate("google.com")
    assert not d.allowed
    assert "hard-floor" in d.reason


def test_rfc1918_outside_engagement_scope_refused():
    """172.16.5.5 is RFC1918 (passes hard floor) but not in the
    engagement scope's CIDRs — must be refused at the engagement layer."""
    d = validate("172.16.5.5")
    assert not d.allowed
    assert "engagement" in d.reason


def test_illegal_hostname_refused():
    d = validate("evil;rm -rf /")
    assert not d.allowed
