from __future__ import annotations

from fastapi.testclient import TestClient

from redteam_trainer.api.server import api

client = TestClient(api)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["ok"] is True
    assert data["exploit_mode_simulated_only"] is True
    assert "simulated" in data["plugins"]["exploit"]


def test_scope_check_allow():
    r = client.post("/scope/check", json={"target": "metasploitable.lab"})
    assert r.status_code == 200
    assert r.json()["allowed"] is True


def test_scope_check_refuse():
    r = client.post("/scope/check", json={"target": "8.8.8.8"})
    assert r.status_code == 200
    assert r.json()["allowed"] is False


def test_engagement_run_simulated():
    r = client.post("/engagement/run")
    assert r.status_code == 200
    body = r.json()
    assert body["engagement_id"]
    assert body["findings"]
    assert all(s["simulated"] for s in body["steps"])


def test_engagement_run_md():
    r = client.post("/engagement/run.md")
    assert r.status_code == 200
    body = r.text
    assert "SIMULATED" in body or "simulated" in body
    assert "Engagement" in body
