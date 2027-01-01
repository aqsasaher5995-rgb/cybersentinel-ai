"""Incidents can be acknowledged and closed, and a closed one stops absorbing new events."""
import pytest


def attack(client, admin, ip="7.7.7.7", n=9):
    return client.post("/ingest", json={"event_type": "LOGIN_FAILED", "source_ip": ip,
                                        "metadata": {"attempts": n}}, headers=admin).json()


def first_incident_id(client, admin):
    return client.get("/incidents", headers=admin).json()[0]["incident_id"]


def test_new_incident_is_open(client, admin):
    attack(client, admin)
    assert client.get("/incidents", headers=admin).json()[0]["status"] == "OPEN"


def test_admin_can_acknowledge_and_close(client, admin):
    attack(client, admin)
    iid = first_incident_id(client, admin)
    r = client.patch(f"/incidents/{iid}", json={"status": "ACKNOWLEDGED"}, headers=admin)
    assert r.status_code == 200 and r.json()["status"] == "ACKNOWLEDGED" and r.json()["status_changed_by"] == "boss"
    r = client.patch(f"/incidents/{iid}", json={"status": "CLOSED"}, headers=admin).json()
    assert r["status"] == "CLOSED" and r["closed_at"]
    assert client.get("/incidents", headers=admin).json()[0]["status"] == "CLOSED"      # saved, not just returned


def test_reopening_clears_the_closed_time(client, admin):
    attack(client, admin)
    iid = first_incident_id(client, admin)
    client.patch(f"/incidents/{iid}", json={"status": "CLOSED"}, headers=admin)
    r = client.patch(f"/incidents/{iid}", json={"status": "OPEN"}, headers=admin).json()
    assert r["status"] == "OPEN" and "closed_at" not in r


def test_alerts_and_history_survive_a_status_change(client, admin):
    attack(client, admin)
    attack(client, admin)
    iid = first_incident_id(client, admin)
    before = client.get("/incidents", headers=admin).json()[0]
    after = client.patch(f"/incidents/{iid}", json={"status": "CLOSED"}, headers=admin).json()
    for key in ("alerts", "event_count", "risk_score", "severity", "title", "created_at"):
        assert after[key] == before[key], key


def test_only_admins_can_change_status(client, admin, analyst):
    attack(client, admin)
    iid = first_incident_id(client, admin)
    assert client.patch(f"/incidents/{iid}", json={"status": "CLOSED"}, headers=analyst).status_code == 403
    assert client.patch(f"/incidents/{iid}", json={"status": "CLOSED"}).status_code == 401
    assert client.get("/incidents", headers=admin).json()[0]["status"] == "OPEN"


@pytest.mark.parametrize("body", [{"status": "DONE"}, {"status": "closed"}, {"status": ""}, {}, {"status": None}, {"state": "CLOSED"}])
def test_bad_status_is_422(client, admin, body):
    attack(client, admin)
    iid = first_incident_id(client, admin)
    assert client.patch(f"/incidents/{iid}", json=body, headers=admin).status_code == 422


def test_unknown_incident_is_404(client, admin):
    assert client.patch("/incidents/does-not-exist", json={"status": "CLOSED"}, headers=admin).status_code == 404


def test_closed_incident_does_not_absorb_new_attacks(client, admin):
    attack(client, admin)
    iid = first_incident_id(client, admin)
    client.patch(f"/incidents/{iid}", json={"status": "CLOSED"}, headers=admin)
    attack(client, admin)                                  # same attacker again
    inc = client.get("/incidents", headers=admin).json()
    assert len(inc) == 2
    assert {i["status"] for i in inc} == {"OPEN", "CLOSED"}
    assert next(i for i in inc if i["status"] == "CLOSED")["event_count"] == 1


def test_acknowledged_incident_still_absorbs_new_attacks(client, admin):
    attack(client, admin)
    iid = first_incident_id(client, admin)
    client.patch(f"/incidents/{iid}", json={"status": "ACKNOWLEDGED"}, headers=admin)
    attack(client, admin)
    inc = client.get("/incidents", headers=admin).json()
    assert len(inc) == 1 and inc[0]["event_count"] == 2 and inc[0]["status"] == "ACKNOWLEDGED"


def test_open_incidents_counter_ignores_closed_ones(client, admin):
    attack(client, admin, "7.7.7.1")
    attack(client, admin, "7.7.7.2")
    assert client.get("/stats", headers=admin).json()["open_incidents"] == 2
    iid = first_incident_id(client, admin)
    client.patch(f"/incidents/{iid}", json={"status": "CLOSED"}, headers=admin)
    assert client.get("/stats", headers=admin).json()["open_incidents"] == 1
    other = [i for i in client.get("/incidents", headers=admin).json() if i["status"] == "OPEN"][0]["incident_id"]
    client.patch(f"/incidents/{other}", json={"status": "ACKNOWLEDGED"}, headers=admin)
    assert client.get("/stats", headers=admin).json()["open_incidents"] == 1        # acknowledged still counts as active
