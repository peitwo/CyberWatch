"""真实 actor 审计：创建、编辑、状态变更、归档与恢复归属。"""
from __future__ import annotations

from sqlmodel import Session, select

from app import main
from app.main import Status


def history_of(engine, event_id: int):
    with Session(engine) as session:
        return list(
            session.exec(
                select(main.StatusHistory)
                .where(main.StatusHistory.event_id == event_id)
                .order_by(main.StatusHistory.id)
            ).all()
        )


def user_id(engine, username: str) -> int:
    with Session(engine) as session:
        return session.exec(
            select(main.User).where(main.User.username == username)
        ).one().id


def assert_actor(row, engine, username: str) -> None:
    assert row.actor_id == username
    assert row.actor_username_snapshot == username
    assert row.actor_user_id == user_id(engine, username)


def test_analyst_create_edit_and_status_change_are_attributed(make_client):
    analyst = make_client("analyst")
    engine = make_client.engine

    created = analyst.post(
        "/events",
        json={
            "title": "Analyst event",
            "severity": "low",
            "description": "created by analyst",
            "status": "open",
        },
    )
    assert created.status_code == 201, created.text
    event_id = created.json()["id"]

    edited = analyst.patch(
        f"/events/{event_id}",
        json={"title": "Analyst event edited", "severity": "high"},
    )
    assert edited.status_code == 200, edited.text
    changed = analyst.patch(
        f"/events/{event_id}",
        json={"status": "investigating", "reason": "开始调查"},
    )
    assert changed.status_code == 200, changed.text

    rows = history_of(engine, event_id)
    assert [row.action for row in rows] == ["create", "update", "status_change"]
    for row in rows:
        assert_actor(row, engine, "analyst")
    assert "title" in rows[1].change_summary
    assert "severity: low → high" in rows[1].change_summary
    assert "status: open → investigating" in rows[2].change_summary

    body = analyst.get(f"/events/{event_id}/history").json()
    assert [item["actor_username_snapshot"] for item in body] == ["analyst"] * 3
    assert all(item["actor_user_id"] == user_id(engine, "analyst") for item in body)


def test_admin_archive_and_restore_are_attributed(make_client):
    analyst = make_client("analyst")
    admin = make_client("admin")
    engine = make_client.engine
    event = analyst.post(
        "/events", json={"title": "Archive attribution", "severity": "medium"}
    ).json()

    assert admin.delete(f"/events/{event['id']}").status_code == 204
    assert admin.post(f"/events/{event['id']}/restore").status_code == 200

    rows = history_of(engine, event["id"])
    assert [row.action for row in rows] == ["create", "archive", "restore"]
    assert_actor(rows[0], engine, "analyst")
    assert_actor(rows[1], engine, "admin")
    assert_actor(rows[2], engine, "admin")


def test_viewer_writes_are_rejected_without_new_history(make_client):
    analyst = make_client("analyst")
    viewer = make_client("viewer")
    engine = make_client.engine
    event = analyst.post(
        "/events", json={"title": "Viewer cannot edit", "severity": "low"}
    ).json()
    before = history_of(engine, event["id"])

    responses = [
        viewer.post("/events", json={"title": "Viewer event", "severity": "low"}),
        viewer.patch(f"/events/{event['id']}", json={"title": "Viewer edit"}),
        viewer.patch(f"/events/{event['id']}", json={"status": "investigating"}),
        viewer.delete(f"/events/{event['id']}"),
        viewer.post(f"/events/{event['id']}/restore"),
    ]
    assert [response.status_code for response in responses] == [403] * 5
    after = history_of(engine, event["id"])
    assert [row.id for row in after] == [row.id for row in before]
    assert viewer.get(f"/events/{event['id']}").json()["title"] == "Viewer cannot edit"


def test_legacy_local_dev_history_remains_readable(make_client):
    admin = make_client("admin")
    engine = make_client.engine
    with Session(engine) as session:
        event = main.Event(
            title="Legacy event",
            severity=main.Severity.low,
            description="created before actor audit",
            status=Status.open,
        )
        session.add(event)
        session.flush()
        session.add(
            main.StatusHistory(
                event_id=event.id,
                old_status=Status.open,
                new_status=Status.investigating,
                reason="legacy reason",
                action=main.ACTION_STATUS_CHANGE,
                actor_id=main.LEGACY_ACTOR_ID,
            )
        )
        session.commit()
        event_id = event.id

    body = admin.get(f"/events/{event_id}/history").json()
    assert len(body) == 1
    assert body[0]["actor_id"] == "local-dev"
    assert body[0]["actor_user_id"] is None
    assert body[0]["actor_username_snapshot"] is None
    assert body[0]["change_summary"] == ""


def test_history_snapshot_survives_user_deactivation(make_client):
    analyst = make_client("analyst")
    admin = make_client("admin")
    engine = make_client.engine
    event = analyst.post(
        "/events", json={"title": "Snapshot survives", "severity": "low"}
    ).json()

    with Session(engine) as session:
        user = session.exec(
            select(main.User).where(main.User.username == "analyst")
        ).one()
        user.is_active = False
        session.add(user)
        session.commit()

    body = admin.get(f"/events/{event['id']}/history").json()
    assert body[0]["actor_id"] == "analyst"
    assert body[0]["actor_username_snapshot"] == "analyst"
    assert body[0]["actor_user_id"] == user_id(engine, "analyst")


def test_client_cannot_forge_actor_on_create(make_client):
    analyst = make_client("analyst")
    for forged in (
        {"actor_id": "admin"},
        {"actor_user_id": 1},
        {"actor_username_snapshot": "admin"},
        {"action": "archive"},
        {"change_summary": "forged"},
    ):
        response = analyst.post(
            "/events",
            json={"title": "Forged actor", "severity": "low", **forged},
        )
        assert response.status_code == 422, (forged, response.text)
