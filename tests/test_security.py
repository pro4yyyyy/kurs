from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

from app import app, bcrypt, cipher, compute_price_hmac, db
from models import Guide, SecurityLog, Ticket, Tour, User


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test_security.sqlite"
    sqlite_uri = f"sqlite:///{db_path.as_posix()}"

    app.config["TESTING"] = True
    app.config["WTF_CSRF_ENABLED"] = False
    app.config["SQLALCHEMY_DATABASE_URI"] = sqlite_uri

    engine = create_engine(
        sqlite_uri,
        connect_args={"check_same_thread": False},
        poolclass=NullPool,
    )

    # Переключаем Flask-SQLAlchemy 3.x на тестовый SQLite-движок
    engines_map = getattr(db, "_engines", None)
    if isinstance(engines_map, dict):
        monkeypatch.setitem(engines_map, app, {None: engine})

    monkeypatch.setattr(db, "get_engine", lambda *args, **kwargs: engine)

    with app.app_context():
        db.session.remove()
        db.metadata.drop_all(bind=engine)
        db.metadata.create_all(bind=engine)

        u_client = User(
            email="tourist@example.com",
            password_hash=bcrypt.generate_password_hash("Secret123!").decode("utf-8"),
            role="client",
        )
        u_client.set_pii(cipher, "Иванов Иван", "+79990001122", "4510 123456")

        u_other = User(
            email="other@example.com",
            password_hash=bcrypt.generate_password_hash("Secret123!").decode("utf-8"),
            role="client",
        )
        u_other.set_pii(cipher, "Петров Пётр", "+79990003344", "4510 654321")

        u_admin = User(
            email="admin@example.com",
            password_hash=bcrypt.generate_password_hash("Admin123!").decode("utf-8"),
            role="admin",
        )
        u_admin.set_pii(cipher, "Админ Системы", "+79990005566", "4510 000000")

        db.session.add_all([u_client, u_other, u_admin])
        db.session.flush()

        guide = Guide(
            user_id=u_admin.id,
            specialization="История и архитектура",
            bio="Гид по историческому центру",
            is_active=True,
        )
        db.session.add(guide)
        db.session.flush()

        base = Decimal("2000.00")
        tour = Tour(
            guide_id=guide.id,
            title="Экскурсия по центру",
            city="Москва",
            tour_date=datetime.now(timezone.utc) + timedelta(days=5),
            max_group_size=8,
            seats_left=8,
            base_price=base,
            price_hmac="",
        )
        db.session.add(tour)
        db.session.flush()
        tour.price_hmac = compute_price_hmac(
            app.config["PRICE_HMAC_SECRET"], tour.id, f"{base:.2f}"
        )

        ticket_other = Ticket(
            user_id=u_other.id,
            tour_id=tour.id,
            seats_count=1,
            unit_price_snapshot=base,
            total_price=base,
            status="PAID",
        )
        db.session.add(ticket_other)
        db.session.commit()

        tour_id = tour.id
        ticket_other_id = ticket_other.id
        client_id = u_client.id

        db.session.remove()

    test_client = app.test_client()
    yield test_client, tour_id, ticket_other_id, client_id

    with app.app_context():
        db.session.remove()
        db.metadata.drop_all(bind=engine)
    engine.dispose()


def login(test_client, email: str, password: str):
    resp = test_client.post(
        "/login",
        data={"email": email, "password": password},
        follow_redirects=False,
    )
    loc = resp.headers.get("Location", "")
    assert resp.status_code == 302 and loc.endswith("/dashboard"), (
        f"Login failed: status={resp.status_code}, loc={loc}, "
        f"body={resp.get_data(as_text=True)[:500]}"
    )
    return test_client.get(loc, follow_redirects=True)


def test_rbac_blocks_guest_and_client_from_admin(client):
    tc, _, _, _ = client

    resp_guest = tc.get("/admin")
    assert resp_guest.status_code in (302, 401)

    login(tc, "tourist@example.com", "Secret123!")
    resp_client = tc.get("/admin")
    assert resp_client.status_code == 403

    with app.app_context():
        assert SecurityLog.query.filter_by(event_type="RBAC_DENIED").count() >= 1


def test_idor_prevents_reading_other_user_ticket(client):
    tc, _, other_ticket_id, _ = client
    login(tc, "tourist@example.com", "Secret123!")

    resp = tc.get(f"/tickets/{other_ticket_id}")
    assert resp.status_code == 403

    with app.app_context():
        assert SecurityLog.query.filter_by(event_type="IDOR_ATTEMPT").count() == 1


def test_price_tampering_recalculated_and_logged(client):
    tc, tour_id, other_ticket_id, _ = client
    login(tc, "tourist@example.com", "Secret123!")

    resp = tc.post(
        f"/tour/{tour_id}/buy",
        data={"seats_count": 2, "client_price": "1.00"},
        follow_redirects=True,
    )
    assert resp.status_code == 200

    with app.app_context():
        ticket = Ticket.query.order_by(Ticket.id.desc()).first()
        assert ticket.id != other_ticket_id
        assert ticket.seats_count == 2
        assert ticket.total_price == Decimal("4000.00")
        assert ticket.signature_valid is False
        assert SecurityLog.query.filter_by(event_type="PRICE_TAMPER").count() == 1


def test_xss_escaped_in_catalog(client):
    tc, tour_id, _, _ = client
    with app.app_context():
        tour = db.session.get(Tour, tour_id)
        tour.title = "<script>alert(1)</script>"
        db.session.commit()

    resp = tc.get("/")
    assert resp.status_code == 200
    assert b"<script>alert(1)</script>" not in resp.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in resp.data


def test_pii_encrypted_at_rest_and_decrypts_roundtrip(client):
    _, _, _, client_id = client
    with app.app_context():
        user = db.session.get(User, client_id)
        assert user.passport_enc is not None
        assert "4510 123456" not in user.passport_enc
        pii = user.get_pii(cipher)
        assert pii["full_name"] == "Иванов Иван"
        assert pii["phone"] == "+79990001122"
        assert pii["passport"] == "4510 123456"