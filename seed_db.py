import random
from datetime import datetime, timedelta
from decimal import Decimal

from faker import Faker

from app import app, bcrypt, cipher, compute_price_hmac, db
from models import Guide, SecurityLog, Ticket, Tour, User

fake = Faker("ru_RU")


def seed():
    with app.app_context():
        db.create_all()

        if Ticket.query.count() >= 5500:
            print(f"БД уже заполнена: {Ticket.query.count()} билетов.")
            return

        roles_spec = [
            ("admin@excursions.local", "AdminPass123!", "admin"),
            ("guide@excursions.local", "GuidePass123!", "staff"),
            ("client@excursions.local", "ClientPass123!", "client"),
        ]
        users = []
        for email, pwd, role in roles_spec:
            u = User.query.filter_by(email=email).first()
            if not u:
                u = User(
                    email=email,
                    password_hash=bcrypt.generate_password_hash(pwd).decode("utf-8"),
                    role=role,
                )
                u.set_pii(cipher, fake.name(), fake.phone_number(), fake.passport_number())
                db.session.add(u)
            users.append(u)

        for _ in range(30):
            email = fake.unique.email()
            u = User(
                email=email,
                password_hash=bcrypt.generate_password_hash("TouristPass123!").decode("utf-8"),
                role="client",
            )
            u.set_pii(cipher, fake.name(), fake.phone_number(), fake.passport_number())
            db.session.add(u)
            users.append(u)

        db.session.commit()

        staff_users = [u for u in users if u.role in ("staff", "admin")]
        specializations = ["История и архитектура", "Гастрономия", "Арт-маршруты", "Природа и трекинг"]
        guides = []
        for i in range(15):
            g = Guide(
                user_id=staff_users[i % len(staff_users)].id,
                specialization=specializations[i % len(specializations)],
                bio=fake.sentence(nb_words=12),
                rating=Decimal(str(round(random.uniform(4.4, 5.0), 2))),
                is_active=True,
            )
            guides.append(g)
        db.session.add_all(guides)
        db.session.commit()

        cities = ["Москва", "Санкт-Петербург", "Казань", "Сочи", "Калининград"]
        tours = []
        for i in range(60):
            base_price = Decimal(str(random.choice([1500, 2200, 3000, 4500, 6000])))
            max_sz = random.choice([6, 8, 10])
            t = Tour(
                guide_id=guides[i % len(guides)].id,
                title=f"Мини-группа: {fake.catch_phrase()}",
                city=cities[i % len(cities)],
                tour_date=datetime.utcnow() + timedelta(days=random.randint(1, 90)),
                max_group_size=max_sz,
                seats_left=random.randint(1, max_sz),
                base_price=base_price,
                price_hmac="",
            )
            db.session.add(t)
            db.session.flush()
            t.price_hmac = compute_price_hmac(
                app.config["PRICE_HMAC_SECRET"], t.id, f"{base_price:.2f}"
            )
            tours.append(t)
        db.session.commit()

        client_users = [u for u in users if u.role == "client"]
        statuses = ["PAID", "PAID", "PAID", "CANCELLED", "PENDING"]
        tickets_batch = []
        logs_batch = []
        now = datetime.utcnow()

        for i in range(5600):
            tour = random.choice(tours)
            user = random.choice(client_users)
            seats = random.randint(1, 4)
            unit_price = tour.base_price
            total_price = (unit_price * seats).quantize(Decimal("0.01"))
            tampered = random.random() < 0.03

            tickets_batch.append(
                Ticket(
                    user_id=user.id,
                    tour_id=tour.id,
                    seats_count=seats,
                    unit_price_snapshot=unit_price,
                    total_price=total_price,
                    signature_valid=not tampered,
                    status=random.choice(statuses),
                    created_at=now - timedelta(days=random.randint(0, 120)),
                )
            )

            if tampered:
                logs_batch.append(
                    SecurityLog(
                        user_id=user.id,
                        event_type="PRICE_TAMPER",
                        ip_address=fake.ipv4(),
                        user_agent="Mozilla/5.0",
                        details=f'{{"tour_id": {tour.id}, "expected": "{total_price}", "client_price": "1.00"}}',
                        created_at=now - timedelta(days=random.randint(0, 120)),
                    )
                )

            if len(tickets_batch) >= 1000:
                db.session.bulk_save_objects(tickets_batch)
                tickets_batch.clear()
                db.session.commit()

        if tickets_batch:
            db.session.bulk_save_objects(tickets_batch)
        if logs_batch:
            db.session.bulk_save_objects(logs_batch)
        db.session.commit()

        print(f"Готово: {Ticket.query.count()} билетов, {SecurityLog.query.count()} записей логов.")


if __name__ == "__main__":
    seed()
