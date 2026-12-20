from datetime import datetime
from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(180), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="client")  # guest, client, staff, admin

    full_name_enc = db.Column(db.Text, nullable=True)
    phone_enc = db.Column(db.Text, nullable=True)
    passport_enc = db.Column(db.Text, nullable=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    tickets = db.relationship("Ticket", backref="user", lazy=True)
    guide_profile = db.relationship("Guide", backref="user", uselist=False, lazy=True)

    def set_pii(self, cipher, full_name: str | None, phone: str | None, passport: str | None):
        if full_name is not None:
            self.full_name_enc = cipher.encrypt(full_name)
        if phone is not None:
            self.phone_enc = cipher.encrypt(phone)
        if passport is not None:
            self.passport_enc = cipher.encrypt(passport)

    def get_pii(self, cipher) -> dict:
        return {
            "full_name": cipher.decrypt(self.full_name_enc),
            "phone": cipher.decrypt(self.phone_enc),
            "passport": cipher.decrypt(self.passport_enc),
        }


class Guide(db.Model):
    __tablename__ = "guides"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    specialization = db.Column(db.String(120), nullable=False)
    bio = db.Column(db.Text, nullable=False)
    rating = db.Column(db.Numeric(3, 2), nullable=False, default=4.80)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    tours = db.relationship("Tour", backref="guide", lazy=True)


class Tour(db.Model):
    __tablename__ = "tours"

    id = db.Column(db.Integer, primary_key=True)
    guide_id = db.Column(db.Integer, db.ForeignKey("guides.id"), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    city = db.Column(db.String(100), nullable=False, default="Москва")
    tour_date = db.Column(db.DateTime, nullable=False)
    max_group_size = db.Column(db.Integer, nullable=False, default=8)
    seats_left = db.Column(db.Integer, nullable=False, default=8)
    base_price = db.Column(db.Numeric(10, 2), nullable=False)
    price_hmac = db.Column(db.String(64), nullable=False)

    tickets = db.relationship("Ticket", backref="tour", lazy=True)


class Ticket(db.Model):
    __tablename__ = "tickets"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    tour_id = db.Column(db.Integer, db.ForeignKey("tours.id"), nullable=False, index=True)
    seats_count = db.Column(db.Integer, nullable=False, default=1)
    unit_price_snapshot = db.Column(db.Numeric(10, 2), nullable=False)
    total_price = db.Column(db.Numeric(10, 2), nullable=False)
    signature_valid = db.Column(db.Boolean, default=True, nullable=False)
    status = db.Column(db.String(20), default="PAID", nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)


class SecurityLog(db.Model):
    __tablename__ = "security_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    event_type = db.Column(db.String(50), nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    details = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
