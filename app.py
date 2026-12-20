import json
from decimal import Decimal, InvalidOperation
from functools import wraps

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, url_for
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, current_user, login_required, login_user, logout_user
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from wtforms import IntegerField, PasswordField, StringField
from wtforms.validators import DataRequired, Email, Length, NumberRange

from config import Config
from crypto_utils import FieldCipher, compute_price_hmac, verify_price_hmac
from models import Guide, SecurityLog, Ticket, Tour, User, db

app = Flask(__name__)
app.config.from_object(Config)

db.init_app(app)
bcrypt = Bcrypt(app)
csrf = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
cipher = FieldCipher(app.config["FERNET_KEY"])


@login_manager.user_loader
def load_user(user_id: str):
    uid = int(user_id)
    if hasattr(db.session, "get"):
        return db.session.get(User, uid)
    return db.session.query(User).get(uid)


def log_security_event(event_type: str, details: dict, user_id: int | None = None):
    entry = SecurityLog(
        user_id=user_id if user_id is not None else (current_user.id if current_user.is_authenticated else None),
        event_type=event_type,
        ip_address=request.remote_addr if request else None,
        user_agent=(request.headers.get("User-Agent", "")[:250] if request else None),
        details=json.dumps(details, ensure_ascii=False),
    )
    db.session.add(entry)
    db.session.commit()


def roles_required(*roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            if current_user.role not in roles:
                log_security_event(
                    "RBAC_DENIED",
                    {"path": request.path, "role": current_user.role, "required": list(roles)},
                )
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email()])
    password = PasswordField("Пароль", validators=[DataRequired()])


class RegisterForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email()])
    password = PasswordField("Пароль", validators=[DataRequired(), Length(min=8, max=128)])
    full_name = StringField("ФИО", validators=[DataRequired(), Length(min=2, max=150)])
    phone = StringField("Телефон", validators=[DataRequired(), Length(min=5, max=32)])
    passport = StringField("Паспорт / документ", validators=[DataRequired(), Length(min=4, max=32)])


class BuyTicketForm(FlaskForm):
    seats_count = IntegerField("Билетов в мини-группе", validators=[DataRequired(), NumberRange(min=1, max=10)])
    client_price = StringField("Цена (проверяется сервером)")


@app.route("/")
def catalog():
    tours = Tour.query.order_by(Tour.tour_date.asc()).limit(100).all()
    guides = Guide.query.filter_by(is_active=True).all()
    return render_template("catalog.html", tours=tours, guides=guides)


@app.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        if User.query.filter_by(email=email).first():
            flash("Пользователь с таким email уже существует.", "danger")
            return render_template("register.html", form=form)

        pw_hash = bcrypt.generate_password_hash(form.password.data).decode("utf-8")
        user = User(email=email, password_hash=pw_hash, role="client")
        user.set_pii(cipher, form.full_name.data.strip(), form.phone.data.strip(), form.passport.data.strip())
        db.session.add(user)
        db.session.commit()

        log_security_event("USER_REGISTER", {"email": email}, user_id=user.id)
        login_user(user)
        flash("Регистрация выполнена, ПДн зашифрованы.", "success")
        return redirect(url_for("dashboard"))
    return render_template("register.html", form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()
        if user and bcrypt.check_password_hash(user.password_hash, form.password.data):
            login_user(user)
            log_security_event("LOGIN_SUCCESS", {"email": email}, user_id=user.id)
            return redirect(url_for("dashboard"))
        log_security_event("LOGIN_FAIL", {"email": email})
        flash("Неверный email или пароль.", "danger")
    return render_template("login.html", form=form)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    uid = current_user.id
    logout_user()
    log_security_event("LOGOUT", {}, user_id=uid)
    return redirect(url_for("catalog"))


@app.route("/tour/<int:tour_id>/buy", methods=["GET", "POST"])
@roles_required("client", "admin")
def buy_ticket(tour_id: int):
    tour = db.session.get(Tour, tour_id)
    if not tour:
        abort(404)

    form = BuyTicketForm()
    if form.validate_on_submit():
        seats = form.seats_count.data
        base_str = f"{Decimal(tour.base_price):.2f}"
        hmac_ok = verify_price_hmac(app.config["PRICE_HMAC_SECRET"], tour.id, base_str, tour.price_hmac)

        expected_total = (Decimal(tour.base_price) * Decimal(seats)).quantize(Decimal("0.01"))
        client_price_raw = (form.client_price.data or "").strip()
        tampered = False

        if client_price_raw:
            try:
                client_total = Decimal(client_price_raw).quantize(Decimal("0.01"))
                if client_total != expected_total:
                    tampered = True
                    log_security_event(
                        "PRICE_TAMPER",
                        {
                            "tour_id": tour.id,
                            "seats_count": seats,
                            "client_price": str(client_total),
                            "expected_total": str(expected_total),
                        },
                    )
            except InvalidOperation:
                tampered = True

        if not hmac_ok:
            log_security_event("CATALOG_HMAC_MISMATCH", {"tour_id": tour.id})
            abort(400)

        if tour.seats_left < seats:
            flash("Недостаточно свободных мест в мини-группе.", "danger")
            return render_template("checkout.html", tour=tour, form=form)

        tour.seats_left -= seats
        ticket = Ticket(
            user_id=current_user.id,
            tour_id=tour.id,
            seats_count=seats,
            unit_price_snapshot=tour.base_price,
            total_price=expected_total,
            signature_valid=not tampered,
            status="PAID",
        )
        db.session.add(ticket)
        db.session.commit()

        if tampered:
            flash(
                f"Обнаружена попытка подмены цены! Итоговая сумма пересчитана сервером: {expected_total} руб.",
                "warning",
            )
        else:
            flash(f"Билеты оформлены. Сумма: {expected_total} руб.", "success")
        return redirect(url_for("dashboard"))

    return render_template("checkout.html", tour=tour, form=form)


@app.route("/dashboard")
@login_required
def dashboard():
    if current_user.role == "admin":
        tickets = Ticket.query.order_by(Ticket.created_at.desc()).limit(100).all()
    else:
        tickets = Ticket.query.filter_by(user_id=current_user.id).order_by(Ticket.created_at.desc()).all()

    pii = current_user.get_pii(cipher)
    return render_template("dashboard.html", tickets=tickets, pii=pii)


@app.route("/tickets/<int:ticket_id>")
@login_required
def ticket_detail(ticket_id: int):
    ticket = db.session.get(Ticket, ticket_id)
    if not ticket:
        abort(404)
    if current_user.role not in ("admin", "staff") and ticket.user_id != current_user.id:
        log_security_event("IDOR_ATTEMPT", {"ticket_id": ticket_id, "owner_id": ticket.user_id})
        abort(403)
    return jsonify(
        {
            "id": ticket.id,
            "tour_id": ticket.tour_id,
            "seats_count": ticket.seats_count,
            "total_price": str(ticket.total_price),
            "status": ticket.status,
            "signature_valid": ticket.signature_valid,
        }
    )


@app.route("/admin")
@roles_required("admin")
def admin_panel():
    logs = SecurityLog.query.order_by(SecurityLog.created_at.desc()).limit(200).all()
    users = User.query.order_by(User.id.asc()).limit(50).all()
    users_pii = {u.id: u.get_pii(cipher) for u in users}
    log_security_event("PII_DECRYPT", {"admin_id": current_user.id, "users_count": len(users)})
    return render_template("admin.html", logs=logs, users=users, users_pii=users_pii)


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(host="127.0.0.1", port=5000, debug=False)
