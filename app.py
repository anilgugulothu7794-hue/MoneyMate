import os, sqlite3, csv, io, hashlib, secrets
from datetime import date, datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, Response, g, abort
from werkzeug.security import generate_password_hash, check_password_hash
from ml_engine import predict_next_month, detect_unusual_expenses, spending_insights

app = Flask(__name__)
_secret_key = os.environ.get("SECRET_KEY", "").strip()
if len(_secret_key) < 32 or _secret_key.lower() in {"change-this-secret-key", "secret", "development", "your-secret-key"}:
    raise RuntimeError("SECRET_KEY must be set to a unique random value of at least 32 characters before starting MoneyMate.")
app.secret_key = _secret_key
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
DB_PATH = os.environ.get("DB_PATH", "finance.db")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('income','expense')),
            amount REAL NOT NULL CHECK(amount > 0),
            category TEXT NOT NULL,
            description TEXT DEFAULT '',
            txn_date TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS budgets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            category TEXT NOT NULL,
            month TEXT NOT NULL,
            amount REAL NOT NULL CHECK(amount > 0),
            UNIQUE(user_id, category, month),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)
        cols = {r["name"] for r in db.execute("PRAGMA table_info(transactions)").fetchall()}
        if "payment_method" not in cols:
            db.execute("ALTER TABLE transactions ADD COLUMN payment_method TEXT DEFAULT 'UPI'")
        if "notes" not in cols:
            db.execute("ALTER TABLE transactions ADD COLUMN notes TEXT DEFAULT ''")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS savings_goals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            target_amount REAL NOT NULL CHECK(target_amount > 0),
            current_amount REAL NOT NULL DEFAULT 0 CHECK(current_amount >= 0),
            target_date TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS goal_contributions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            goal_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            amount REAL NOT NULL CHECK(amount > 0),
            note TEXT DEFAULT '',
            contributed_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(goal_id) REFERENCES savings_goals(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS bills (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            amount REAL NOT NULL CHECK(amount > 0),
            due_date TEXT NOT NULL,
            frequency TEXT NOT NULL DEFAULT 'monthly',
            status TEXT NOT NULL DEFAULT 'unpaid' CHECK(status IN ('paid','unpaid')),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            level TEXT DEFAULT 'info',
            is_read INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS receipts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            merchant TEXT DEFAULT '',
            txn_date TEXT DEFAULT '',
            amount REAL DEFAULT 0,
            category TEXT DEFAULT 'Other',
            raw_text TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS mobile_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            device_name TEXT DEFAULT 'Android Device',
            last_sync_at TEXT DEFAULT CURRENT_TIMESTAMP,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS pending_mobile_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            fingerprint TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('income','expense')),
            amount REAL NOT NULL CHECK(amount > 0),
            source_app TEXT NOT NULL DEFAULT 'UPI',
            merchant TEXT DEFAULT '',
            category TEXT NOT NULL DEFAULT 'Other',
            txn_date TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','confirmed','rejected','failed')),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, fingerprint),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)
        db.executescript("""
        CREATE TABLE IF NOT EXISTS savings_goals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            target_amount REAL NOT NULL CHECK(target_amount > 0),
            current_amount REAL NOT NULL DEFAULT 0 CHECK(current_amount >= 0),
            target_date TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS goal_contributions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            goal_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            amount REAL NOT NULL CHECK(amount > 0),
            note TEXT DEFAULT '',
            contributed_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(goal_id) REFERENCES savings_goals(id) ON DELETE CASCADE,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """)

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token

@app.before_request
def protect_browser_mutations():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    # Mobile endpoints authenticate with bearer tokens and are not browser-session requests.
    if request.path.startswith("/api/mobile/"):
        return
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("_csrf_token", "")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        abort(400, description="The form security token is missing or invalid. Reload the page and try again.")

@app.context_processor
def inject_user():
    return {"current_user": session.get("user_name"), "csrf_token": csrf_token()}

@app.route("/")
def index():
    return redirect(url_for("dashboard") if session.get("user_id") else url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if not name or not email or len(password) < 8:
            flash("Enter your name, a valid email, and a password of at least 8 characters.", "error")
            return render_template("register.html")
        try:
            with get_db() as db:
                cur = db.execute("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)",
                                 (name, email, generate_password_hash(password)))
                session["user_id"], session["user_name"] = cur.lastrowid, name
            flash("Account created. Welcome!", "success")
            return redirect(url_for("dashboard"))
        except sqlite3.IntegrityError:
            flash("That email is already registered.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with get_db() as db:
            user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"], session["user_name"] = user["id"], user["name"]
            return redirect(url_for("dashboard"))
        flash("Incorrect email or password.", "error")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    uid = session["user_id"]
    today = date.today()
    period = request.args.get("period", "month")
    selected_day = request.args.get("day", today.strftime("%Y-%m-%d"))
    selected_month = request.args.get("month", today.strftime("%Y-%m"))
    selected_year = request.args.get("year", today.strftime("%Y"))

    if period == "day":
        date_filter = "txn_date=?"
        filter_params = (uid, selected_day)
        period_label = selected_day
        budget_month = selected_day[:7]
    elif period == "week":
        week_start = (today - timedelta(days=6)).strftime("%Y-%m-%d")
        week_end = today.strftime("%Y-%m-%d")
        date_filter = "txn_date BETWEEN ? AND ?"
        filter_params = (uid, week_start, week_end)
        period_label = f"{week_start} to {week_end}"
        budget_month = today.strftime("%Y-%m")
    elif period == "year":
        date_filter = "substr(txn_date,1,4)=?"
        filter_params = (uid, selected_year)
        period_label = selected_year
        budget_month = today.strftime("%Y-%m")
    else:
        period = "month"
        date_filter = "substr(txn_date,1,7)=?"
        filter_params = (uid, selected_month)
        period_label = selected_month
        budget_month = selected_month

    with get_db() as db:
        totals = db.execute(f"""
          SELECT
          COALESCE(SUM(CASE WHEN kind='income' THEN amount END),0) income,
          COALESCE(SUM(CASE WHEN kind='expense' THEN amount END),0) expenses
          FROM transactions WHERE user_id=? AND {date_filter}
        """, filter_params).fetchone()
        recent = db.execute(
            "SELECT * FROM transactions WHERE user_id=? ORDER BY txn_date DESC,id DESC LIMIT 8",
            (uid,),
        ).fetchall()
        categories = db.execute(f"""
          SELECT category, SUM(amount) total FROM transactions
          WHERE user_id=? AND kind='expense' AND {date_filter}
          GROUP BY category ORDER BY total DESC
        """, filter_params).fetchall()
        budgets = db.execute("""
            SELECT
                b.*,
                COALESCE(SUM(t.amount), 0) AS spent
            FROM budgets b
            LEFT JOIN transactions t
                ON t.user_id = b.user_id
                AND t.category = b.category
                AND t.kind = 'expense'
                AND substr(t.txn_date, 1, 7) = b.month
            WHERE b.user_id = ?
            AND b.month = ?
            GROUP BY b.id
        """, (uid, budget_month)).fetchall()

    income, expenses = float(totals["income"]), float(totals["expenses"])
    balance = income - expenses
    savings = max(balance, 0.0)
    savings_rate = round((balance / income * 100), 1) if income > 0 else 0.0

    # Transparent Financial Health Score (0-100): 60 pts savings rate + 40 pts budget adherence
    if income == 0 and expenses == 0:
        health_score = 0
        health_breakdown = "No transactions in this period yet"
    else:
        rate_score = int(round(max(0, min(60, (savings_rate / 30.0) * 60)))) if income > 0 else 0
        if budgets:
            within = sum(1 for b in budgets if b["spent"] <= b["amount"])
            budget_score = int(round((within / len(budgets)) * 40))
        else:
            budget_score = 30 if balance >= 0 else 10
        health_score = min(100, rate_score + budget_score)
        health_breakdown = f"Savings {rate_score}/60 + Budgets {budget_score}/40"

    with get_db() as db:
        trend_rows = list(reversed(db.execute("""
          SELECT substr(txn_date,1,7) month,
          SUM(CASE WHEN kind='income' THEN amount ELSE 0 END) income,
          SUM(CASE WHEN kind='expense' THEN amount ELSE 0 END) expenses
          FROM transactions WHERE user_id=?
          GROUP BY substr(txn_date,1,7) ORDER BY month DESC LIMIT 6
        """, (uid,)).fetchall()))
        overview12 = list(reversed(db.execute("""
          SELECT substr(txn_date,1,7) month,
          SUM(CASE WHEN kind='income' THEN amount ELSE 0 END) income,
          SUM(CASE WHEN kind='expense' THEN amount ELSE 0 END) expenses
          FROM transactions WHERE user_id=?
          GROUP BY substr(txn_date,1,7) ORDER BY month DESC LIMIT 12
        """, (uid,)).fetchall()))
        mobile_devices = db.execute(
            "SELECT COUNT(*) FROM mobile_tokens WHERE user_id=?", (uid,)
        ).fetchone()[0]
        upi_counts = db.execute("""
          SELECT
            COUNT(*) AS detected,
            COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END), 0) AS pending,
            COALESCE(SUM(CASE WHEN status='confirmed' THEN 1 ELSE 0 END), 0) AS confirmed
          FROM pending_mobile_transactions WHERE user_id=?
        """, (uid,)).fetchone()
        recent_detected = db.execute(
            "SELECT * FROM pending_mobile_transactions WHERE user_id=? ORDER BY id DESC LIMIT 6",
            (uid,),
        ).fetchall()

    upi_stats = {
        "connected": mobile_devices > 0,
        "device_count": mobile_devices,
        "detected": upi_counts["detected"],
        "pending": upi_counts["pending"],
        "confirmed": upi_counts["confirmed"],
        "recent": recent_detected,
    }

    chart_payload = {
        "labels": [c["category"] for c in categories],
        "values": [float(c["total"]) for c in categories],
        "trend": {
            "labels": [r["month"] for r in trend_rows],
            "income": [float(r["income"]) for r in trend_rows],
            "expenses": [float(r["expenses"]) for r in trend_rows],
        },
        "overview12": {
            "labels": [r["month"] for r in overview12],
            "income": [float(r["income"]) for r in overview12],
            "expenses": [float(r["expenses"]) for r in overview12],
        },
    }

    return render_template(
        "dashboard.html",
        income=income,
        expenses=expenses,
        balance=balance,
        savings=savings,
        savings_rate=savings_rate,
        health_score=health_score,
        health_breakdown=health_breakdown,
        recent=recent,
        categories=categories,
        budgets=budgets,
        day=selected_day,
        month=selected_month,
        year=selected_year,
        period=period,
        period_label=period_label,
        chart_payload=chart_payload,
        upi_stats=upi_stats,
    )

PAYMENT_METHODS = ["Cash", "UPI", "Credit card", "Debit card", "Bank transfer"]

def _build_txn_query(uid, args):
    where = ["user_id=?"]
    params = [uid]
    q = args.get("q", "").strip()
    kind = args.get("kind_filter", "").strip()
    category = args.get("category", "").strip()
    payment_method = args.get("payment_method", "").strip()
    start_date = args.get("start_date", "").strip()
    end_date = args.get("end_date", "").strip()

    if q:
        where.append("(category LIKE ? OR description LIKE ? OR notes LIKE ?)")
        like = f"%{q}%"
        params.extend([like, like, like])
    if kind in ("income", "expense"):
        where.append("kind=?")
        params.append(kind)
    if category:
        where.append("category=?")
        params.append(category)
    if payment_method:
        where.append("payment_method=?")
        params.append(payment_method)
    if start_date:
        where.append("txn_date >= ?")
        params.append(start_date)
    if end_date:
        where.append("txn_date <= ?")
        params.append(end_date)

    sort_map = {
        "date_desc": "txn_date DESC, id DESC",
        "date_asc": "txn_date ASC, id ASC",
        "amount_desc": "amount DESC, txn_date DESC",
        "amount_asc": "amount ASC, txn_date DESC",
    }
    order_by = sort_map.get(args.get("sort", "date_desc"), "txn_date DESC, id DESC")
    return " AND ".join(where), params, order_by

@app.route("/transactions")
@login_required
def transactions():
    uid = session["user_id"]
    where_sql, params, order_by = _build_txn_query(uid, request.args)
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 10
    offset = (page - 1) * per_page

    with get_db() as db:
        total_count = db.execute(f"SELECT COUNT(*) FROM transactions WHERE {where_sql}", params).fetchone()[0]
        rows = db.execute(
            f"SELECT * FROM transactions WHERE {where_sql} ORDER BY {order_by} LIMIT ? OFFSET ?",
            params + [per_page, offset],
        ).fetchall()
        user_categories = [
            r["category"]
            for r in db.execute(
                "SELECT DISTINCT category FROM transactions WHERE user_id=? ORDER BY category", (uid,)
            ).fetchall()
        ]

    total_pages = max(1, (total_count + per_page - 1) // per_page)
    default_kind = request.args.get("kind", "expense")
    if default_kind not in ("income", "expense"):
        default_kind = "expense"

    return render_template(
        "transactions.html",
        transactions=rows,
        today=date.today().isoformat(),
        payment_methods=PAYMENT_METHODS,
        user_categories=user_categories,
        default_kind=default_kind,
        page=page,
        total_pages=total_pages,
        total_count=total_count,
    )

@app.route("/transactions/export/csv")
@login_required
def export_transactions_csv():
    uid = session["user_id"]
    where_sql, params, order_by = _build_txn_query(uid, request.args)
    with get_db() as db:
        rows = db.execute(f"SELECT * FROM transactions WHERE {where_sql} ORDER BY {order_by}", params).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Date", "Type", "Category", "Payment Method", "Amount", "Description", "Notes"])
    for r in rows:
        writer.writerow([
            r["txn_date"], r["kind"], r["category"],
            r["payment_method"] or "UPI", f"{r['amount']:.2f}",
            r["description"] or "", r["notes"] or ""
        ])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=moneymate_transactions.csv"},
    )

@app.route("/transactions/add", methods=["POST"])
@login_required
def add_transaction():
    kind = request.form.get("kind")
    category = request.form.get("category", "").strip()
    description = request.form.get("description", "").strip()
    notes = request.form.get("notes", "").strip()
    payment_method = request.form.get("payment_method", "UPI").strip() or "UPI"
    txn_date = request.form.get("txn_date")
    try:
        amount = float(request.form.get("amount", "0"))
        datetime.strptime(txn_date, "%Y-%m-%d")
        if kind not in ("income", "expense") or amount <= 0 or not category:
            raise ValueError()
    except (ValueError, TypeError):
        flash("Please enter valid transaction details. Amount must be positive.", "error")
        return redirect(url_for("transactions"))
    with get_db() as db:
        db.execute(
            "INSERT INTO transactions(user_id,kind,amount,category,description,txn_date,payment_method,notes) VALUES(?,?,?,?,?,?,?,?)",
            (session["user_id"], kind, amount, category, description, txn_date, payment_method, notes),
        )
    flash("Transaction added.", "success")
    return redirect(url_for("transactions"))

@app.route("/transactions/<int:txn_id>/delete", methods=["POST"])
@login_required
def delete_transaction(txn_id):
    with get_db() as db:
        db.execute("DELETE FROM transactions WHERE id=? AND user_id=?", (txn_id, session["user_id"]))
    flash("Transaction deleted.", "success")
    return redirect(url_for("transactions"))

@app.route("/transactions/<int:txn_id>/edit", methods=["POST"])
@login_required
def edit_transaction(txn_id):
    try:
        amount = float(request.form["amount"])
        if amount <= 0:
            raise ValueError()
        with get_db() as db:
            db.execute(
                """UPDATE transactions SET kind=?,amount=?,category=?,description=?,txn_date=?,payment_method=?,notes=?
                   WHERE id=? AND user_id=?""",
                (
                    request.form["kind"],
                    amount,
                    request.form["category"].strip(),
                    request.form.get("description", "").strip(),
                    request.form["txn_date"],
                    request.form.get("payment_method", "UPI").strip() or "UPI",
                    request.form.get("notes", "").strip(),
                    txn_id,
                    session["user_id"],
                ),
            )
        flash("Transaction updated.", "success")
    except (ValueError, KeyError):
        flash("Invalid transaction details.", "error")
    return redirect(url_for("transactions"))

@app.route("/budgets", methods=["GET", "POST"])
@login_required
def budgets():
    uid = session["user_id"]
    if request.method == "POST":
        category = request.form.get("category", "").strip()
        month = request.form.get("month", date.today().strftime("%Y-%m"))
        try:
            amount = float(request.form.get("amount", "0"))
            datetime.strptime(month, "%Y-%m")
            if not category or amount <= 0:
                raise ValueError()
            with get_db() as db:
                db.execute(
                    """INSERT INTO budgets(user_id,category,month,amount) VALUES(?,?,?,?)
                       ON CONFLICT(user_id,category,month) DO UPDATE SET amount=excluded.amount""",
                    (uid, category, month, amount),
                )
            flash("Budget saved.", "success")
        except ValueError:
            flash("Enter a valid category, month and positive amount.", "error")
        return redirect(url_for("budgets"))

    month = request.args.get("month", date.today().strftime("%Y-%m"))
    y, m = map(int, month.split("-"))
    prev_month = f"{y - 1}-12" if m == 1 else f"{y}-{m - 1:02d}"

    with get_db() as db:
        rows = db.execute("""
          SELECT b.*, COALESCE(SUM(t.amount),0) spent
          FROM budgets b LEFT JOIN transactions t
          ON t.user_id=b.user_id AND t.category=b.category AND t.kind='expense'
          AND substr(t.txn_date,1,7)=b.month
          WHERE b.user_id=? AND b.month=?
          GROUP BY b.id ORDER BY b.category
        """, (uid, month)).fetchall()

        prev_rows = {
            r["category"]: r["spent"]
            for r in db.execute("""
              SELECT category, COALESCE(SUM(amount),0) spent
              FROM transactions WHERE user_id=? AND kind='expense' AND substr(txn_date,1,7)=?
              GROUP BY category
            """, (uid, prev_month)).fetchall()
        }

        rec_rows = db.execute("""
          SELECT category, ROUND(AVG(monthly_total), 0) AS avg_spend
          FROM (
            SELECT category, substr(txn_date,1,7) m, SUM(amount) monthly_total
            FROM transactions WHERE user_id=? AND kind='expense'
            GROUP BY category, substr(txn_date,1,7)
          ) GROUP BY category ORDER BY avg_spend DESC LIMIT 5
        """, (uid,)).fetchall()

    return render_template(
        "budgets.html",
        budgets=rows,
        month=month,
        prev_month=prev_month,
        prev_rows=prev_rows,
        recommendations=rec_rows,
    )

@app.route("/insights")
@login_required
def insights():
    with get_db() as db:
        rows = db.execute("SELECT kind,amount,category,txn_date FROM transactions WHERE user_id=? ORDER BY txn_date",
                          (session["user_id"],)).fetchall()
    data = [dict(r) for r in rows]
    return render_template("insights.html",
        prediction=predict_next_month(data),
        unusual=detect_unusual_expenses(data),
        messages=spending_insights(data))

@app.route("/api/chart-data")
@login_required
def chart_data():
    uid = session["user_id"]
    today = date.today()
    period = request.args.get("period", "month")
    selected_day = request.args.get("day", today.strftime("%Y-%m-%d"))
    selected_month = request.args.get("month", today.strftime("%Y-%m"))
    selected_year = request.args.get("year", today.strftime("%Y"))

    if period == "day":
        date_filter = "txn_date=?"
        filter_params = (uid, selected_day)
    elif period == "week":
        week_start = (today - timedelta(days=6)).strftime("%Y-%m-%d")
        week_end = today.strftime("%Y-%m-%d")
        date_filter = "txn_date BETWEEN ? AND ?"
        filter_params = (uid, week_start, week_end)
    elif period == "year":
        date_filter = "substr(txn_date,1,4)=?"
        filter_params = (uid, selected_year)
    else:
        date_filter = "substr(txn_date,1,7)=?"
        filter_params = (uid, selected_month)

    with get_db() as db:
        rows = db.execute(f"""
          SELECT category, SUM(amount) amount FROM transactions
          WHERE user_id=? AND kind='expense' AND {date_filter}
          GROUP BY category ORDER BY amount DESC
        """, filter_params).fetchall()

        trend_rows = list(reversed(db.execute("""
          SELECT substr(txn_date,1,7) month,
          SUM(CASE WHEN kind='income' THEN amount ELSE 0 END) income,
          SUM(CASE WHEN kind='expense' THEN amount ELSE 0 END) expenses
          FROM transactions WHERE user_id=?
          GROUP BY substr(txn_date,1,7) ORDER BY month DESC LIMIT 6
        """, (uid,)).fetchall()))

        overview12 = list(reversed(db.execute("""
          SELECT substr(txn_date,1,7) month,
          SUM(CASE WHEN kind='income' THEN amount ELSE 0 END) income,
          SUM(CASE WHEN kind='expense' THEN amount ELSE 0 END) expenses
          FROM transactions WHERE user_id=?
          GROUP BY substr(txn_date,1,7) ORDER BY month DESC LIMIT 12
        """, (uid,)).fetchall()))
        mobile_devices = db.execute(
            "SELECT COUNT(*) FROM mobile_tokens WHERE user_id=?", (uid,)
        ).fetchone()[0]
        upi_counts = db.execute("""
          SELECT
            COUNT(*) AS detected,
            COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END), 0) AS pending,
            COALESCE(SUM(CASE WHEN status='confirmed' THEN 1 ELSE 0 END), 0) AS confirmed
          FROM pending_mobile_transactions WHERE user_id=?
        """, (uid,)).fetchone()
        recent_detected = db.execute(
            "SELECT * FROM pending_mobile_transactions WHERE user_id=? ORDER BY id DESC LIMIT 6",
            (uid,),
        ).fetchall()

    upi_stats = {
        "connected": mobile_devices > 0,
        "device_count": mobile_devices,
        "detected": upi_counts["detected"],
        "pending": upi_counts["pending"],
        "confirmed": upi_counts["confirmed"],
        "recent": recent_detected,
    }

    return jsonify({
        "labels": [r["category"] for r in rows],
        "values": [float(r["amount"]) for r in rows],
        "trend": {
            "labels": [r["month"] for r in trend_rows],
            "income": [float(r["income"]) for r in trend_rows],
            "expenses": [float(r["expenses"]) for r in trend_rows],
        },
        "overview12": {
            "labels": [r["month"] for r in overview12],
            "income": [float(r["income"]) for r in overview12],
            "expenses": [float(r["expenses"]) for r in overview12],
        },
    })

@app.route("/goals", methods=["GET", "POST"])
@login_required
def goals():
    uid = session["user_id"]
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        target_date = request.form.get("target_date", "").strip()
        try:
            target_amount = float(request.form.get("target_amount", "0"))
            current_amount = float(request.form.get("current_amount", "0") or 0)
            if not name or target_amount <= 0 or current_amount < 0:
                raise ValueError()
            with get_db() as db:
                db.execute(
                    "INSERT INTO savings_goals(user_id,name,target_amount,current_amount,target_date) VALUES(?,?,?,?,?)",
                    (uid, name, target_amount, current_amount, target_date),
                )
            flash("Savings goal created.", "success")
        except ValueError:
            flash("Enter a valid goal name and positive target amount.", "error")
        return redirect(url_for("goals"))

    with get_db() as db:
        all_goals = db.execute(
            "SELECT * FROM savings_goals WHERE user_id=? ORDER BY created_at DESC", (uid,)
        ).fetchall()
    active_goals = [g for g in all_goals if g["current_amount"] < g["target_amount"]]
    completed_goals = [g for g in all_goals if g["current_amount"] >= g["target_amount"]]
    return render_template("goals.html", active_goals=active_goals, completed_goals=completed_goals, all_goals=all_goals)

@app.route("/goals/<int:goal_id>/contribute", methods=["POST"])
@login_required
def contribute_goal(goal_id):
    uid = session["user_id"]
    note = request.form.get("note", "").strip()
    try:
        amount = float(request.form.get("amount", "0"))
        if amount <= 0:
            raise ValueError()
        with get_db() as db:
            db.execute(
                "INSERT INTO goal_contributions(goal_id,user_id,amount,note) VALUES(?,?,?,?)",
                (goal_id, uid, amount, note),
            )
            db.execute(
                "UPDATE savings_goals SET current_amount = current_amount + ? WHERE id=? AND user_id=?",
                (amount, goal_id, uid),
            )
        flash("Contribution added to goal!", "success")
    except ValueError:
        flash("Enter a valid positive contribution amount.", "error")
    return redirect(url_for("goals"))

@app.route("/goals/<int:goal_id>/delete", methods=["POST"])
@login_required
def delete_goal(goal_id):
    with get_db() as db:
        db.execute("DELETE FROM savings_goals WHERE id=? AND user_id=?", (goal_id, session["user_id"]))
    flash("Savings goal deleted.", "success")
    return redirect(url_for("goals"))

@app.route("/api/ai-assistant", methods=["POST"])
@login_required
def ai_assistant():
    uid = session["user_id"]
    question = (request.get_json(silent=True) or {}).get("question", "").strip().lower()
    if not question:
        return jsonify({"answer": "Please ask a question about your finances."})

    today = date.today()
    cur_month = today.strftime("%Y-%m")
    y, m = today.year, today.month
    prev_month = f"{y - 1}-12" if m == 1 else f"{y}-{m - 1:02d}"

    with get_db() as db:
        cur_totals = db.execute("""
            SELECT
              COALESCE(SUM(CASE WHEN kind='income' THEN amount END),0) income,
              COALESCE(SUM(CASE WHEN kind='expense' THEN amount END),0) expenses
            FROM transactions WHERE user_id=? AND substr(txn_date,1,7)=?
        """, (uid, cur_month)).fetchone()
        prev_totals = db.execute("""
            SELECT
              COALESCE(SUM(CASE WHEN kind='income' THEN amount END),0) income,
              COALESCE(SUM(CASE WHEN kind='expense' THEN amount END),0) expenses
            FROM transactions WHERE user_id=? AND substr(txn_date,1,7)=?
        """, (uid, prev_month)).fetchone()
        top_cat = db.execute("""
            SELECT category, SUM(amount) total FROM transactions
            WHERE user_id=? AND kind='expense' AND substr(txn_date,1,7)=?
            GROUP BY category ORDER BY total DESC LIMIT 1
        """, (uid, cur_month)).fetchone()
        biggest = db.execute("""
            SELECT category, amount, txn_date, description FROM transactions
            WHERE user_id=? AND kind='expense'
            ORDER BY amount DESC LIMIT 3
        """, (uid,)).fetchall()

    inc = float(cur_totals["income"])
    exp = float(cur_totals["expenses"])
    prev_exp = float(prev_totals["expenses"])

    if "spend" in question or "spent" in question:
        ans = f"In {cur_month}, you have spent ₹{exp:,.2f} across all categories."
    elif "category" in question or "most" in question:
        if top_cat:
            ans = f"Your highest spending category in {cur_month} is {top_cat['category']} at ₹{top_cat['total']:,.2f}."
        else:
            ans = f"No expenses recorded for {cur_month} yet."
    elif "save" in question or "saving" in question:
        net = inc - exp
        if inc > 0:
            rate = (net / inc) * 100
            ans = f"In {cur_month}, your income is ₹{inc:,.2f} and expenses are ₹{exp:,.2f}, leaving ₹{net:,.2f} ({rate:.1f}% savings rate)."
        else:
            ans = f"You have ₹{exp:,.2f} in expenses and ₹0.00 in recorded income for {cur_month}."
    elif "compare" in question or "last month" in question:
        diff = exp - prev_exp
        direction = "more" if diff > 0 else "less"
        ans = f"You spent ₹{exp:,.2f} in {cur_month} compared to ₹{prev_exp:,.2f} in {prev_month} (₹{abs(diff):,.2f} {direction})."
    elif "biggest" in question or "largest" in question or "top" in question:
        if biggest:
            items = ", ".join(f"{b['category']} (₹{b['amount']:,.2f} on {b['txn_date']})" for b in biggest)
            ans = f"Your largest recorded expenses are: {items}."
        else:
            ans = "No expenses recorded yet."
    else:
        ans = (
            f"Summary for {cur_month}: Income ₹{inc:,.2f}, Expenses ₹{exp:,.2f}, "
            f"Net ₹{(inc - exp):,.2f}. Ask me about your spending, top category, savings, "
            f"month-over-month comparison, or biggest expenses!"
        )
    return jsonify({"answer": ans})

# --- Phase 5: Bills & Financial Calendar ---
@app.route("/bills", methods=["GET", "POST"])
@login_required
def bills():
    uid = session["user_id"]
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", "Bills").strip() or "Bills"
        due_date = request.form.get("due_date", "").strip()
        frequency = request.form.get("frequency", "monthly").strip()
        try:
            amount = float(request.form.get("amount", "0"))
            datetime.strptime(due_date, "%Y-%m-%d")
            if not title or amount <= 0:
                raise ValueError()
            with get_db() as db:
                db.execute(
                    "INSERT INTO bills(user_id,title,category,amount,due_date,frequency) VALUES(?,?,?,?,?,?)",
                    (uid, title, category, amount, due_date, frequency),
                )
            flash("Bill/subscription added.", "success")
        except ValueError:
            flash("Enter a valid title, due date, and positive amount.", "error")
        return redirect(url_for("bills"))

    with get_db() as db:
        all_bills = db.execute(
            "SELECT * FROM bills WHERE user_id=? ORDER BY status DESC, due_date ASC", (uid,)
        ).fetchall()
    return render_template("bills.html", bills=all_bills, today=date.today().isoformat())

@app.route("/bills/<int:bill_id>/toggle", methods=["POST"])
@login_required
def toggle_bill(bill_id):
    with get_db() as db:
        row = db.execute("SELECT status FROM bills WHERE id=? AND user_id=?", (bill_id, session["user_id"])).fetchone()
        if row:
            new_status = "paid" if row["status"] == "unpaid" else "unpaid"
            db.execute("UPDATE bills SET status=? WHERE id=? AND user_id=?", (new_status, bill_id, session["user_id"]))
    return redirect(url_for("bills"))

@app.route("/bills/<int:bill_id>/delete", methods=["POST"])
@login_required
def delete_bill(bill_id):
    with get_db() as db:
        db.execute("DELETE FROM bills WHERE id=? AND user_id=?", (bill_id, session["user_id"]))
    flash("Bill removed.", "success")
    return redirect(url_for("bills"))

@app.route("/calendar")
@login_required
def calendar_view():
    uid = session["user_id"]
    month = request.args.get("month", date.today().strftime("%Y-%m"))
    with get_db() as db:
        txns = db.execute(
            "SELECT * FROM transactions WHERE user_id=? AND substr(txn_date,1,7)=? ORDER BY txn_date ASC",
            (uid, month),
        ).fetchall()
        due_bills = db.execute(
            "SELECT * FROM bills WHERE user_id=? AND substr(due_date,1,7)=? ORDER BY due_date ASC",
            (uid, month),
        ).fetchall()
    return render_template("calendar.html", month=month, txns=txns, bills=due_bills)

# --- Phase 6: Receipt Scanner ---
@app.route("/receipts", methods=["GET", "POST"])
@login_required
def receipts():
    uid = session["user_id"]
    extracted = None
    if request.method == "POST":
        raw_text = request.form.get("raw_text", "").strip()
        file = request.files.get("receipt_file")
        if file and file.filename:
            content = file.read()
            try:
                raw_text = content.decode("utf-8", errors="ignore")
            except Exception:
                raw_text = file.filename
        import re
        amt_match = re.search(r"(?:total|amount|rs\.?|₹)\s*[:\-]?\s*([0-9]+(?:\.[0-9]{1,2})?)", raw_text, re.I)
        date_match = re.search(r"(\d{4}-\d{2}-\d{2})", raw_text)
        amount = float(amt_match.group(1)) if amt_match else 0.0
        txn_date = date_match.group(1) if date_match else date.today().isoformat()
        lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
        merchant = lines[0][:60] if lines else "Scanned Merchant"
        extracted = {
            "merchant": merchant,
            "txn_date": txn_date,
            "amount": amount,
            "category": "Shopping",
            "raw_text": raw_text[:500],
        }
        with get_db() as db:
            db.execute(
                "INSERT INTO receipts(user_id,merchant,txn_date,amount,category,raw_text) VALUES(?,?,?,?,?,?)",
                (uid, merchant, txn_date, amount, "Shopping", raw_text[:500]),
            )
    with get_db() as db:
        history = db.execute("SELECT * FROM receipts WHERE user_id=? ORDER BY id DESC LIMIT 10", (uid,)).fetchall()
    return render_template("receipts.html", extracted=extracted, history=history, today=date.today().isoformat())

# --- Phase 7: Reports & Exports ---
@app.route("/reports")
@login_required
def reports():
    uid = session["user_id"]
    month = request.args.get("month", date.today().strftime("%Y-%m"))
    year = request.args.get("year", date.today().strftime("%Y"))
    with get_db() as db:
        monthly = db.execute("""
            SELECT
              COALESCE(SUM(CASE WHEN kind='income' THEN amount END),0) income,
              COALESCE(SUM(CASE WHEN kind='expense' THEN amount END),0) expenses
            FROM transactions WHERE user_id=? AND substr(txn_date,1,7)=?
        """, (uid, month)).fetchone()
        annual = db.execute("""
            SELECT
              COALESCE(SUM(CASE WHEN kind='income' THEN amount END),0) income,
              COALESCE(SUM(CASE WHEN kind='expense' THEN amount END),0) expenses
            FROM transactions WHERE user_id=? AND substr(txn_date,1,4)=?
        """, (uid, year)).fetchone()
        by_cat = db.execute("""
            SELECT category, SUM(amount) total FROM transactions
            WHERE user_id=? AND kind='expense' AND substr(txn_date,1,7)=?
            GROUP BY category ORDER BY total DESC
        """, (uid, month)).fetchall()
    return render_template("reports.html", month=month, year=year, monthly=monthly, annual=annual, by_cat=by_cat)

# --- Phase 8: Notifications, Profile & Security ---
@app.route("/notifications")
@login_required
def notifications():
    uid = session["user_id"]
    today_str = date.today().isoformat()
    cur_month = date.today().strftime("%Y-%m")
    alerts = []
    with get_db() as db:
        budgets_over = db.execute("""
            SELECT b.category, b.amount, COALESCE(SUM(t.amount),0) spent
            FROM budgets b LEFT JOIN transactions t
            ON t.user_id=b.user_id AND t.category=b.category AND t.kind='expense' AND substr(t.txn_date,1,7)=b.month
            WHERE b.user_id=? AND b.month=? GROUP BY b.id
        """, (uid, cur_month)).fetchall()
        for b in budgets_over:
            pct = (b["spent"] / b["amount"] * 100) if b["amount"] else 0
            if pct >= 100:
                alerts.append({"level": "error", "msg": f"Budget exceeded for {b['category']} ({pct:.0f}% used)."})
            elif pct >= 75:
                alerts.append({"level": "warn", "msg": f"{b['category']} budget is at {pct:.0f}%."})
        upcoming_bills = db.execute(
            "SELECT title, amount, due_date FROM bills WHERE user_id=? AND status='unpaid' AND due_date >= ? ORDER BY due_date ASC LIMIT 5",
            (uid, today_str),
        ).fetchall()
        for bill in upcoming_bills:
            alerts.append({"level": "info", "msg": f"Upcoming bill: {bill['title']} (₹{bill['amount']:.2f}) due {bill['due_date']}."})
    return render_template("notifications.html", alerts=alerts)

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    uid = session["user_id"]
    with get_db() as db:
        user = db.execute("SELECT id, name, email, created_at FROM users WHERE id=?", (uid,)).fetchone()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "update_info":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            if not name or not email:
                flash("Name and email are required.", "error")
            else:
                try:
                    with get_db() as db:
                        db.execute("UPDATE users SET name=?, email=? WHERE id=?", (name, email, uid))
                    session["user_name"] = name
                    flash("Profile updated.", "success")
                except sqlite3.IntegrityError:
                    flash("That email is already in use.", "error")
        elif action == "change_password":
            cur_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            with get_db() as db:
                row = db.execute("SELECT password_hash FROM users WHERE id=?", (uid,)).fetchone()
                if row and check_password_hash(row["password_hash"], cur_pw) and len(new_pw) >= 8:
                    db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_pw), uid))
                    flash("Password updated successfully.", "success")
                else:
                    flash("Current password is incorrect or new password is under 8 characters.", "error")
        return redirect(url_for("profile"))
    return render_template("profile.html", user=user)

# --- Mobile Companion API (UPI Notification Tracking) ---
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def mobile_auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Bearer token"}), 401
        token = auth[7:].strip()
        if not token:
            return jsonify({"error": "Empty token"}), 401
        with get_db() as db:
            row = db.execute(
                "SELECT id, user_id FROM mobile_tokens WHERE token_hash=?",
                (_hash_token(token),),
            ).fetchone()
            if not row:
                return jsonify({"error": "Unauthorized"}), 401
            db.execute("UPDATE mobile_tokens SET last_sync_at=CURRENT_TIMESTAMP WHERE id=?", (row["id"],))
        g.mobile_user_id = row["user_id"]
        return fn(*args, **kwargs)
    return wrapper

@app.route("/api/mobile/auth/token", methods=["POST"])
def mobile_issue_token():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    device_name = str(data.get("device_name", "Android Device")).strip()[:60] or "Android Device"
    with get_db() as db:
        user = db.execute("SELECT id, name, password_hash FROM users WHERE email=?", (email,)).fetchone()
        if not user or not check_password_hash(user["password_hash"], password):
            return jsonify({"error": "Invalid credentials"}), 401
        raw_token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO mobile_tokens(user_id, token_hash, device_name) VALUES(?,?,?)",
            (user["id"], _hash_token(raw_token), device_name),
        )
    return jsonify({"token": raw_token, "user_name": user["name"]}), 201

@app.route("/api/mobile/transactions", methods=["POST"])
@mobile_auth_required
def mobile_post_transaction():
    uid = g.mobile_user_id
    data = request.get_json(silent=True) or {}
    kind = str(data.get("kind", "expense")).strip().lower()
    source_app = str(data.get("source_app", "UPI")).strip()[:40] or "UPI"
    merchant = str(data.get("merchant", "")).strip()[:120]
    category = str(data.get("category", "Other")).strip()[:60] or "Other"
    txn_date = str(data.get("txn_date", date.today().isoformat())).strip()
    status = str(data.get("status", "pending")).strip().lower()
    if status not in ("pending", "failed"):
        status = "pending"
    try:
        amount = float(data.get("amount", 0))
        datetime.strptime(txn_date, "%Y-%m-%d")
        if kind not in ("income", "expense") or not 0 < amount <= 1000000000:
            raise ValueError()
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid transaction payload"}), 400

    fp = str(data.get("fingerprint", "")).strip()
    if not fp:
        raw_fp = f"{uid}|{kind}|{amount:.2f}|{source_app}|{merchant}|{txn_date}"
        fp = hashlib.sha256(raw_fp.encode("utf-8")).hexdigest()

    try:
        if len(fp) > 128 or not all(c.isalnum() or c in "-_" for c in fp):
            return jsonify({"error": "Invalid fingerprint"}), 400
        with get_db() as db:
            cur = db.execute(
                """INSERT INTO pending_mobile_transactions
                   (user_id, fingerprint, kind, amount, source_app, merchant, category, txn_date, status)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (uid, fp, kind, amount, source_app, merchant, category, txn_date, status),
            )
            item_id = cur.lastrowid
    except sqlite3.IntegrityError:
        return jsonify({"status": "duplicate", "message": "Transaction already recorded"}), 409

    return jsonify({"id": item_id, "status": status, "fingerprint": fp}), 201

@app.route("/api/mobile/transactions", methods=["GET"])
@mobile_auth_required
def mobile_get_transactions():
    uid = g.mobile_user_id
    status_filter = request.args.get("status", "").strip()
    with get_db() as db:
        if status_filter in ("pending", "confirmed", "rejected", "failed"):
            rows = db.execute(
                "SELECT * FROM pending_mobile_transactions WHERE user_id=? AND status=? ORDER BY id DESC LIMIT 50",
                (uid, status_filter),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM pending_mobile_transactions WHERE user_id=? ORDER BY id DESC LIMIT 50",
                (uid,),
            ).fetchall()
    return jsonify({"transactions": [dict(r) for r in rows]})

def _confirm_mobile_txn(uid: int, item_id: int, overrides: dict | None = None):
    overrides = overrides or {}
    with get_db() as db:
        item = db.execute(
            "SELECT * FROM pending_mobile_transactions WHERE id=? AND user_id=?",
            (item_id, uid),
        ).fetchone()
        if not item:
            return None, "Not found"
        if item["status"] == "confirmed":
            return item, "Already confirmed"
        kind = overrides.get("kind", item["kind"])
        category = str(overrides.get("category", item["category"])).strip() or item["category"]
        merchant = str(overrides.get("merchant", item["merchant"])).strip() or item["merchant"]
        try:
            amount = float(overrides.get("amount", item["amount"]))
        except (ValueError, TypeError):
            return None, "Invalid values"
        if kind not in ("income", "expense") or not 0 < amount <= 1000000000:
            return None, "Invalid values"
        db.execute(
            """INSERT INTO transactions(user_id, kind, amount, category, description, txn_date, payment_method, notes)
               VALUES(?,?,?,?,?,?,?,?)""",
            (uid, kind, amount, category, merchant or item["source_app"], item["txn_date"], "UPI", f"Detected via {item['source_app']}"),
        )
        db.execute(
            "UPDATE pending_mobile_transactions SET status='confirmed', category=?, merchant=?, amount=?, kind=? WHERE id=? AND user_id=?",
            (category, merchant, amount, kind, item_id, uid),
        )
    return item, None

@app.route("/api/mobile/transactions/confirm", methods=["POST"])
@mobile_auth_required
def mobile_confirm_transaction():
    data = request.get_json(silent=True) or {}
    try:
        item_id = int(data.get("id", 0))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid id"}), 400
    item, err = _confirm_mobile_txn(g.mobile_user_id, item_id, data)
    if err == "Not found":
        return jsonify({"error": "Transaction not found"}), 404
    if err == "Invalid values":
        return jsonify({"error": "Invalid transaction values"}), 400
    return jsonify({"status": "confirmed", "id": item_id})

@app.route("/api/mobile/transactions/reject", methods=["POST"])
@mobile_auth_required
def mobile_reject_transaction():
    data = request.get_json(silent=True) or {}
    try:
        item_id = int(data.get("id", 0))
    except (ValueError, TypeError):
        return jsonify({"error": "Invalid id"}), 400
    with get_db() as db:
        cur = db.execute(
            "UPDATE pending_mobile_transactions SET status='rejected' WHERE id=? AND user_id=?",
            (item_id, g.mobile_user_id),
        )
        if cur.rowcount == 0:
            return jsonify({"error": "Transaction not found"}), 404
    return jsonify({"status": "rejected", "id": item_id})

@app.route("/api/mobile/sync-status", methods=["GET"])
@mobile_auth_required
def mobile_sync_status():
    uid = g.mobile_user_id
    with get_db() as db:
        counts = db.execute("""
          SELECT
            COUNT(*) AS detected,
            COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END), 0) AS pending,
            COALESCE(SUM(CASE WHEN status='confirmed' THEN 1 ELSE 0 END), 0) AS confirmed
          FROM pending_mobile_transactions WHERE user_id=?
        """, (uid,)).fetchone()
        devices = db.execute(
            "SELECT device_name, last_sync_at FROM mobile_tokens WHERE user_id=? ORDER BY last_sync_at DESC",
            (uid,),
        ).fetchall()
    return jsonify({
        "connected": len(devices) > 0,
        "devices": [dict(d) for d in devices],
        "detected_count": counts["detected"],
        "pending_count": counts["pending"],
        "confirmed_count": counts["confirmed"],
    })

@app.route("/mobile/transactions/<int:item_id>/confirm", methods=["POST"])
@login_required
def dashboard_confirm_mobile(item_id):
    _, err = _confirm_mobile_txn(session["user_id"], item_id)
    if err:
        flash(err, "error")
    else:
        flash("Detected UPI transaction confirmed and added to your ledger.", "success")
    return redirect(url_for("dashboard"))

@app.route("/mobile/transactions/<int:item_id>/reject", methods=["POST"])
@login_required
def dashboard_reject_mobile(item_id):
    with get_db() as db:
        db.execute(
            "UPDATE pending_mobile_transactions SET status='rejected' WHERE id=? AND user_id=?",
            (item_id, session["user_id"]),
        )
    flash("Detected transaction rejected.", "success")
    return redirect(url_for("dashboard"))

@app.errorhandler(404)
def not_found(_):
    return render_template("404.html"), 404

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
