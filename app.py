import os
import sqlite3
from datetime import datetime
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import Flask, render_template, request, redirect, url_for, session, flash, g, send_from_directory


BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "database.db"))
UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", os.path.join(BASE_DIR, "static", "uploads"))
ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "doc", "docx"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-secret-key-before-deployment")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

STATUSES = [
    "Submitted", "Under Review", "Documents Required", "Approved",
    "Rejected", "In Progress", "Resolved", "Duplicate", "Spam", "Invalid"
]


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query_one(sql, args=()):
    return get_db().execute(sql, args).fetchone()


def query_all(sql, args=()):
    return get_db().execute(sql, args).fetchall()


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                flash("You do not have permission to access that page.", "danger")
                return redirect(url_for("dashboard"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


def current_user():
    if "user_id" not in session:
        return None
    return query_one("SELECT * FROM users WHERE id = ?", (session["user_id"],))


@app.context_processor
def inject_globals():
    return {"current_user": current_user(), "statuses": STATUSES}


def log_action(action, details=""):
    if "user_id" in session:
        execute(
            "INSERT INTO audit_logs (user_id, action, details) VALUES (?, ?, ?)",
            (session["user_id"], action, details),
        )


def notify(user_id, message):
    execute("INSERT INTO notifications (user_id, message) VALUES (?, ?)", (user_id, message))


def add_status_history(item_type, item_id, status, remarks=""):
    execute(
        "INSERT INTO status_history (item_type, item_id, status, remarks, changed_by) VALUES (?, ?, ?, ?, ?)",
        (item_type, item_id, status, remarks, session.get("user_id")),
    )


def next_code(table, prefix):
    row = query_one(f"SELECT COUNT(*) AS total FROM {table}")
    return f"{prefix}-{row['total'] + 1:06d}"


def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            mobile TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('citizen','officer','admin')),
            village TEXT,
            ward TEXT,
            address TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS complaint_categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            active INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS service_categories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            active INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS complaints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_id TEXT NOT NULL UNIQUE,
            citizen_id INTEGER NOT NULL,
            category_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            village TEXT NOT NULL,
            ward TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Submitted',
            officer_id INTEGER,
            remarks TEXT,
            master_complaint_id INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(citizen_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(category_id) REFERENCES complaint_categories(id),
            FOREIGN KEY(officer_id) REFERENCES users(id) ON DELETE SET NULL,
            FOREIGN KEY(master_complaint_id) REFERENCES complaints(id)
        );
        CREATE TABLE IF NOT EXISTS complaint_reporters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            complaint_id INTEGER NOT NULL,
            citizen_id INTEGER NOT NULL,
            details TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(complaint_id) REFERENCES complaints(id) ON DELETE CASCADE,
            FOREIGN KEY(citizen_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS applications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            application_id TEXT NOT NULL UNIQUE,
            citizen_id INTEGER NOT NULL,
            service_id INTEGER NOT NULL,
            details TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Submitted',
            officer_id INTEGER,
            remarks TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(citizen_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(service_id) REFERENCES service_categories(id),
            FOREIGN KEY(officer_id) REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            item_type TEXT NOT NULL,
            item_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            original_name TEXT NOT NULL,
            uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            is_read INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            item_type TEXT NOT NULL,
            item_id INTEGER NOT NULL,
            rating INTEGER,
            comments TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS status_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_type TEXT NOT NULL,
            item_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            remarks TEXT,
            changed_by INTEGER,
            changed_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(changed_by) REFERENCES users(id) ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
        );
        """
    )
    for name in ["Drainage", "Street Lights", "Water Supply", "Garbage Collection", "Road Damage", "Sanitation", "Other"]:
        db.execute("INSERT OR IGNORE INTO complaint_categories (name) VALUES (?)", (name,))
    for name in ["Income Certificate", "Income Certificate Renewal", "Caste Certificate", "Caste Certificate Renewal", "Residence Certificate", "Residence Certificate Renewal", "Pension Requests", "Welfare Scheme Requests"]:
        db.execute("INSERT OR IGNORE INTO service_categories (name) VALUES (?)", (name,))
    admin = db.execute("SELECT id FROM users WHERE role='admin' LIMIT 1").fetchone()
    if not admin:
        db.execute(
            "INSERT INTO users (name, email, mobile, password_hash, role, village, ward, address) VALUES (?, ?, ?, ?, 'admin', ?, ?, ?)",
            ("Administrator", "admin@sachivalayam.local", "9999999999", generate_password_hash("admin123"), "Main Village", "1", "Sachivalayam Office"),
        )
    officer = db.execute("SELECT id FROM users WHERE role='officer' LIMIT 1").fetchone()
    if not officer:
        db.execute(
            "INSERT INTO users (name, email, mobile, password_hash, role, village, ward, address) VALUES (?, ?, ?, ?, 'officer', ?, ?, ?)",
            ("Default Officer", "officer@sachivalayam.local", "8888888888", generate_password_hash("officer123"), "Main Village", "1", "Ward Office"),
        )
    db.commit()


@app.before_request
def prepare_database():
    init_db()


@app.route("/")
def index():
    return redirect(url_for("dashboard") if "user_id" in session else url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        try:
            execute(
                "INSERT INTO users (name, email, mobile, password_hash, role, village, ward, address) VALUES (?, ?, ?, ?, 'citizen', ?, ?, ?)",
                (
                    request.form["name"].strip(),
                    request.form["email"].strip().lower(),
                    request.form["mobile"].strip(),
                    generate_password_hash(request.form["password"]),
                    request.form["village"].strip(),
                    request.form["ward"].strip(),
                    request.form["address"].strip(),
                ),
            )
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("An account with that email already exists.", "danger")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = query_one("SELECT * FROM users WHERE email = ?", (request.form["email"].strip().lower(),))
        if user and check_password_hash(user["password_hash"], request.form["password"]):
            session.clear()
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            log_action("Login", f"{user['email']} logged in")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    log_action("Logout", "User logged out")
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for("login"))


@app.route("/uploads/<path:filename>")
@login_required()
def uploaded_file(filename):
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/dashboard")
@login_required()
def dashboard():
    role = session["role"]
    uid = session["user_id"]
    if role == "citizen":
        stats = {
            "total_complaints": query_one("SELECT COUNT(*) total FROM complaints WHERE citizen_id=?", (uid,))["total"],
            "active_complaints": query_one("SELECT COUNT(*) total FROM complaints WHERE citizen_id=? AND status NOT IN ('Resolved','Rejected','Duplicate','Spam','Invalid')", (uid,))["total"],
            "completed_complaints": query_one("SELECT COUNT(*) total FROM complaints WHERE citizen_id=? AND status IN ('Resolved','Rejected')", (uid,))["total"],
            "applications": query_one("SELECT COUNT(*) total FROM applications WHERE citizen_id=?", (uid,))["total"],
        }
        notifications = query_all("SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 8", (uid,))
        return render_template("citizen_dashboard.html", stats=stats, notifications=notifications)
    if role == "officer":
        stats = {
            "pending": query_one("SELECT COUNT(*) total FROM complaints WHERE status IN ('Submitted','Under Review','In Progress','Documents Required') AND master_complaint_id IS NULL", ())["total"],
            "completed": query_one("SELECT COUNT(*) total FROM complaints WHERE status IN ('Resolved','Approved','Rejected') AND master_complaint_id IS NULL", ())["total"],
            "duplicates": query_one("SELECT COUNT(*) total FROM complaints WHERE status='Duplicate'", ())["total"],
            "apps": query_one("SELECT COUNT(*) total FROM applications WHERE status IN ('Submitted','Under Review','Documents Required')", ())["total"],
        }
        return render_template("officer_dashboard.html", stats=stats)
    stats = {
        "users": query_one("SELECT COUNT(*) total FROM users", ())["total"],
        "complaints": query_one("SELECT COUNT(*) total FROM complaints", ())["total"],
        "applications": query_one("SELECT COUNT(*) total FROM applications", ())["total"],
        "pending": query_one("SELECT COUNT(*) total FROM complaints WHERE status IN ('Submitted','Under Review','In Progress','Documents Required')", ())["total"],
        "resolved": query_one("SELECT COUNT(*) total FROM complaints WHERE status='Resolved'", ())["total"],
    }
    logs = query_all("SELECT a.*, u.name FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC LIMIT 10")
    officers = query_all("SELECT * FROM users WHERE role='officer' ORDER BY name")
    complaint_categories = query_all("SELECT * FROM complaint_categories ORDER BY name")
    service_categories = query_all("SELECT * FROM service_categories ORDER BY name")
    return render_template("admin_dashboard.html", stats=stats, logs=logs, officers=officers, complaint_categories=complaint_categories, service_categories=service_categories)


@app.route("/complaints", methods=["GET", "POST"])
@login_required()
def complaints():
    user = current_user()
    if request.method == "POST" and user["role"] == "citizen":
        complaint_code = next_code("complaints", "CMP")
        category_id = request.form["category_id"]
        title = request.form["title"].strip()
        description = request.form["description"].strip()
        village = request.form["village"].strip()
        ward = request.form["ward"].strip()
        duplicate = query_one(
            """
            SELECT * FROM complaints
            WHERE category_id=? AND lower(title)=lower(?) AND lower(village)=lower(?)
            AND lower(ward)=lower(?) AND master_complaint_id IS NULL
            AND status NOT IN ('Resolved','Rejected','Spam','Invalid')
            ORDER BY id LIMIT 1
            """,
            (category_id, title, village, ward),
        )
        status = "Duplicate" if duplicate else "Submitted"
        master_id = duplicate["id"] if duplicate else None
        cur = execute(
            "INSERT INTO complaints (complaint_id, citizen_id, category_id, title, description, village, ward, status, master_complaint_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (complaint_code, user["id"], category_id, title, description, village, ward, status, master_id),
        )
        complaint_db_id = cur.lastrowid
        reporter_complaint = master_id or complaint_db_id
        execute("INSERT INTO complaint_reporters (complaint_id, citizen_id, details) VALUES (?, ?, ?)", (reporter_complaint, user["id"], description))
        save_uploads("complaint", complaint_db_id, user["id"])
        add_status_history("complaint", complaint_db_id, status, "Complaint submitted")
        notify(user["id"], f"Your complaint {complaint_code} has been submitted.")
        if duplicate:
            notify(user["id"], f"Complaint {complaint_code} was linked to existing complaint {duplicate['complaint_id']}.")
        log_action("Complaint submitted", complaint_code)
        flash(f"Complaint submitted successfully. Your ID is {complaint_code}.", "success")
        return redirect(url_for("complaints"))

    categories = query_all("SELECT * FROM complaint_categories WHERE active=1 ORDER BY name")
    category_filter = request.args.get("category", "")
    status_filter = request.args.get("status", "")
    search = request.args.get("search", "").strip()
    params, where = [], []
    if user["role"] == "citizen":
        where.append("c.citizen_id=?")
        params.append(user["id"])
    else:
        where.append("c.master_complaint_id IS NULL")
    if category_filter:
        where.append("cc.name=?")
        params.append(category_filter)
    if status_filter:
        where.append("c.status=?")
        params.append(status_filter)
    if search:
        where.append("(c.complaint_id=? OR u.mobile=?)" if user["role"] != "citizen" else "c.complaint_id=?")
        params.extend([search, search] if user["role"] != "citizen" else [search])
    sql = """
        SELECT c.*, cc.name category_name, u.name citizen_name, u.mobile, o.name officer_name,
        (SELECT COUNT(*) FROM complaint_reporters cr WHERE cr.complaint_id=c.id) reporter_count
        FROM complaints c
        JOIN complaint_categories cc ON cc.id=c.category_id
        JOIN users u ON u.id=c.citizen_id
        LEFT JOIN users o ON o.id=c.officer_id
    """
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY c.created_at DESC"
    rows = query_all(sql, params)
    duplicate_candidates = query_all(
        """
        SELECT id, complaint_id, title
        FROM complaints
        WHERE master_complaint_id IS NULL
        AND status NOT IN ('Duplicate','Spam','Invalid')
        ORDER BY created_at DESC
        """
    ) if user["role"] in ("officer", "admin") else []
    return render_template("complaints.html", complaints=rows, categories=categories, duplicate_candidates=duplicate_candidates, category_filter=category_filter, status_filter=status_filter, search=search)


def save_uploads(item_type, item_id, user_id):
    files = request.files.getlist("documents")
    for file in files:
        if file and file.filename and allowed_file(file.filename):
            original = secure_filename(file.filename)
            filename = f"{item_type}_{item_id}_{int(datetime.utcnow().timestamp())}_{original}"
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
            execute(
                "INSERT INTO documents (user_id, item_type, item_id, filename, original_name) VALUES (?, ?, ?, ?, ?)",
                (user_id, item_type, item_id, filename, file.filename),
            )


@app.route("/complaints/<int:complaint_id>/update", methods=["POST"])
@login_required()
def update_complaint(complaint_id):
    if session["role"] not in ("officer", "admin"):
        flash("Only officers and administrators can update complaints.", "danger")
        return redirect(url_for("complaints"))
    status = request.form["status"]
    remarks = request.form.get("remarks", "").strip()
    officer_id = session["user_id"] if session["role"] == "officer" else request.form.get("officer_id") or None
    execute("UPDATE complaints SET status=?, remarks=?, officer_id=COALESCE(?, officer_id), updated_at=CURRENT_TIMESTAMP WHERE id=?", (status, remarks, officer_id, complaint_id))
    add_status_history("complaint", complaint_id, status, remarks)
    complaint = query_one("SELECT * FROM complaints WHERE id=?", (complaint_id,))
    reporters = query_all("SELECT DISTINCT citizen_id FROM complaint_reporters WHERE complaint_id=?", (complaint_id,))
    for reporter in reporters:
        notify(reporter["citizen_id"], f"Complaint {complaint['complaint_id']} status changed to {status}. {remarks}")
    log_action("Complaint updated", complaint["complaint_id"])
    flash("Complaint updated and linked citizens notified.", "success")
    return redirect(url_for("complaints"))


@app.route("/complaints/<int:complaint_id>/assign", methods=["POST"])
@login_required("officer")
def assign_complaint(complaint_id):
    execute("UPDATE complaints SET officer_id=?, status='Under Review', updated_at=CURRENT_TIMESTAMP WHERE id=?", (session["user_id"], complaint_id))
    add_status_history("complaint", complaint_id, "Under Review", "Officer assigned complaint to self")
    flash("Complaint assigned to you.", "success")
    return redirect(url_for("complaints"))


@app.route("/complaints/<int:complaint_id>/merge", methods=["POST"])
@login_required()
def merge_complaint(complaint_id):
    if session["role"] not in ("officer", "admin"):
        flash("Only officers and administrators can merge complaints.", "danger")
        return redirect(url_for("complaints"))
    master_id = request.form.get("master_id", type=int)
    if not master_id:
        flash("Please select a valid master complaint.", "warning")
        return redirect(url_for("complaints"))
    if master_id == complaint_id:
        flash("A complaint cannot be merged into itself.", "danger")
        return redirect(url_for("complaints"))
    complaint = query_one("SELECT * FROM complaints WHERE id=?", (complaint_id,))
    master = query_one("SELECT * FROM complaints WHERE id=? AND master_complaint_id IS NULL AND status NOT IN ('Duplicate','Spam','Invalid')", (master_id,))
    if not complaint or not master:
        flash("Selected complaint could not be merged. Choose an active master complaint.", "danger")
        return redirect(url_for("complaints"))
    execute("UPDATE complaints SET status='Duplicate', master_complaint_id=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (master_id, complaint_id))
    existing_reporters = query_all("SELECT citizen_id, details FROM complaint_reporters WHERE complaint_id=?", (complaint_id,))
    if not existing_reporters:
        existing_reporters = [{"citizen_id": complaint["citizen_id"], "details": complaint["description"]}]
    for reporter in existing_reporters:
        already_linked = query_one(
            "SELECT id FROM complaint_reporters WHERE complaint_id=? AND citizen_id=?",
            (master_id, reporter["citizen_id"]),
        )
        if not already_linked:
            execute(
                "INSERT INTO complaint_reporters (complaint_id, citizen_id, details) VALUES (?, ?, ?)",
                (master_id, reporter["citizen_id"], reporter["details"]),
            )
        notify(reporter["citizen_id"], f"Complaint {complaint['complaint_id']} was merged with master complaint {master['complaint_id']}.")
    add_status_history("complaint", complaint_id, "Duplicate", "Manually merged as duplicate")
    log_action("Complaint merged", complaint["complaint_id"])
    flash("Complaint merged as duplicate.", "success")
    return redirect(url_for("complaints"))


@app.route("/applications", methods=["GET", "POST"])
@login_required()
def applications():
    user = current_user()
    if request.method == "POST" and user["role"] == "citizen":
        app_code = next_code("applications", "APP")
        cur = execute(
            "INSERT INTO applications (application_id, citizen_id, service_id, details) VALUES (?, ?, ?, ?)",
            (app_code, user["id"], request.form["service_id"], request.form["details"].strip()),
        )
        save_uploads("application", cur.lastrowid, user["id"])
        add_status_history("application", cur.lastrowid, "Submitted", "Application submitted")
        notify(user["id"], f"Your application {app_code} has been submitted.")
        log_action("Application submitted", app_code)
        flash(f"Application submitted successfully. Your ID is {app_code}.", "success")
        return redirect(url_for("applications"))
    services = query_all("SELECT * FROM service_categories WHERE active=1 ORDER BY name")
    status_filter = request.args.get("status", "")
    search = request.args.get("search", "").strip()
    params, where = [], []
    if user["role"] == "citizen":
        where.append("a.citizen_id=?")
        params.append(user["id"])
    if status_filter:
        where.append("a.status=?")
        params.append(status_filter)
    if search:
        where.append("(a.application_id=? OR u.mobile=?)" if user["role"] != "citizen" else "a.application_id=?")
        params.extend([search, search] if user["role"] != "citizen" else [search])
    sql = """
        SELECT a.*, sc.name service_name, u.name citizen_name, u.mobile, o.name officer_name
        FROM applications a
        JOIN service_categories sc ON sc.id=a.service_id
        JOIN users u ON u.id=a.citizen_id
        LEFT JOIN users o ON o.id=a.officer_id
    """
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY a.created_at DESC"
    rows = query_all(sql, params)
    return render_template("applications.html", applications=rows, services=services, status_filter=status_filter, search=search)


@app.route("/applications/<int:application_id>/update", methods=["POST"])
@login_required()
def update_application(application_id):
    if session["role"] not in ("officer", "admin"):
        flash("Only officers and administrators can update applications.", "danger")
        return redirect(url_for("applications"))
    status = request.form["status"]
    remarks = request.form.get("remarks", "").strip()
    officer_id = session["user_id"] if session["role"] == "officer" else request.form.get("officer_id") or None
    execute("UPDATE applications SET status=?, remarks=?, officer_id=COALESCE(?, officer_id), updated_at=CURRENT_TIMESTAMP WHERE id=?", (status, remarks, officer_id, application_id))
    app_row = query_one("SELECT * FROM applications WHERE id=?", (application_id,))
    add_status_history("application", application_id, status, remarks)
    notify(app_row["citizen_id"], f"Application {app_row['application_id']} status changed to {status}. {remarks}")
    log_action("Application updated", app_row["application_id"])
    flash("Application updated successfully.", "success")
    return redirect(url_for("applications"))


@app.route("/tracking", methods=["GET", "POST"])
@login_required()
def tracking():
    result = history = documents = None
    if request.method == "POST":
        code = request.form["tracking_id"].strip().upper()
        if code.startswith("CMP-"):
            result = query_one("""SELECT c.*, cc.name category_name FROM complaints c JOIN complaint_categories cc ON cc.id=c.category_id WHERE c.complaint_id=?""", (code,))
            item_type = "complaint"
        else:
            result = query_one("""SELECT a.*, sc.name service_name FROM applications a JOIN service_categories sc ON sc.id=a.service_id WHERE a.application_id=?""", (code,))
            item_type = "application"
        if result:
            if session["role"] == "citizen" and result["citizen_id"] != session["user_id"]:
                flash("You can only track your own requests.", "danger")
                return redirect(url_for("tracking"))
            history = query_all("SELECT sh.*, u.name changed_by_name FROM status_history sh LEFT JOIN users u ON u.id=sh.changed_by WHERE sh.item_type=? AND sh.item_id=? ORDER BY sh.changed_at DESC", (item_type, result["id"]))
            documents = query_all("SELECT * FROM documents WHERE item_type=? AND item_id=?", (item_type, result["id"]))
        else:
            flash("No request found for that ID.", "warning")
    return render_template("tracking.html", result=result, history=history, documents=documents)


@app.route("/profile", methods=["GET", "POST"])
@login_required()
def profile():
    user = current_user()
    if request.method == "POST":
        if request.form.get("form_name") == "profile":
            execute("UPDATE users SET name=?, mobile=?, village=?, ward=?, address=? WHERE id=?", (request.form["name"], request.form["mobile"], request.form["village"], request.form["ward"], request.form["address"], user["id"]))
            flash("Profile updated.", "success")
        else:
            if check_password_hash(user["password_hash"], request.form["old_password"]):
                execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(request.form["new_password"]), user["id"]))
                flash("Password changed.", "success")
            else:
                flash("Old password is incorrect.", "danger")
        return redirect(url_for("profile"))
    return render_template("profile.html", user=user)


@app.route("/notifications/<int:notification_id>/read", methods=["POST"])
@login_required()
def mark_notification_read(notification_id):
    execute("UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?", (notification_id, session["user_id"]))
    return redirect(url_for("dashboard"))


@app.route("/admin/officers", methods=["POST"])
@login_required("admin")
def add_officer():
    try:
        execute(
            "INSERT INTO users (name, email, mobile, password_hash, role, village, ward, address) VALUES (?, ?, ?, ?, 'officer', ?, ?, ?)",
            (request.form["name"], request.form["email"].lower(), request.form["mobile"], generate_password_hash(request.form["password"]), request.form["village"], request.form["ward"], request.form["address"]),
        )
        log_action("Officer added", request.form["email"])
        flash("Officer account added.", "success")
    except sqlite3.IntegrityError:
        flash("That officer email already exists.", "danger")
    return redirect(url_for("dashboard"))


@app.route("/admin/officers/<int:officer_id>/delete", methods=["POST"])
@login_required("admin")
def delete_officer(officer_id):
    execute("UPDATE complaints SET officer_id=NULL WHERE officer_id=?", (officer_id,))
    execute("UPDATE applications SET officer_id=NULL WHERE officer_id=?", (officer_id,))
    execute("DELETE FROM users WHERE id=? AND role='officer'", (officer_id,))
    log_action("Officer removed", str(officer_id))
    flash("Officer account removed.", "success")
    return redirect(url_for("dashboard"))


@app.route("/admin/officers/<int:officer_id>/edit", methods=["POST"])
@login_required("admin")
def edit_officer(officer_id):
    password = request.form.get("password", "").strip()
    if password:
        execute(
            "UPDATE users SET name=?, mobile=?, village=?, ward=?, address=?, password_hash=? WHERE id=? AND role='officer'",
            (
                request.form["name"].strip(),
                request.form["mobile"].strip(),
                request.form["village"].strip(),
                request.form["ward"].strip(),
                request.form["address"].strip(),
                generate_password_hash(password),
                officer_id,
            ),
        )
    else:
        execute(
            "UPDATE users SET name=?, mobile=?, village=?, ward=?, address=? WHERE id=? AND role='officer'",
            (
                request.form["name"].strip(),
                request.form["mobile"].strip(),
                request.form["village"].strip(),
                request.form["ward"].strip(),
                request.form["address"].strip(),
                officer_id,
            ),
        )
    log_action("Officer edited", str(officer_id))
    flash("Officer account updated.", "success")
    return redirect(url_for("dashboard"))


@app.route("/admin/categories/<kind>", methods=["POST"])
@login_required("admin")
def add_category(kind):
    table = "complaint_categories" if kind == "complaint" else "service_categories"
    try:
        execute(f"INSERT INTO {table} (name) VALUES (?)", (request.form["name"].strip(),))
        flash("Category added.", "success")
    except sqlite3.IntegrityError:
        flash("Category already exists.", "warning")
    return redirect(url_for("dashboard"))


@app.route("/admin/categories/<kind>/<int:category_id>/toggle", methods=["POST"])
@login_required("admin")
def toggle_category(kind, category_id):
    table = "complaint_categories" if kind == "complaint" else "service_categories"
    execute(f"UPDATE {table} SET active = CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?", (category_id,))
    flash("Category status updated.", "success")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    with app.app_context():
        init_db()
    app.run(debug=True)
