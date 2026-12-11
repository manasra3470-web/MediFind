# app.py - Main Flask Application for MediFind
# College Project: Medicine Availability and Reservation System
# Built using plain Python Flask, SQLite, and vanilla HTML/CSS/JavaScript.

import os
import sys
import re
import io
import math
import uuid
import secrets
import sqlite3
import difflib
import mimetypes
import csv
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory, send_file, abort, jsonify, has_request_context, g, Response
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from PIL import Image, ImageOps, ImageFilter
import pytesseract
from dotenv import load_dotenv

# Import pymupdf with fallback to fitz
try:
    import pymupdf as fitz
except ImportError:
    try:
        import fitz
    except ImportError as e:
        print("pymupdf import failure:", e)
        fitz = None

# Set Windows path for Tesseract OCR if available
TESSERACT_PATH = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
if os.path.exists(TESSERACT_PATH):
    pytesseract.pytesseract.tesseract_cmd = TESSERACT_PATH

# Medical keyword list for health-document verification
MEDICAL_WORDS = [
    "rx", "tab", "tablet", "cap", "capsule", "syrup", "injection",
    "mg", "ml", "dose", "daily", "doctor", "dr", "clinic", "hospital",
    "diagnosis", "patient", "prescription", "medicine", "advice",
    "mbbs", "md", "lab", "report", "test"
]

# Prescription-only salts list for automated safety enforcement (easy to edit)
RX_ONLY_SALTS = [
    # Antibiotics
    "amoxicillin", "azithromycin", "ciprofloxacin", "cefixime", "doxycycline",
    # Antidiabetics
    "metformin", "glimepiride",
    # Blood pressure medicines
    "amlodipine", "telmisartan", "losartan",
    # Steroids
    "prednisolone", "dexamethasone",
    # Gastro / PPIs
    "pantoprazole"
]

def is_rx_only_salt(salt_name):
    """
    Checks if salt composition contains any prescription-only salt keyword (case-insensitive).
    """
    if not salt_name:
        return False
    salt_lower = salt_name.lower()
    return any(keyword in salt_lower for keyword in RX_ONLY_SALTS)

# Database and file upload configuration
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "medifind.db")
PRIVATE_UPLOAD_FOLDER = os.path.join(BASE_DIR, "private_uploads")
STATIC_UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "bmp", "tiff", "tif", "pdf"}

# Load environment variables from local .env file
load_dotenv(os.path.join(BASE_DIR, ".env"))

# Read secret key and admin credentials from environment variables
SECRET_KEY = os.environ.get("SECRET_KEY")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")

if not SECRET_KEY:
    print("Warning: SECRET_KEY environment variable not set. Generating a temporary key for this session.")
    SECRET_KEY = secrets.token_hex(32)
if not ADMIN_EMAIL:
    print("Warning: ADMIN_EMAIL environment variable not set.")
if not ADMIN_PASSWORD:
    print("Warning: ADMIN_PASSWORD environment variable not set.")

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config["UPLOAD_FOLDER"] = PRIVATE_UPLOAD_FOLDER
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

# Ensure upload directories exist
os.makedirs(PRIVATE_UPLOAD_FOLDER, exist_ok=True)
os.makedirs(STATIC_UPLOAD_FOLDER, exist_ok=True)


def resolve_private_file(filename):
    """
    Looks for a private file in private_uploads/ first, then static/uploads/ second.
    Returns full path if found, or None.
    """
    if not filename:
        return None
    clean_name = os.path.basename(str(filename).strip())
    p1 = os.path.join(PRIVATE_UPLOAD_FOLDER, clean_name)
    if os.path.isfile(p1):
        return p1
    p2 = os.path.join(STATIC_UPLOAD_FOLDER, clean_name)
    if os.path.isfile(p2):
        return p2
    return None


def is_safe_url(target):
    """
    Ensures redirects stay on internal pages and prevents open redirects.
    """
    if not target:
        return False
    return target.startswith("/") and not target.startswith("//")


def generate_csrf_token():
    """Generates or retrieves CSRF token in session."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.context_processor
def inject_csrf():
    token = generate_csrf_token()
    def csrf_field():
        return Markup(f'<input type="hidden" name="csrf_token" value="{token}">')
    return {
        "csrf_token": token,
        "csrf_field": csrf_field
    }


@app.before_request
def security_checks():
    """
    App-wide security checks on every incoming request:
    1. Blocks direct access to private documents via /static/uploads.
    2. Enforces CSRF token check on all POST requests (except mobile JSON API routes).
    """
    # 1. Private uploads protection: never allow private docs through /static/uploads/
    if request.path.startswith("/static/uploads/"):
        req_file = os.path.basename(request.path)
        # Only non-private files like the logo are permitted in static/uploads
        if not (req_file.lower().startswith("logo") or req_file.lower() in ("default_avatar.png", "favicon.ico")):
            abort(404)

    # 2. CSRF protection on POST requests
    if request.method == "POST":
        # Skip JSON API routes (these will use token login from mobile client later)
        if request.path.startswith("/api/"):
            return None

        submitted_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        session_token = session.get("csrf_token")

        if not session_token or not submitted_token or submitted_token != session_token:
            if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
                return jsonify({"success": False, "error": "Invalid or missing CSRF token. Please refresh."}), 400
            flash("Your session security token was invalid or expired. Please try again.", "warning")
            ref = request.referrer
            if ref and (ref.startswith(request.host_url) or is_safe_url(ref)):
                return redirect(ref)
            return redirect(url_for("home"))


@app.errorhandler(404)
def handle_404(e):
    return render_template("404.html"), 404


@app.errorhandler(500)
def handle_500(e):
    import traceback
    print("500 Internal Server Error:", file=sys.stderr)
    traceback.print_exc()
    return render_template("500.html"), 500


# ==============================================================================
# 1. DATABASE & UTILITY HELPER FUNCTIONS
# ==============================================================================

def get_db():
    """
    Returns the single SQLite connection for the current request context.
    Configured with WAL journal mode and 30-second busy timeout.
    """
    if has_request_context():
        if "db" not in g:
            g.db = sqlite3.connect(DB_PATH, timeout=30)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA journal_mode=WAL")
            g.db.execute("PRAGMA busy_timeout=30000")
        return g.db
    else:
        conn = sqlite3.connect(DB_PATH, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn


@app.teardown_appcontext
def close_db(error):
    """
    Closes the request-level SQLite connection on context teardown.
    """
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.template_filter("price")
def price_filter(val):
    """
    Formats price values to two decimal places (e.g. 28.50).
    """
    try:
        return f"{float(val):.2f}"
    except (ValueError, TypeError):
        return "0.00"


def init_notifications_table():
    """
    Ensures notifications table exists safely without losing existing data.
    Safely adds reservation_id column to notifications and last_cleanup to users.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            link TEXT,
            is_read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            reservation_id INTEGER,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
        """)
        # Ensure reservation_id column exists
        cursor.execute("PRAGMA table_info(notifications)")
        cols = [r[1] for r in cursor.fetchall()]
        if "reservation_id" not in cols:
            cursor.execute("ALTER TABLE notifications ADD COLUMN reservation_id INTEGER")

        # Ensure last_cleanup column exists on users
        cursor.execute("PRAGMA table_info(users)")
        user_cols = [r[1] for r in cursor.fetchall()]
        if "last_cleanup" not in user_cols:
            cursor.execute("ALTER TABLE users ADD COLUMN last_cleanup TEXT")

        conn.commit()
        conn.close()
    except Exception as e:
        print("Notifications table init error:", e)


init_notifications_table()


def parse_created_at_dt(created_at_str):
    """Parses created_at string to datetime object."""
    if not created_at_str:
        return datetime.now()
    try:
        return datetime.strptime(str(created_at_str)[:19], "%Y-%m-%d %H:%M:%S")
    except Exception:
        return datetime.now()


@app.template_filter("time_ago")
def time_ago_filter(created_at_str):
    """Formats notification timestamp to human-friendly relative time."""
    dt = parse_created_at_dt(created_at_str)
    now = datetime.now()
    diff = now - dt
    seconds = int(diff.total_seconds())
    if seconds < 60:
        return "Just now"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} min ago"
    hours = minutes // 60
    if dt.date() == now.date():
        return f"{hours} hr ago"
    days = (now.date() - dt.date()).days
    if days == 1:
        return "Yesterday"
    if days < 7:
        return f"{days} days ago"
    return dt.strftime("%b %d")


@app.template_filter("notif_group")
def notif_group_filter(created_at_str):
    """Groups notification by date: Today, Yesterday, Earlier."""
    dt = parse_created_at_dt(created_at_str)
    days = (datetime.now().date() - dt.date()).days
    if days == 0:
        return "Today"
    elif days == 1:
        return "Yesterday"
    else:
        return "Earlier"


@app.template_filter("notif_type")
def notif_type_filter(msg, link=""):
    """Detects notification type: order, payment, prescription, support, stock."""
    text = (str(msg) + " " + str(link)).lower()
    if any(k in text for k in ["payment", "refund", "pay ", "rs ", "cash", "paid", "/pay/"]):
        return "payment"
    if any(k in text for k in ["prescription", "doctor"]):
        return "prescription"
    if any(k in text for k in ["ticket", "support", "complaint", "admin replied"]):
        return "support"
    if any(k in text for k in ["stock", "inventory", "units left"]):
        return "stock"
    return "order"



def init_medicines_added_by_column():
    """
    Safely adds added_by_pharmacy_id to medicines table if missing.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("PRAGMA table_info(medicines)")
        cols = [r[1] for r in cursor.fetchall()]
        if "added_by_pharmacy_id" not in cols:
            cursor.execute("ALTER TABLE medicines ADD COLUMN added_by_pharmacy_id INTEGER REFERENCES pharmacies(id)")
            conn.commit()
        conn.close()
    except Exception:
        pass


init_medicines_added_by_column()


def init_ratings_table():
    """
    Ensures ratings table exists safely without losing existing data.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS ratings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reservation_id INTEGER UNIQUE NOT NULL,
            patient_id INTEGER NOT NULL,
            pharmacy_id INTEGER NOT NULL,
            stars INTEGER NOT NULL,
            comment TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (reservation_id) REFERENCES reservations (id),
            FOREIGN KEY (patient_id) REFERENCES users (id),
            FOREIGN KEY (pharmacy_id) REFERENCES pharmacies (id)
        );
        """)
        conn.commit()
        conn.close()
    except Exception:
        pass


init_ratings_table()


def init_support_tickets_columns():
    """
    Safely adds reservation_id and user_id to support_tickets if missing.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("PRAGMA table_info(support_tickets)")
        cols = [r[1] for r in cursor.fetchall()]
        if "reservation_id" not in cols:
            cursor.execute("ALTER TABLE support_tickets ADD COLUMN reservation_id INTEGER")
        if "user_id" not in cols:
            cursor.execute("ALTER TABLE support_tickets ADD COLUMN user_id INTEGER")
        cursor.execute("""
            UPDATE support_tickets
            SET user_id = (SELECT user_id FROM pharmacies WHERE pharmacies.id = support_tickets.pharmacy_id)
            WHERE user_id IS NULL AND pharmacy_id > 0
        """)
        conn.commit()
        conn.close()
    except Exception as e:
        print("Support tickets column error:", e)


init_support_tickets_columns()


def init_blocked_uploads_and_doc_check():
    """
    Safely creates blocked_uploads table and adds doc_check column to reservations if missing.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS blocked_uploads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            reason TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        );
        """)
        cursor.execute("PRAGMA table_info(reservations)")
        res_cols = [row[1] for row in cursor.fetchall()]
        if "doc_check" not in res_cols:
            cursor.execute("ALTER TABLE reservations ADD COLUMN doc_check TEXT DEFAULT 'Not auto-checked'")
        cursor.execute("""
            UPDATE users
            SET phone = '9876543211'
            WHERE role = 'pharmacy' AND (phone IS NULL OR length(phone) < 10)
        """)
        conn.commit()
        conn.close()
    except Exception as e:
        print("Init doc_check/blocked_uploads error:", e)


init_blocked_uploads_and_doc_check()


def init_prescriptions_and_stock_alerts():
    """
    Safely creates prescriptions and stock_alerts tables and adds last_expiry_check column.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS prescriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patient_id INTEGER,
            file_path TEXT,
            detected_medicine_ids TEXT,
            created_at TEXT,
            FOREIGN KEY (patient_id) REFERENCES users (id)
        );
        """)
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS stock_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pharmacy_id INTEGER NOT NULL,
            medicine_id INTEGER NOT NULL,
            alert_type TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (pharmacy_id) REFERENCES pharmacies (id),
            FOREIGN KEY (medicine_id) REFERENCES medicines (id)
        );
        """)
        cursor.execute("PRAGMA table_info(pharmacies)")
        cols = [r[1] for r in cursor.fetchall()]
        if "last_expiry_check" not in cols:
            cursor.execute("ALTER TABLE pharmacies ADD COLUMN last_expiry_check TEXT")
        conn.commit()
        conn.close()
    except Exception as e:
        print("Init prescriptions/stock_alerts error:", e)


init_prescriptions_and_stock_alerts()


def init_app_settings_table():
    """
    Safely creates app_settings table for dynamic site announcements.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS app_settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        """)
        conn.commit()
        conn.close()
    except Exception as e:
        print("Init app_settings error:", e)


init_app_settings_table()


def init_ticker_table():
    """
    Safely creates ticker_items table and app_settings defaults if missing.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS ticker_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            text TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            sort_order INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        """)
        cursor.execute("SELECT value FROM app_settings WHERE key = 'ticker_enabled'")
        if not cursor.fetchone():
            cursor.execute("INSERT INTO app_settings (key, value) VALUES ('ticker_enabled', '1')")
        cursor.execute("SELECT value FROM app_settings WHERE key = 'ticker_speed'")
        if not cursor.fetchone():
            cursor.execute("INSERT INTO app_settings (key, value) VALUES ('ticker_speed', 'normal')")
        cursor.execute("SELECT COUNT(*) FROM ticker_items")
        if cursor.fetchone()[0] == 0:
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            defaults = [
                ("Compare prices and same-salt alternatives", 1),
                ("Pay online or cash on delivery", 2),
                ("Verified pharmacies near you", 3)
            ]
            for text, sort_order in defaults:
                cursor.execute(
                    "INSERT INTO ticker_items (text, is_active, sort_order, created_at) VALUES (?, 1, ?, ?)",
                    (text, sort_order, now_str)
                )
        conn.commit()
        conn.close()
    except Exception as e:
        print("Init ticker_items error:", e)


init_ticker_table()


def seed_reports_sample_data(conn):
    """
    Seeds about 40 past reservations spread over the last 30 days and about 60 search_log rows.
    Only called when search_log table is empty.
    Strictly never writes any city or town name.
    """
    try:
        cursor = conn.cursor()
        now = datetime.now()

        cursor.execute("SELECT id FROM users WHERE role = 'patient'")
        p_rows = cursor.fetchall()
        patient_ids = [r[0] for r in p_rows] if p_rows else [2]

        cursor.execute("""
            SELECT i.pharmacy_id, i.medicine_id, i.price, m.name
            FROM inventory i
            JOIN medicines m ON i.medicine_id = m.id
            JOIN pharmacies p ON i.pharmacy_id = p.id
            WHERE p.status = 'Approved'
        """)
        inv_items = cursor.fetchall()
        if not inv_items:
            return

        # 40 sample reservations over the last 30 days with varied statuses, methods, and values
        specs = [
            # (days_ago, hour, status, pay_method, pay_status, qty)
            (1, 10, "Completed", "Pay online (demo)", "Paid", 2),
            (1, 14, "Completed", "Pay at pharmacy", "Paid", 1),
            (2, 9, "Completed", "Cash on delivery", "Paid", 3),
            (2, 16, "Accepted", "Pay online (demo)", "Unpaid", 1),
            (3, 11, "Ready", "Pay at pharmacy", "Unpaid", 2),
            (3, 15, "Completed", "Pay online (demo)", "Paid", 1),
            (4, 10, "Pending", "Pay at pharmacy", "Unpaid", 1),
            (4, 13, "Out for delivery", "Cash on delivery", "Unpaid", 2),
            (5, 11, "Completed", "Pay at pharmacy", "Paid", 4),
            (5, 17, "Accepted", "Pay online (demo)", "Paid", 2),
            (6, 12, "Completed", "Cash on delivery", "Paid", 1),
            (6, 16, "Rejected", "Pay at pharmacy", "Unpaid", 2),
            (7, 9, "Completed", "Pay online (demo)", "Paid", 1),
            (7, 14, "Pending", "Pay online (demo)", "Unpaid", 1),
            (8, 10, "Completed", "Pay at pharmacy", "Paid", 2),
            (9, 11, "Completed", "Cash on delivery", "Paid", 1),
            (9, 15, "Cancelled", "Pay at pharmacy", "Unpaid", 1),
            (10, 10, "Completed", "Pay online (demo)", "Paid", 3),
            (11, 14, "Completed", "Pay at pharmacy", "Paid", 1),
            (12, 12, "Accepted", "Pay at pharmacy", "Unpaid", 2),
            (12, 16, "Ready", "Pay at pharmacy", "Unpaid", 1),
            (13, 9, "Completed", "Pay online (demo)", "Paid", 2),
            (14, 13, "Completed", "Cash on delivery", "Paid", 1),
            (15, 11, "Completed", "Pay at pharmacy", "Paid", 3),
            (16, 10, "Completed", "Pay online (demo)", "Paid", 1),
            (17, 14, "Rejected", "Pay online (demo)", "Refunded (demo)", 2),
            (18, 9, "Completed", "Pay at pharmacy", "Paid", 2),
            (19, 15, "Completed", "Cash on delivery", "Paid", 1),
            (20, 11, "Ready", "Pay at pharmacy", "Unpaid", 2),
            (21, 10, "Completed", "Pay online (demo)", "Paid", 3),
            (22, 13, "Pending", "Cash on delivery", "Unpaid", 1),
            (23, 16, "Completed", "Pay at pharmacy", "Paid", 1),
            (24, 10, "Completed", "Cash on delivery", "Paid", 2),
            (25, 12, "Completed", "Pay online (demo)", "Paid", 1),
            (26, 9, "Completed", "Pay at pharmacy", "Paid", 3),
            (27, 14, "Cancelled", "Pay online (demo)", "Unpaid", 1),
            (28, 11, "Completed", "Pay at pharmacy", "Paid", 2),
            (28, 15, "Rejected", "Cash on delivery", "Unpaid", 1),
            (29, 10, "Completed", "Cash on delivery", "Paid", 1),
            (29, 16, "Ready", "Pay at pharmacy", "Unpaid", 2),
        ]

        for i, (days_ago, hour, status, pay_method, pay_status, qty) in enumerate(specs):
            item = inv_items[i % len(inv_items)]
            pat_id = patient_ids[i % len(patient_ids)]
            created_dt = now - timedelta(days=days_ago, hours=hour, minutes=(i * 7) % 60)
            created_str = created_dt.strftime("%Y-%m-%d %H:%M:%S")

            delivery_type = "delivery" if pay_method == "Cash on delivery" else ("delivery" if (i % 3 == 0 and pay_method == "Pay online (demo)") else "pickup")
            addr = f"Flat {101 + i}, Rosewood Residency, Central Road" if delivery_type == "delivery" else None
            unit_price = float(item["price"])

            txn_id = None
            paid_at_str = None
            if pay_status == "Paid":
                paid_at_dt = created_dt + timedelta(minutes=15)
                paid_at_str = paid_at_dt.strftime("%Y-%m-%d %H:%M:%S")
                if pay_method == "Pay online (demo)":
                    txn_id = f"DEMO-{uuid.uuid4().hex[:8].upper()}"
            elif pay_status == "Refunded (demo)":
                paid_at_dt = created_dt + timedelta(minutes=10)
                paid_at_str = paid_at_dt.strftime("%Y-%m-%d %H:%M:%S")
                txn_id = f"DEMO-{uuid.uuid4().hex[:8].upper()}"

            rej_reason = "Prescription mismatch or stock unavailable" if status == "Rejected" else None

            cursor.execute("""
                INSERT INTO reservations (
                    patient_id, pharmacy_id, medicine_id, quantity,
                    delivery_type, address, status, prescription_path,
                    prescription_status, doc_check, unit_price, payment_method,
                    payment_status, transaction_id, paid_at, reject_reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 'Not required', 'Not auto-checked', ?, ?, ?, ?, ?, ?, ?)
            """, (
                pat_id, item["pharmacy_id"], item["medicine_id"], qty,
                delivery_type, addr, status, unit_price, pay_method,
                pay_status, txn_id, paid_at_str, rej_reason, created_str
            ))

        # Seed about 60 search_log entries across past 30 days
        search_terms = [
            ("Paracetamol", 1), ("Dolo 650", 2), ("Crocin", 3), ("Calpol", 4),
            ("Azithromycin", 5), ("Azee 500", 7), ("Cetirizine", 8), ("Okacet", 10),
            ("Pantoprazole", 11), ("Pan 40", 12), ("Metformin", 14), ("Glycomet", 15),
            ("Amoxicillin", 16), ("Novamox", 17), ("Ibuprofen", 19), ("Combiflam", 21),
            ("Telmisartan", 23), ("Telma 40", 24), ("Atorvastatin", 25), ("Montair", 28),
            ("Omeprazole", 29), ("Omez", 30), ("Cough Syrup", None), ("Vitamin C", None),
            ("Paracetamol 500mg", 1), ("Dolo 650", 2), ("Azithromycin 500mg", 5),
            ("Pain relief", None), ("Antibiotic", None), ("Cold & fever", None)
        ]

        extended_terms = search_terms + search_terms
        for idx, (term, med_id) in enumerate(extended_terms[:60]):
            day_offset = (idx * 29) // 60
            hr_offset = (idx * 5) % 24
            s_dt = now - timedelta(days=day_offset, hours=hr_offset, minutes=(idx * 11) % 60)
            s_str = s_dt.strftime("%Y-%m-%d %H:%M:%S")
            u_id = patient_ids[idx % len(patient_ids)] if idx % 3 != 0 else None

            cursor.execute("""
                INSERT INTO search_log (user_id, query, medicine_id, created_at)
                VALUES (?, ?, ?, ?)
            """, (u_id, term, med_id, s_str))

        conn.commit()
    except Exception as e:
        print("Seed reports data error:", e)


def init_payment_and_reports_tables():
    """
    Safely adds payment columns to reservations, creates search_log table,
    backfills existing rows with appropriate prices and statuses, and seeds demo data if empty.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()

        # Check and add columns to reservations safely
        cursor.execute("PRAGMA table_info(reservations)")
        cols = [r[1] for r in cursor.fetchall()]

        if "unit_price" not in cols:
            cursor.execute("ALTER TABLE reservations ADD COLUMN unit_price REAL")
        if "payment_method" not in cols:
            cursor.execute("ALTER TABLE reservations ADD COLUMN payment_method TEXT")
        if "payment_status" not in cols:
            cursor.execute("ALTER TABLE reservations ADD COLUMN payment_status TEXT DEFAULT 'Unpaid'")
        if "transaction_id" not in cols:
            cursor.execute("ALTER TABLE reservations ADD COLUMN transaction_id TEXT")
        if "paid_at" not in cols:
            cursor.execute("ALTER TABLE reservations ADD COLUMN paid_at TEXT")

        # Backfill unit_price from inventory or medicines MRP
        cursor.execute("""
            UPDATE reservations
            SET unit_price = COALESCE(
                (SELECT price FROM inventory WHERE inventory.pharmacy_id = reservations.pharmacy_id AND inventory.medicine_id = reservations.medicine_id LIMIT 1),
                (SELECT price_mrp FROM medicines WHERE medicines.id = reservations.medicine_id LIMIT 1),
                25.0
            )
            WHERE unit_price IS NULL
        """)

        # Backfill payment_method
        cursor.execute("""
            UPDATE reservations
            SET payment_method = CASE
                WHEN delivery_type = 'delivery' THEN 'Cash on delivery'
                ELSE 'Pay at pharmacy'
            END
            WHERE payment_method IS NULL
        """)

        # Backfill payment_status
        cursor.execute("""
            UPDATE reservations
            SET payment_status = CASE
                WHEN status IN ('Completed', 'Delivered') THEN 'Paid'
                ELSE 'Unpaid'
            END
            WHERE payment_status IS NULL
        """)

        # Safe search_log table creation
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS search_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                query TEXT NOT NULL,
                medicine_id INTEGER,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id),
                FOREIGN KEY (medicine_id) REFERENCES medicines (id)
            );
        """)
        conn.commit()

        # Seed sample data if search_log is empty
        cursor.execute("SELECT COUNT(*) FROM search_log")
        if cursor.fetchone()[0] == 0:
            seed_reports_sample_data(conn)

        conn.close()
    except Exception as e:
        print("Init payment & reports tables error:", e)


init_payment_and_reports_tables()


def ensure_sample_prescription_exists():
    """
    Ensures static/uploads/sample_prescription.png exists for demo preview.
    """
    sample_file = os.path.join(app.config["UPLOAD_FOLDER"], "sample_prescription.png")
    if not os.path.exists(sample_file):
        try:
            from PIL import ImageDraw
            img = Image.new("RGB", (640, 800), color="#ffffff")
            draw = ImageDraw.Draw(img)
            draw.rectangle([(20, 20), (620, 780)], outline="#0f766e", width=3)
            draw.text((40, 50), "DR. SAMPLE CLINIC & HEALTHCARE", fill="#0f766e")
            draw.text((40, 80), "Medical Registration No: MC-987654", fill="#64748b")
            draw.line([(40, 110), (600, 110)], fill="#cbd5e1", width=2)
            draw.text((40, 130), "Patient Name: Demo Patient", fill="#1e293b")
            draw.text((40, 155), "Age/Gender: 28 / Male", fill="#1e293b")
            draw.text((40, 180), "Date: 2026-10-10", fill="#1e293b")
            draw.line([(40, 210), (600, 210)], fill="#cbd5e1", width=1)
            draw.text((40, 230), "Rx", fill="#0f766e")
            draw.text((70, 280), "1. Dolo 650", fill="#0f172a")
            draw.text((95, 305), "Dosage: 1 tablet after food as needed", fill="#475569")
            draw.text((70, 350), "2. Pan 40", fill="#0f172a")
            draw.text((95, 375), "Dosage: 1 tablet daily empty stomach", fill="#475569")
            draw.line([(380, 640), (580, 640)], fill="#0f172a", width=1)
            draw.text((400, 650), "Dr. S. K. Sharma, M.D.", fill="#0f172a")
            draw.text((410, 670), "(Authorized Physician)", fill="#64748b")
            img.save(sample_file)
        except Exception as e:
            print("Ensure sample prescription error:", e)


ensure_sample_prescription_exists()


def normalize_phone(text):
    """
    Normalizes a phone number string:
    Keeps only digits, then removes a leading 91 or 0 when that leaves exactly 10 digits.
    Returns the 10-digit string or an empty string.
    """
    if not text:
        return ""
    digits = re.sub(r"\D", "", str(text).strip())
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    if len(digits) == 10:
        return digits
    return ""


def init_login_and_phone_digits():
    """
    Safely adds phone_digits column to users, backfills existing users,
    tries to create unique partial index for patients, and creates login_attempts table.
    """
    try:
        conn = get_db()
        cursor = conn.cursor()

        # Safe ALTER TABLE checks for users phone_digits
        cursor.execute("PRAGMA table_info(users)")
        user_cols = [row[1] for row in cursor.fetchall()]
        if "phone_digits" not in user_cols:
            cursor.execute("ALTER TABLE users ADD COLUMN phone_digits TEXT")

        # Backfill phone_digits for all existing users using normalize_phone
        cursor.execute("SELECT id, phone, phone_digits FROM users")
        all_users = cursor.fetchall()
        for u in all_users:
            if not u["phone_digits"]:
                p_dig = normalize_phone(u["phone"])
                cursor.execute("UPDATE users SET phone_digits = ? WHERE id = ?", (p_dig, u["id"]))

        # Try to create unique index on phone_digits for patients only
        try:
            cursor.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_users_patient_phone_digits
                ON users(phone_digits)
                WHERE role = 'patient' AND phone_digits != '' AND phone_digits IS NOT NULL
            """)
        except (sqlite3.OperationalError, sqlite3.IntegrityError) as e:
            cursor.execute("""
                SELECT phone_digits, COUNT(*) as cnt, GROUP_CONCAT(name) as names
                FROM users
                WHERE role = 'patient' AND phone_digits != '' AND phone_digits IS NOT NULL
                GROUP BY phone_digits
                HAVING cnt > 1
            """)
            shared = cursor.fetchall()
            for row in shared:
                print(f"Notice: Patients sharing phone number {row['phone_digits']}: {row['names']}")
            print("Skipping unique index on users(phone_digits):", e)

        # Login attempts table for guessing protection
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT NOT NULL,
            attempted_at TEXT NOT NULL
        );
        """)

        conn.commit()
        conn.close()
    except Exception as e:
        print("Init login & phone_digits error:", e)


init_login_and_phone_digits()


def check_stock_alert(db, pharmacy_id, medicine_id):
    """
    Checks stock quantity for a medicine and manages low/out alerts:
    - quantity == 0: notify 'Out of stock: <medicine>'
    - 1 <= quantity <= 9: notify 'Low stock: <medicine> has only N units left'
    - If active alert of that same type already exists, do not notify again
    - When quantity >= 10, delete active alerts so it can alert again later
    - Uses db connection passed by caller without auto-commit
    """
    try:
        cursor = db.cursor()
        cursor.execute("SELECT user_id FROM pharmacies WHERE id = ?", (pharmacy_id,))
        ph_row = cursor.fetchone()
        if not ph_row:
            return
        user_id = ph_row["user_id"]

        cursor.execute("""
            SELECT i.quantity, m.name as medicine_name
            FROM inventory i
            JOIN medicines m ON i.medicine_id = m.id
            WHERE i.pharmacy_id = ? AND i.medicine_id = ?
        """, (pharmacy_id, medicine_id))
        inv_row = cursor.fetchone()
        if not inv_row:
            return

        qty = inv_row["quantity"]
        med_name = inv_row["medicine_name"]
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if qty >= 10:
            cursor.execute("""
                DELETE FROM stock_alerts
                WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type IN ('low', 'out')
            """, (pharmacy_id, medicine_id))
        elif qty == 0:
            cursor.execute("""
                SELECT id FROM stock_alerts
                WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type = 'out'
            """, (pharmacy_id, medicine_id))
            if not cursor.fetchone():
                cursor.execute("""
                    DELETE FROM stock_alerts
                    WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type = 'low'
                """, (pharmacy_id, medicine_id))
                cursor.execute("""
                    INSERT INTO stock_alerts (pharmacy_id, medicine_id, alert_type, created_at)
                    VALUES (?, ?, 'out', ?)
                """, (pharmacy_id, medicine_id, created_at))
                add_notification(db, user_id, f"Out of stock: {med_name}", "/pharmacy/inventory")
        elif 1 <= qty <= 9:
            cursor.execute("""
                SELECT id FROM stock_alerts
                WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type = 'low'
            """, (pharmacy_id, medicine_id))
            if not cursor.fetchone():
                cursor.execute("""
                    DELETE FROM stock_alerts
                    WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type = 'out'
                """, (pharmacy_id, medicine_id))
                cursor.execute("""
                    INSERT INTO stock_alerts (pharmacy_id, medicine_id, alert_type, created_at)
                    VALUES (?, ?, 'low', ?)
                """, (pharmacy_id, medicine_id, created_at))
                add_notification(db, user_id, f"Low stock: {med_name} has only {qty} units left", "/pharmacy/inventory")
    except Exception as e:
        print("Stock alert check error:", e)


def check_expiry_alerts(db, pharmacy_id):
    """
    Checks stock rows for medicines expiring within 30 days or expired.
    Runs at most once per day per pharmacy.
    """
    try:
        cursor = db.cursor()
        cursor.execute("SELECT user_id, last_expiry_check FROM pharmacies WHERE id = ?", (pharmacy_id,))
        ph_row = cursor.fetchone()
        if not ph_row:
            return

        today_str = datetime.now().strftime("%Y-%m-%d")
        if ph_row["last_expiry_check"] == today_str:
            return  # Already performed today

        user_id = ph_row["user_id"]
        today = datetime.now().date()
        thirty_days = today + timedelta(days=30)
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        cursor.execute("""
            SELECT i.medicine_id, i.expiry_date, m.name as medicine_name
            FROM inventory i
            JOIN medicines m ON i.medicine_id = m.id
            WHERE i.pharmacy_id = ?
        """, (pharmacy_id,))
        rows = cursor.fetchall()

        for r in rows:
            try:
                exp_date = datetime.strptime(r["expiry_date"], "%Y-%m-%d").date()
            except Exception:
                continue

            if exp_date <= thirty_days:
                cursor.execute("""
                    SELECT id FROM stock_alerts
                    WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type = 'expiry'
                """, (pharmacy_id, r["medicine_id"]))
                if not cursor.fetchone():
                    cursor.execute("""
                        INSERT INTO stock_alerts (pharmacy_id, medicine_id, alert_type, created_at)
                        VALUES (?, ?, 'expiry', ?)
                    """, (pharmacy_id, r["medicine_id"], created_at))

                    if exp_date < today:
                        msg = f"Expired: {r['medicine_name']} on {r['expiry_date']}"
                    else:
                        msg = f"Expiring soon: {r['medicine_name']} on {r['expiry_date']}"
                    add_notification(db, user_id, msg, "/pharmacy/inventory")
            else:
                cursor.execute("""
                    DELETE FROM stock_alerts
                    WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type = 'expiry'
                """, (pharmacy_id, r["medicine_id"]))

        cursor.execute("UPDATE pharmacies SET last_expiry_check = ? WHERE id = ?", (today_str, pharmacy_id))
        db.commit()
    except Exception as e:
        print("Expiry alert check error:", e)


def clean_phone(number):
    """
    Removes spaces, dashes, brackets, and a leading 0, and adds +91 if the number has 10 digits.
    Returns +91XXXXXXXXXX or None if empty or invalid.
    """
    if not number:
        return None
    cleaned = re.sub(r"[\s\-\(\)\[\]]", "", str(number).strip())
    if cleaned.startswith("+91"):
        digits = cleaned[3:]
    elif cleaned.startswith("91") and len(cleaned) == 12:
        digits = cleaned[2:]
    elif cleaned.startswith("0"):
        digits = cleaned[1:]
    else:
        digits = cleaned
    digits = re.sub(r"\D", "", digits)
    if len(digits) == 10:
        return f"+91{digits}"
    return None


def clean_phone_number(phone):
    return clean_phone(phone)


@app.template_filter("clean_phone")
def clean_phone_filter(phone):
    return clean_phone(phone)


def find_user_by_identifier(db, identifier):
    """
    Looks up a user by email or phone number.
    1. Trim spaces. If the text contains "@", treat it as an email: lowercase it and look up the user by email.
       This works for ALL roles (patient, pharmacy, admin).
    2. Otherwise treat it as a phone number: keep only the digits, then remove a leading 91 or 0 when that leaves exactly 10 digits.
       If the result is not 10 digits, returns None.
    3. A valid phone number is looked up ONLY among users with role "patient".
    """
    ident = (identifier or "").strip()
    cursor = db.cursor()
    if "@" in ident:
        email = ident.lower()
        cursor.execute("SELECT * FROM users WHERE LOWER(email) = ?", (email,))
        return cursor.fetchone()

    digits = normalize_phone(ident)
    if not digits:
        return None

    cursor.execute("SELECT * FROM users WHERE phone_digits = ? AND role = 'patient'", (digits,))
    return cursor.fetchone()


def update_patient_phone(db, user_id, new_phone):
    """
    Safely updates patient phone and phone_digits with uniqueness and Indian mobile format checks.
    """
    digits = normalize_phone(new_phone)
    if not digits or digits[0] not in ('6', '7', '8', '9'):
        raise ValueError("Please enter a valid 10-digit Indian mobile number (starting with 6, 7, 8 or 9).")
    cursor = db.cursor()
    cursor.execute("""
        SELECT id FROM users
        WHERE phone_digits = ? AND role = 'patient' AND id != ?
    """, (digits, user_id))
    if cursor.fetchone():
        raise ValueError("This phone number is already registered. Please sign in.")
    cursor.execute("""
        UPDATE users
        SET phone = ?, phone_digits = ?
        WHERE id = ? AND role = 'patient'
    """, (new_phone, digits, user_id))


def get_unread_count(db, user_id):
    """
    Returns unread notifications count for a user using ONE single source of truth.
    """
    if not user_id:
        return 0
    try:
        cursor = db.cursor()
        cursor.execute("SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND is_read = 0", (user_id,))
        row = cursor.fetchone()
        return row["c"] if row else 0
    except Exception:
        return 0


def get_total_notifications_count(db, user_id):
    """
    Returns total count of notifications for a user.
    """
    if not user_id:
        return 0
    try:
        cursor = db.cursor()
        cursor.execute("SELECT COUNT(*) AS c FROM notifications WHERE user_id = ?", (user_id,))
        row = cursor.fetchone()
        return row["c"] if row else 0
    except Exception:
        return 0


def list_notifications(db, user_id, filter="all", offset=0, limit=20):
    """
    Lists notifications for user with optional filter ('all' or 'unread'), offset and limit.
    Always newest first (ORDER BY id DESC).
    """
    if not user_id:
        return []
    cursor = db.cursor()
    if filter == "unread":
        cursor.execute("""
            SELECT id, user_id, message, link, is_read, created_at, reservation_id
            FROM notifications
            WHERE user_id = ? AND is_read = 0
            ORDER BY id DESC
            LIMIT ? OFFSET ?
        """, (user_id, limit, offset))
    else:
        cursor.execute("""
            SELECT id, user_id, message, link, is_read, created_at, reservation_id
            FROM notifications
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT ? OFFSET ?
        """, (user_id, limit, offset))
    return cursor.fetchall()


def add_notification(db, user_id, message, link, reservation_id=None):
    """
    Inserts an in-app notification for a user.
    Uses caller's connection and does NOT commit.
    Skips creating if the same user has an UNREAD notification with same message and link in the last 60 seconds.
    """
    try:
        cursor = db.cursor()
        cutoff_time = (datetime.now() - timedelta(seconds=60)).strftime("%Y-%m-%d %H:%M:%S")
        if link:
            cursor.execute("""
                SELECT id FROM notifications
                WHERE user_id = ? AND message = ? AND link = ? AND is_read = 0 AND created_at >= ?
                LIMIT 1
            """, (user_id, message, link, cutoff_time))
        else:
            cursor.execute("""
                SELECT id FROM notifications
                WHERE user_id = ? AND message = ? AND (link IS NULL OR link = '') AND is_read = 0 AND created_at >= ?
                LIMIT 1
            """, (user_id, message, cutoff_time))

        if cursor.fetchone():
            return  # Skip duplicate within 60 seconds

        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""
            INSERT INTO notifications (user_id, message, link, is_read, created_at, reservation_id)
            VALUES (?, ?, ?, 0, ?, ?)
        """, (user_id, message, link, created_at, reservation_id))
    except Exception as e:
        print("Notification error:", e)


def clear_earlier_order_notifications(db, reservation_id):
    """
    When an order becomes Completed, Rejected, Cancelled or Expired, mark every
    EARLIER notification about that order as read, for both patient and pharmacy.
    """
    if not reservation_id:
        return
    try:
        cursor = db.cursor()
        cursor.execute("""
            UPDATE notifications
            SET is_read = 1
            WHERE reservation_id = ? AND is_read = 0
        """, (reservation_id,))
    except Exception as e:
        print("Clear earlier order notifications error:", e)


def run_notification_cleanup(db, user_id):
    """
    Automatic cleanup: delete read notifications older than 30 days and any notification older than 90 days.
    Runs at most once per day per user when opening Notifications page or signing in.
    Never run inside /api/notifications.
    """
    if not user_id:
        return
    try:
        today_str = datetime.now().strftime("%Y-%m-%d")
        cursor = db.cursor()
        cursor.execute("SELECT last_cleanup FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        if row and row["last_cleanup"] == today_str:
            return  # Already ran cleanup today for this user

        cutoff_30d = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
        cutoff_90d = (datetime.now() - timedelta(days=90)).strftime("%Y-%m-%d %H:%M:%S")

        cursor.execute("""
            DELETE FROM notifications
            WHERE user_id = ? AND (
                (is_read = 1 AND created_at < ?) OR
                (created_at < ?)
            )
        """, (user_id, cutoff_30d, cutoff_90d))

        cursor.execute("UPDATE users SET last_cleanup = ? WHERE id = ?", (today_str, user_id))
        db.commit()
    except Exception as e:
        db.rollback()
        print("Notification cleanup error:", e)


@app.context_processor
def inject_notifications():
    """
    Context processor: Injects unread_notifications_count on every page using get_unread_count.
    """
    unread = 0
    if session.get("user_id"):
        try:
            conn = get_db()
            unread = get_unread_count(conn, session["user_id"])
        except Exception:
            unread = 0
    return {"unread_notifications_count": unread}



@app.context_processor
def inject_admin_badges():
    """
    Context processor: Injects open_tickets_count and pending_applications_count
    so admin sidebar and header badges update automatically.
    """
    open_tickets = 0
    pending_apps = 0
    if session.get("role") == "admin":
        try:
            conn = get_db()
            row = conn.execute("SELECT COUNT(*) AS c FROM support_tickets WHERE status = 'Open'").fetchone()
            if row:
                open_tickets = row["c"]
            row_p = conn.execute("SELECT COUNT(*) AS c FROM pharmacies WHERE status = 'Pending'").fetchone()
            if row_p:
                pending_apps = row_p["c"]
        except Exception:
            open_tickets = 0
            pending_apps = 0
    return {
        "open_tickets_count": open_tickets,
        "pending_applications_count": pending_apps
    }


# Support contact number configuration
SUPPORT_WHATSAPP = os.environ.get("SUPPORT_WHATSAPP", "")


def whatsapp_link(phone, text=""):
    """
    Builds a sanitized wa.me link with optional pre-filled text.
    """
    if not phone:
        return ""
    cp = clean_phone(phone)
    if not cp:
        return ""
    digits = cp.replace("+", "")
    import urllib.parse
    link = f"https://wa.me/{digits}"
    if text:
        link += f"?text={urllib.parse.quote(text)}"
    return link


@app.template_filter("whatsapp_link")
def whatsapp_link_filter(phone, text=""):
    return whatsapp_link(phone, text)


def get_app_setting(db, key, default=None):
    """
    Reads a string setting from app_settings table.
    """
    try:
        row = db.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default
    except Exception:
        return default


def set_app_setting(db, key, value):
    """
    Saves a string setting into app_settings table.
    """
    try:
        db.execute("""
            INSERT INTO app_settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """, (key, str(value)))
        db.commit()
    except Exception as e:
        db.rollback()
        raise e


@app.context_processor
def inject_ticker():
    """
    Context processor: Injects admin-controlled ticker messages, speed,
    show_ticker flag, SUPPORT_WHATSAPP, and whatsapp_link helper into all templates.
    """
    ticker_messages = []
    ticker_speed = "normal"
    show_ticker = False
    try:
        conn = get_db()
        cursor = conn.cursor()
        enabled = get_app_setting(conn, "ticker_enabled", "1")
        ticker_speed = get_app_setting(conn, "ticker_speed", "normal")
        if ticker_speed not in ("slow", "normal", "fast"):
            ticker_speed = "normal"

        if enabled == "1":
            cursor.execute("SELECT text FROM ticker_items WHERE is_active = 1 ORDER BY sort_order ASC, id ASC")
            ticker_messages = [row[0] for row in cursor.fetchall()]
            show_ticker = len(ticker_messages) > 0
    except Exception:
        pass

    return {
        "ticker_messages": ticker_messages,
        "ticker_items": ticker_messages,
        "ticker_speed": ticker_speed,
        "show_ticker": show_ticker,
        "SUPPORT_WHATSAPP": SUPPORT_WHATSAPP,
        "whatsapp_link": whatsapp_link,
    }


def allowed_file(filename):
    """
    Check if the uploaded file has an allowed extension (.png, .jpg, .jpeg, .pdf).
    """
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def haversine_distance(lat1, lon1, lat2, lon2):
    """
    Calculate the geographical distance (in kilometers) between two GPS points
    using the Haversine formula.
    """
    R = 6371.0  # Earth's radius in kilometers
    dlat = math.radians(lat2 - lat1)
    dlon = math.radians(lon2 - lon1)
    a = (math.sin(dlat / 2) ** 2 +
         math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) *
         math.sin(dlon / 2) ** 2)
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return R * c


def check_expired_reservations(db=None):
    """
    Checks for pending/accepted/ready reservations older than 2 hours and marks them 'Expired'.
    Restores inventory and notifies patients.
    Runs only on reservation list pages and dashboards.
    """
    if db is None:
        db = get_db()
    try:
        cursor = db.cursor()
        two_hours_ago = (datetime.now() - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")

        # 1. Return stock for accepted/ready reservations that expired
        cursor.execute("""
            SELECT pharmacy_id, medicine_id, quantity
            FROM reservations
            WHERE status IN ('Accepted', 'Ready') AND created_at < ?
        """, (two_hours_ago,))
        for item in cursor.fetchall():
            cursor.execute("""
                UPDATE inventory
                SET quantity = quantity + ?
                WHERE pharmacy_id = ? AND medicine_id = ?
            """, (item["quantity"], item["pharmacy_id"], item["medicine_id"]))
            check_stock_alert(db, item["pharmacy_id"], item["medicine_id"])

        # 2. Notify patients and clear earlier alerts
        cursor.execute("""
            SELECT r.id, r.patient_id, m.name as medicine_name
            FROM reservations r
            JOIN medicines m ON r.medicine_id = m.id
            WHERE r.status IN ('Pending', 'Accepted', 'Ready') AND r.created_at < ?
        """, (two_hours_ago,))
        for exp_item in cursor.fetchall():
            clear_earlier_order_notifications(db, exp_item["id"])
            add_notification(db, exp_item["patient_id"], f"Your reservation for {exp_item['medicine_name']} expired", "/my-reservations", reservation_id=exp_item["id"])

        # 3. Mark all reservations past 2 hours as 'Expired'
        cursor.execute("""
            UPDATE reservations
            SET status = 'Expired'
            WHERE status IN ('Pending', 'Accepted', 'Ready') AND created_at < ?
        """, (two_hours_ago,))

        db.commit()
    except Exception as e:
        print("Expiry check error:", e)


def ensure_pdf_preview(pdf_filename):
    """
    Ensures a PNG preview exists for the given PDF prescription.
    Renders page 1 to about 900 px wide and saves it next to the PDF with a uuid name.
    Returns (preview_filename, page_count).
    """
    if not fitz or not pdf_filename:
        return None, 1
    pdf_path = os.path.join(app.config["UPLOAD_FOLDER"], pdf_filename)
    if not os.path.exists(pdf_path):
        return None, 1
    try:
        doc = fitz.open(pdf_path)
        if doc.page_count == 0:
            doc.close()
            return None, 0
        p_cnt = doc.page_count
        first_page = doc[0]
        p_width = first_page.rect.width
        scale = (900.0 / p_width) if p_width > 0 else 1.0
        mat = fitz.Matrix(scale, scale)
        pix = first_page.get_pixmap(matrix=mat)
        preview_name = f"rx_prev_{uuid.uuid4().hex}.png"
        preview_path = os.path.join(app.config["UPLOAD_FOLDER"], preview_name)
        pix.save(preview_path)
        doc.close()
        return preview_name, p_cnt
    except Exception as e:
        print("PDF render failure in ensure_pdf_preview:", e)
        return None, 1


def validate_and_save_prescription(file_obj, user_id=None):
    """
    Server-side validation for prescription files:
    - Allowed extensions: JPG, PNG, WEBP, BMP, TIFF, PDF
    - Max size: 10 MB
    - Images: Pillow Image.open + verify
    - PDFs: starts with %PDF magic bytes, opens with pymupdf, max 5 pages
    - Renders page 1 preview for PDFs
    - Random UUID filename
    """
    if not file_obj or not file_obj.filename:
        return None, "Please upload a valid prescription file (JPG, PNG, WEBP, BMP, TIFF, PDF, up to 10 MB)."

    ext = file_obj.filename.rsplit(".", 1)[-1].lower() if "." in file_obj.filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        _log_blocked_upload(user_id, "Invalid file format")
        return None, "Please upload a valid prescription file (JPG, PNG, WEBP, BMP, TIFF, PDF, up to 10 MB)."

    try:
        content = file_obj.read()
    except Exception as e:
        print("File read error:", e)
        _log_blocked_upload(user_id, "File read error")
        return None, "Please upload a valid prescription file (JPG, PNG, WEBP, BMP, TIFF, PDF, up to 10 MB)."

    if len(content) == 0 or len(content) > 10 * 1024 * 1024:
        _log_blocked_upload(user_id, "File too large")
        return None, "Please upload a valid prescription file (JPG, PNG, WEBP, BMP, TIFF, PDF, up to 10 MB)."

    if ext == "pdf":
        if not content.startswith(b"%PDF"):
            print("PDF failure: Missing %PDF magic bytes")
            _log_blocked_upload(user_id, "Invalid PDF")
            return None, "This PDF cannot be opened. Please upload a different file."

        if fitz is None:
            print("pymupdf import failure: fitz library not available")
            return None, "This PDF cannot be opened. Please upload a different file."

        try:
            doc = fitz.open(stream=content, filetype="pdf")
        except Exception as e:
            print("PDF corrupt/open failure:", e)
            _log_blocked_upload(user_id, "Corrupt PDF")
            return None, "This PDF cannot be opened. Please upload a different file."

        if doc.is_encrypted or doc.needs_pass:
            print("PDF failure: Password-protected PDF")
            doc.close()
            _log_blocked_upload(user_id, "Password-protected PDF")
            return None, "This PDF cannot be opened. Please upload a different file."

        if doc.page_count == 0:
            print("PDF failure: Empty PDF (0 pages)")
            doc.close()
            _log_blocked_upload(user_id, "Empty PDF")
            return None, "This PDF cannot be opened. Please upload a different file."

        if doc.page_count > 5:
            doc.close()
            return None, "Please upload a PDF with at most 5 pages."

        safe_name = f"rx_{uuid.uuid4().hex}.pdf"
        saved_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
        try:
            with open(saved_path, "wb") as f:
                f.write(content)
        except Exception as e:
            print("File save failure:", e)
            doc.close()
            return None, "Error saving file on server."

        # Generate page 1 preview (~900 px wide)
        try:
            first_page = doc[0]
            p_width = first_page.rect.width
            scale = (900.0 / p_width) if p_width > 0 else 1.0
            mat = fitz.Matrix(scale, scale)
            pix = first_page.get_pixmap(matrix=mat)
            preview_name = f"rx_prev_{uuid.uuid4().hex}.png"
            preview_path = os.path.join(app.config["UPLOAD_FOLDER"], preview_name)
            pix.save(preview_path)
        except Exception as e:
            print("PDF render failure in validate_and_save_prescription:", e)

        doc.close()
        return safe_name, None
    else:
        try:
            img = Image.open(io.BytesIO(content))
            img.verify()
        except Exception as e:
            print("Image verify failure:", e)
            _log_blocked_upload(user_id, "Corrupt image")
            return None, "Please upload a valid prescription file (JPG, PNG, WEBP, BMP, TIFF, PDF, up to 10 MB)."

        safe_name = f"rx_{uuid.uuid4().hex}.{ext}"
        saved_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
        try:
            with open(saved_path, "wb") as f:
                f.write(content)
        except Exception as e:
            print("File save failure:", e)
            return None, "Error saving file on server."

        return safe_name, None


def _log_blocked_upload(user_id, reason="Invalid file"):
    """
    Logs invalid/blocked file upload attempts.
    """
    try:
        db = get_db()
        cursor = db.cursor()
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""
            INSERT INTO blocked_uploads (user_id, reason, created_at)
            VALUES (?, ?, ?)
        """, (user_id, reason, created_at))
        db.commit()
    except Exception:
        pass


# ==============================================================================
# 2. AUTHENTICATION ROUTES (LOGIN, REGISTER, LOGOUT)
# ==============================================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    """
    Single unified login page for Patients, Pharmacy Owners, and Admin.
    Patients can sign in with email OR 10-digit phone number.
    Pharmacy owners and admin sign in with email only.
    Checks password and redirects the user according to their role.
    """
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        if not identifier or not password:
            flash("Invalid email, phone number or password.", "danger")
            return redirect(url_for("login"))

        conn = get_db()
        cursor = conn.cursor()

        # Check rate limiting: 5 failed attempts in the last 10 minutes
        cutoff = (datetime.now() - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        phone_norm = normalize_phone(identifier) if "@" not in identifier else ""
        cursor.execute("""
            SELECT COUNT(*) FROM login_attempts
            WHERE (LOWER(identifier) = LOWER(?) OR (? != '' AND identifier = ?))
            AND attempted_at >= ?
        """, (identifier, phone_norm, phone_norm, cutoff))
        attempt_count = cursor.fetchone()[0]

        if attempt_count >= 5:
            flash("Too many attempts. Please try again in 10 minutes.", "danger")
            return redirect(url_for("login"))

        # Identifier format validation
        if "@" not in identifier:
            if not phone_norm:
                flash("Please enter a valid email or 10-digit phone number.", "warning")
                return redirect(url_for("login"))

        user = find_user_by_identifier(conn, identifier)

        if user and check_password_hash(user["password"], password):
            # Successful login: clear login attempts for this identifier
            cursor.execute("""
                DELETE FROM login_attempts
                WHERE LOWER(identifier) = LOWER(?) OR (? != '' AND identifier = ?)
            """, (identifier, phone_norm, phone_norm))
            conn.commit()

            # Automatic cleanup of notifications on sign-in (at most once per day)
            run_notification_cleanup(conn, user["id"])

            # Set 8-hour permanent session lifetime
            session.permanent = True

            # If the user is a pharmacy owner, check their approval status
            if user["role"] == "pharmacy":
                cursor.execute("SELECT * FROM pharmacies WHERE user_id = ?", (user["id"],))
                pharmacy = cursor.fetchone()

                if not pharmacy:
                    flash("Pharmacy record not found for this account.", "danger")
                    return redirect(url_for("login"))

                if pharmacy["status"] == "Suspended":
                    flash("Your pharmacy account has been suspended by the admin. Please contact support.", "danger")
                    return redirect(url_for("login"))

                session["user_id"] = user["id"]
                session["user_name"] = user["name"]
                session["role"] = user["role"]
                session["pharmacy_id"] = pharmacy["id"]
                session["pharmacy_status"] = pharmacy["status"]

                if pharmacy["status"] in ["Pending", "Rejected"]:
                    flash(f"Application Status: {pharmacy['status']}. You can review your details and contact support below.", "info")
                    return redirect(url_for("pharmacy_application_status"))

                flash(f"Welcome back, {pharmacy['name']}!", "success")
                return redirect(url_for("pharmacy_dashboard"))

            # Session variables for patients and admin
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["role"] = user["role"]

            flash(f"Welcome back, {user['name']}!", "success")

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))
            else:
                return redirect(url_for("home"))

        # Failed login attempt: record attempt and show unified message
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        record_id = phone_norm if phone_norm else identifier
        cursor.execute("""
            INSERT INTO login_attempts (identifier, attempted_at)
            VALUES (?, ?)
        """, (record_id, now_str))
        conn.commit()

        flash("Invalid email, phone number or password.", "danger")
        return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    """
    Patient self-registration page.
    Validates email and Indian mobile number (10 digits starting with 6, 7, 8, 9).
    Checks for duplicates among existing patients.
    Creates a new user record with role 'patient' and logs them in.
    """
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        if not name or not email or not phone or not password:
            flash("Please fill in all required fields.", "warning")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must be at least 8 characters long.", "warning")
            return redirect(url_for("register"))

        phone_digits = normalize_phone(phone)
        if not phone_digits or phone_digits[0] not in ('6', '7', '8', '9'):
            flash("Please enter a valid 10-digit Indian mobile number (starting with 6, 7, 8 or 9).", "warning")
            return redirect(url_for("register"))

        db = get_db()
        cursor = db.cursor()

        # Reject an email that already belongs to another patient
        cursor.execute("SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (email,))
        if cursor.fetchone():
            flash("This email is already registered. Please sign in.", "warning")
            return redirect(url_for("login"))

        # Reject a phone number that already belongs to another patient
        cursor.execute("SELECT id FROM users WHERE phone_digits = ? AND role = 'patient'", (phone_digits,))
        if cursor.fetchone():
            flash("This phone number is already registered. Please sign in.", "warning")
            return redirect(url_for("login"))

        try:
            hashed_pwd = generate_password_hash(password)
            cursor.execute("""
                INSERT INTO users (name, email, password, role, phone, phone_digits)
                VALUES (?, ?, ?, 'patient', ?, ?)
            """, (name, email.lower(), hashed_pwd, phone, phone_digits))
            user_id = cursor.lastrowid
            db.commit()

            # Log the newly registered patient in
            session.permanent = True
            session["user_id"] = user_id
            session["user_name"] = name
            session["role"] = "patient"

            flash("Account created successfully! Welcome to MediFind.", "success")
            return redirect(url_for("home"))
        except Exception as e:
            db.rollback()
            print("Registration error:", e)
            flash("Something went wrong, please try again", "danger")
            return redirect(url_for("register"))

    return render_template("register.html")


@app.route("/logout")
def logout():
    """
    Logs out the current user and clears session state.
    """
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("login"))


# ==============================================================================
# IN-APP NOTIFICATIONS (FEATURE 1)
# ==============================================================================

@app.route("/notifications")
def notifications():
    """
    Notifications page: Lists notifications for current user, newest first.
    Strictly checks user_id so users can only view their own notifications.
    Supports 'All' and 'Unread' tabs, 20 items per page with Load More.
    Prints debug line to terminal once when opened.
    """
    if "user_id" not in session:
        flash("Please log in to view your notifications.", "warning")
        return redirect(url_for("login"))

    user_id = session["user_id"]
    db = get_db()

    # Run automatic cleanup (read >30d, all >90d) at most once per day per user
    run_notification_cleanup(db, user_id)

    filter_type = request.args.get("filter", "all").lower()
    if filter_type not in ["all", "unread"]:
        filter_type = "all"

    unread_count = get_unread_count(db, user_id)
    total_count = get_total_notifications_count(db, user_id)

    # Print debug line to terminal once when Notifications page opens
    print(f"notifications debug: user {user_id}, unread {unread_count}, total {total_count}")

    user_notifications = list_notifications(db, user_id, filter=filter_type, offset=0, limit=20)
    has_more = len(list_notifications(db, user_id, filter=filter_type, offset=20, limit=1)) > 0

    return render_template(
        "notifications.html",
        notifications=user_notifications,
        unread_count=unread_count,
        total_count=total_count,
        current_filter=filter_type,
        has_more=has_more
    )


@app.route("/notifications/read/<int:notification_id>")
def read_notification(notification_id):
    """
    Marks a notification as read and redirects to its link.
    Checks user_id to ensure ownership.
    """
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT link FROM notifications
        WHERE id = ? AND user_id = ?
    """, (notification_id, session["user_id"]))
    row = cursor.fetchone()

    target_link = row["link"] if row and row["link"] else url_for("notifications")
    if not is_safe_url(target_link):
        target_link = url_for("notifications")
    if row:
        try:
            cursor.execute("""
                UPDATE notifications
                SET is_read = 1
                WHERE id = ? AND user_id = ?
            """, (notification_id, session["user_id"]))
            db.commit()
        except Exception:
            db.rollback()

    return redirect(target_link)


@app.route("/notifications/mark-all-read", methods=["GET", "POST"])
def mark_all_notifications_read():
    """
    Marks all notifications for the current user as read.
    """
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("""
            UPDATE notifications
            SET is_read = 1
            WHERE user_id = ?
        """, (session["user_id"],))
        db.commit()
        flash("All notifications marked as read.", "info")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("notifications"))


@app.route("/notifications/clear-read", methods=["POST"])
def clear_read_notifications():
    """
    Deletes all read notifications for current user with confirmation.
    """
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("DELETE FROM notifications WHERE user_id = ? AND is_read = 1", (session["user_id"],))
        db.commit()
        flash("All read notifications have been deleted.", "info")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("notifications"))


@app.route("/api/notifications")
def api_notifications():
    """
    Live notifications endpoint for logged-in user.
    Returns JSON with unread count and 10 newest notifications for the navbar bell preview.
    Strictly read-only: no writes, no cleanup sweeps, no DB mutations.
    """
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"unread_count": 0, "notifications": []})

    db = get_db()
    unread_count = get_unread_count(db, user_id)
    rows = list_notifications(db, user_id, filter="all", offset=0, limit=10)

    notifications_data = [
        {
            "id": r["id"],
            "message": r["message"],
            "link": r["link"] or "#",
            "is_read": r["is_read"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]

    return jsonify({
        "unread_count": unread_count,
        "notifications": notifications_data
    })


@app.route("/api/notifications/list")
def api_notifications_list():
    """
    Read-only pagination endpoint for the Notifications page 'Load more' button.
    Returns 20 notifications at offset and has_more flag.
    """
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"notifications": [], "has_more": False}), 401

    filter_type = request.args.get("filter", "all").lower()
    if filter_type not in ["all", "unread"]:
        filter_type = "all"

    try:
        offset = int(request.args.get("offset", 0))
    except (ValueError, TypeError):
        offset = 0

    limit = 20
    db = get_db()
    rows = list_notifications(db, user_id, filter=filter_type, offset=offset, limit=limit)
    has_more = len(list_notifications(db, user_id, filter=filter_type, offset=offset + limit, limit=1)) > 0

    items = []
    for r in rows:
        items.append({
            "id": r["id"],
            "message": r["message"],
            "link": r["link"] or "#",
            "is_read": r["is_read"],
            "created_at": r["created_at"],
            "group": notif_group_filter(r["created_at"]),
            "time_ago": time_ago_filter(r["created_at"]),
            "type": notif_type_filter(r["message"], r["link"])
        })

    return jsonify({
        "notifications": items,
        "has_more": has_more
    })


@app.route("/api/notifications/<int:notification_id>/read", methods=["POST"])
def api_mark_notification_read(notification_id):
    """
    Marks a single notification as read via fetch POST.
    Checks that the notification belongs to the logged-in user before changing it.
    """
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Unauthorized"}), 401

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM notifications WHERE id = ? AND user_id = ?", (notification_id, user_id))
    notif = cursor.fetchone()

    if not notif:
        return jsonify({"success": False, "error": "Not found"}), 404

    try:
        cursor.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?", (notification_id, user_id))
        db.commit()
    except Exception:
        db.rollback()
        return jsonify({"success": False, "error": "Update failed"}), 500

    unread_count = get_unread_count(db, user_id)
    total_count = get_total_notifications_count(db, user_id)

    return jsonify({"success": True, "unread_count": unread_count, "total_count": total_count})


@app.route("/api/notifications/<int:notification_id>/delete", methods=["POST"])
def api_delete_notification(notification_id):
    """
    Deletes only that single notification via fetch POST.
    Checks that the notification belongs to the logged-in user.
    Never touches order or any other data.
    """
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"success": False, "error": "Unauthorized"}), 401

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM notifications WHERE id = ? AND user_id = ?", (notification_id, user_id))
    notif = cursor.fetchone()

    if not notif:
        return jsonify({"success": False, "error": "Not found"}), 404

    try:
        cursor.execute("DELETE FROM notifications WHERE id = ? AND user_id = ?", (notification_id, user_id))
        db.commit()
    except Exception:
        db.rollback()
        return jsonify({"success": False, "error": "Delete failed"}), 500

    unread_count = get_unread_count(db, user_id)
    total_count = get_total_notifications_count(db, user_id)

    return jsonify({"success": True, "unread_count": unread_count, "total_count": total_count})


# ==============================================================================
# 3. PHARMACY ONBOARDING & APPLICATION
# ==============================================================================

@app.route("/pharmacy/apply", methods=["GET", "POST"])
def pharmacy_apply():
    """
    Pharmacy Application Page.
    Owners submit store details, license certificate, and GPS coordinates.
    Status starts as 'Pending' until approved by Admin.
    """
    if request.method == "POST":
        pharmacy_name = request.form.get("pharmacy_name", "").strip()
        owner_name = request.form.get("owner_name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        address = request.form.get("address", "").strip()
        license_no = request.form.get("license_no", "").strip()
        gst_no = request.form.get("gst_no", "").strip()
        lat = float(request.form.get("lat", 21.3500))
        lng = float(request.form.get("lng", 74.8800))
        password = request.form.get("password", "")

        if len(password) < 8:
            flash("Password must be at least 8 characters long.", "warning")
            return redirect(url_for("pharmacy_apply"))

        db = get_db()
        cursor = db.cursor()

        # Check for existing email
        cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
        if cursor.fetchone():
            flash("An account with this email already exists. Please use another email.", "warning")
            return redirect(url_for("pharmacy_apply"))

        # Handle uploaded license document with server checks
        doc_filename = None
        if "license_doc" in request.files:
            file = request.files["license_doc"]
            if file and file.filename:
                ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
                if ext in ALLOWED_EXTENSIONS:
                    try:
                        content = file.read()
                    except Exception:
                        content = b""
                    if 0 < len(content) <= 10 * 1024 * 1024:
                        valid_header = False
                        if ext == "pdf":
                            if content.startswith(b"%PDF"):
                                valid_header = True
                        else:
                            try:
                                v_img = Image.open(io.BytesIO(content))
                                v_img.verify()
                                valid_header = True
                            except Exception:
                                valid_header = False
                        if valid_header:
                            safe_name = f"license_{uuid.uuid4().hex}.{ext}"
                            with open(os.path.join(app.config["UPLOAD_FOLDER"], safe_name), "wb") as f:
                                f.write(content)
                            doc_filename = safe_name
                        else:
                            flash("Invalid license document. Please upload a valid image or PDF.", "warning")
                            return redirect(url_for("pharmacy_apply"))
                    else:
                        flash("License document must be under 10 MB.", "warning")
                        return redirect(url_for("pharmacy_apply"))
                else:
                    flash("Please upload a valid document (PDF, PNG, JPG).", "warning")
                    return redirect(url_for("pharmacy_apply"))

        try:
            # Create user record
            hashed_pwd = generate_password_hash(password)
            cursor.execute("""
                INSERT INTO users (name, email, password, role, phone)
                VALUES (?, ?, ?, 'pharmacy', ?)
            """, (owner_name, email, hashed_pwd, phone))
            user_id = cursor.lastrowid

            # Create pharmacy record with status 'Pending'
            cursor.execute("""
                INSERT INTO pharmacies (user_id, name, address, lat, lng, license_no, gst_no, document_path, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Pending')
            """, (user_id, pharmacy_name, address, lat, lng, license_no, gst_no, doc_filename))

            db.commit()
            flash("Pharmacy application submitted successfully! Our admin will review and approve your store.", "success")
            return redirect(url_for("login"))
        except Exception:
            db.rollback()
            flash("Something went wrong, please try again", "danger")
            return redirect(url_for("pharmacy_apply"))

    return render_template("pharmacy_apply.html")


@app.route("/pharmacy/application-status")
def pharmacy_application_status():
    """
    Pharmacy Application Status Page:
    Shown to Pending and Rejected pharmacy applicants. Displays application
    details, rejection reason (if any), a Contact Support form, and previous tickets.
    """
    if session.get("role") != "pharmacy":
        flash("Please sign in as a pharmacy owner to view application status.", "warning")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()

    # Get pharmacy profile linked to this user
    cursor.execute("""
        SELECT p.*, u.name as owner_name, u.email, u.phone
        FROM pharmacies p
        JOIN users u ON p.user_id = u.id
        WHERE p.user_id = ?
    """, (session["user_id"],))
    pharmacy = cursor.fetchone()

    if not pharmacy:
        flash("Pharmacy profile not found for this account.", "danger")
        return redirect(url_for("login"))

    # Refresh session status in case admin updated it
    session["pharmacy_status"] = pharmacy["status"]
    session["pharmacy_id"] = pharmacy["id"]

    # If already approved, direct them straight to dashboard
    if pharmacy["status"] == "Approved":
        return redirect(url_for("pharmacy_dashboard"))

    # Fetch all support tickets submitted by this pharmacy
    cursor.execute("""
        SELECT * FROM support_tickets
        WHERE pharmacy_id = ?
        ORDER BY id DESC
    """, (pharmacy["id"],))
    tickets = cursor.fetchall()

    return render_template("pharmacy_application_status.html", pharmacy=pharmacy, tickets=tickets)


@app.route("/pharmacy/support/submit", methods=["POST"])
def pharmacy_submit_support():
    """
    Contact Support Action:
    Allows pharmacy applicants to send inquiry/support messages to the admin inbox.
    """
    if session.get("role") != "pharmacy":
        flash("Please sign in to contact support.", "danger")
        return redirect(url_for("login"))

    pharmacy_id = session.get("pharmacy_id")
    if not pharmacy_id:
        pharmacy = get_current_pharmacy(session["user_id"])
        if pharmacy:
            pharmacy_id = pharmacy["id"]

    if not pharmacy_id:
        flash("Pharmacy record not found.", "danger")
        return redirect(url_for("login"))

    subject = request.form.get("subject", "").strip()
    message = request.form.get("message", "").strip()

    if not subject or not message:
        flash("Please provide both a subject and message for your support ticket.", "warning")
        return redirect(url_for("pharmacy_application_status"))

    db = get_db()
    try:
        cursor = db.cursor()
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""
            INSERT INTO support_tickets (user_id, pharmacy_id, subject, message, status, created_at)
            VALUES (?, ?, ?, ?, 'Open', ?)
        """, (session["user_id"], pharmacy_id, subject, message, created_at))
        new_ticket_id = cursor.lastrowid

        # Notify admin live about new support ticket
        cursor.execute("SELECT id FROM users WHERE role = 'admin'")
        for adm in cursor.fetchall():
            add_notification(db, adm["id"], f"New support ticket #{new_ticket_id}: {subject}", "/admin/support")

        db.commit()
        flash("Support ticket submitted successfully! The admin team will review it.", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_application_status"))


@app.route("/support")
def support():
    """
    Help & Support Page:
    Accessible to every logged-in patient and pharmacy (Approved, Pending, and Rejected).
    Contains ticket submission form and list of user's own tickets with admin replies.
    """
    if "user_id" not in session:
        flash("Please log in to access Help & Support.", "warning")
        return redirect(url_for("login"))

    user_id = session["user_id"]
    role = session.get("role")

    prefilled_reservation_id = request.args.get("reservation_id", type=int)
    prefilled_subject = request.args.get("subject", "").strip()

    db = get_db()
    cursor = db.cursor()

    # Validate attached reservation if provided
    valid_reservation = None
    if prefilled_reservation_id:
        if role == "patient":
            cursor.execute("SELECT * FROM reservations WHERE id = ? AND patient_id = ?", (prefilled_reservation_id, user_id))
            valid_reservation = cursor.fetchone()
        elif role == "pharmacy":
            cursor.execute("""
                SELECT r.* FROM reservations r
                JOIN pharmacies p ON r.pharmacy_id = p.id
                WHERE r.id = ? AND p.user_id = ?
            """, (prefilled_reservation_id, user_id))
            valid_reservation = cursor.fetchone()

        if not valid_reservation:
            prefilled_reservation_id = None
            flash("You can only attach a reservation that belongs to you.", "warning")

    # Fetch user's own tickets (each user sees ONLY their own tickets)
    cursor.execute("""
        SELECT t.*, r.id as res_id, m.name as res_medicine_name
        FROM support_tickets t
        LEFT JOIN reservations r ON t.reservation_id = r.id
        LEFT JOIN medicines m ON r.medicine_id = m.id
        WHERE t.user_id = ?
        ORDER BY t.id DESC
    """, (user_id,))
    tickets = cursor.fetchall()

    return render_template(
        "support.html",
        tickets=tickets,
        prefilled_subject=prefilled_subject,
        prefilled_reservation_id=prefilled_reservation_id
    )


@app.route("/support/submit", methods=["POST"])
def support_submit():
    """
    Support ticket submission:
    Stores subject, message, user_id, and optional verified reservation_id.
    Notifies admin live when raised.
    """
    if "user_id" not in session:
        flash("Please log in to submit a ticket.", "warning")
        return redirect(url_for("login"))

    user_id = session["user_id"]
    role = session.get("role")
    subject = request.form.get("subject", "").strip()
    message = request.form.get("message", "").strip()
    res_id_raw = request.form.get("reservation_id", "").strip()
    reservation_id = int(res_id_raw) if res_id_raw and res_id_raw.isdigit() else None

    if not subject or not message:
        flash("Please provide both a subject and a message.", "warning")
        return redirect(url_for("support"))

    db = get_db()
    cursor = db.cursor()

    pharmacy_id = 0
    # Server-side validation of reservation ownership
    if reservation_id:
        if role == "patient":
            cursor.execute("SELECT * FROM reservations WHERE id = ? AND patient_id = ?", (reservation_id, user_id))
            res_row = cursor.fetchone()
            if not res_row:
                flash("You can only attach reservations that belong to you.", "danger")
                return redirect(url_for("support"))
            pharmacy_id = res_row["pharmacy_id"]
        elif role == "pharmacy":
            cursor.execute("""
                SELECT r.*, p.id as p_id FROM reservations r
                JOIN pharmacies p ON r.pharmacy_id = p.id
                WHERE r.id = ? AND p.user_id = ?
            """, (reservation_id, user_id))
            res_row = cursor.fetchone()
            if not res_row:
                flash("You can only attach reservations placed with your pharmacy.", "danger")
                return redirect(url_for("support"))
            pharmacy_id = res_row["p_id"]
        else:
            reservation_id = None
    else:
        if role == "pharmacy":
            cursor.execute("SELECT id FROM pharmacies WHERE user_id = ?", (user_id,))
            ph_row = cursor.fetchone()
            if ph_row:
                pharmacy_id = ph_row["id"]

    try:
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""
            INSERT INTO support_tickets (user_id, pharmacy_id, reservation_id, subject, message, status, created_at)
            VALUES (?, ?, ?, ?, ?, 'Open', ?)
        """, (user_id, pharmacy_id, reservation_id, subject, message, created_at))
        new_ticket_id = cursor.lastrowid

        # Notify admin live
        cursor.execute("SELECT id FROM users WHERE role = 'admin'")
        for adm in cursor.fetchall():
            add_notification(db, adm["id"], f"New support ticket #{new_ticket_id}: {subject}", "/admin/support")

        db.commit()
        flash("Your support ticket has been submitted. Our team will review it shortly.", "success")
        return redirect(url_for("support"))
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")
        return redirect(url_for("support"))


# ==============================================================================
# 4. ADMIN DASHBOARD & APPROVAL WORKFLOW
# ==============================================================================

@app.route("/admin/dashboard")
def admin_dashboard():
    """
    Admin Dashboard: Displays 6 system-wide metric cards and pending pharmacy approvals.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    check_expired_reservations(db)

    cursor = db.cursor()

    today_str = datetime.now().strftime("%Y-%m-%d")
    blocked_today = cursor.execute("SELECT COUNT(*) FROM blocked_uploads WHERE created_at LIKE ?", (f"{today_str}%",)).fetchone()[0]

    stats = {
        "total_pharmacies": cursor.execute("SELECT COUNT(*) FROM pharmacies").fetchone()[0],
        "pending_pharmacies": cursor.execute("SELECT COUNT(*) FROM pharmacies WHERE status = 'Pending'").fetchone()[0],
        "approved_pharmacies": cursor.execute("SELECT COUNT(*) FROM pharmacies WHERE status = 'Approved'").fetchone()[0],
        "rejected_pharmacies": cursor.execute("SELECT COUNT(*) FROM pharmacies WHERE status = 'Rejected'").fetchone()[0],
        "total_patients": cursor.execute("SELECT COUNT(*) FROM users WHERE role = 'patient'").fetchone()[0],
        "total_reservations": cursor.execute("SELECT COUNT(*) FROM reservations").fetchone()[0],
        "open_tickets": cursor.execute("SELECT COUNT(*) FROM support_tickets WHERE status = 'Open'").fetchone()[0],
        "blocked_uploads": cursor.execute("SELECT COUNT(*) FROM blocked_uploads").fetchone()[0],
        "blocked_today": blocked_today,
    }

    cursor.execute("""
        SELECT p.*, u.name as owner_name, u.email, u.phone
        FROM pharmacies p
        JOIN users u ON p.user_id = u.id
        WHERE p.status = 'Pending'
        ORDER BY p.id DESC
        LIMIT 5
    """)
    pending_list = cursor.fetchall()

    cursor.execute("""
        SELECT t.id, t.subject, t.status, t.created_at, u.name as sender_name, u.role as sender_role, p.name as pharmacy_name
        FROM support_tickets t
        JOIN users u ON t.user_id = u.id
        LEFT JOIN pharmacies p ON u.id = p.user_id
        ORDER BY t.id DESC
        LIMIT 5
    """)
    recent_tickets = cursor.fetchall()

    announcement_text = get_app_setting(db, "announcement_text", "")
    announcement_active = get_app_setting(db, "announcement_active", "0")

    return render_template(
        "admin_dashboard.html",
        stats=stats,
        pending_list=pending_list,
        recent_tickets=recent_tickets,
        announcement_text=announcement_text,
        announcement_active=announcement_active
    )


@app.route("/admin/announcement", methods=["POST"])
def admin_announcement_save():
    """
    Saves or clears the global site announcement for the top ticker bar.
    Admin only.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    text = request.form.get("announcement_text", "").strip()[:140]
    active = "1" if request.form.get("announcement_active") else "0"

    db = get_db()
    set_app_setting(db, "announcement_text", text)
    set_app_setting(db, "announcement_active", active)

    flash("Announcement settings saved successfully.", "success")
    return redirect(url_for("admin_ticker"))


@app.route("/admin/ticker")
def admin_ticker():
    """
    Admin Page: Manage top scrolling strip (ticker).
    Configures master visibility, scroll speed, and message CRUD/ordering.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM ticker_items ORDER BY sort_order ASC, id ASC")
    items = cursor.fetchall()

    enabled = get_app_setting(db, "ticker_enabled", "1")
    speed = get_app_setting(db, "ticker_speed", "normal")
    active_items = [it["text"] for it in items if it["is_active"]]

    return render_template(
        "admin_ticker.html",
        items=items,
        count=len(items),
        enabled=enabled,
        speed=speed,
        active_items=active_items
    )


@app.route("/admin/ticker/settings", methods=["POST"])
def admin_ticker_settings():
    """
    Saves ticker master enabled switch and speed preference. Admin only.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    enabled = "1" if request.form.get("ticker_enabled") in ["1", "on", "true"] else "0"
    speed = request.form.get("ticker_speed", "normal").strip().lower()
    if speed not in ("slow", "normal", "fast"):
        speed = "normal"

    db = get_db()
    set_app_setting(db, "ticker_enabled", enabled)
    set_app_setting(db, "ticker_speed", speed)

    flash("Ticker display settings saved successfully.", "success")
    return redirect(url_for("admin_ticker"))


@app.route("/admin/ticker/add", methods=["POST"])
def admin_ticker_add():
    """
    Adds a new message to the ticker (max 10 total, max 120 chars). Admin only.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT COUNT(*) FROM ticker_items")
    if cursor.fetchone()[0] >= 10:
        flash("Maximum limit of 10 ticker messages reached. Please remove one first.", "warning")
        return redirect(url_for("admin_ticker"))

    import markupsafe
    text = request.form.get("text", "").strip()
    if not text:
        flash("Message text cannot be empty.", "warning")
        return redirect(url_for("admin_ticker"))

    clean_text = str(markupsafe.escape(text[:120]))
    cursor.execute("SELECT COALESCE(MAX(sort_order), 0) FROM ticker_items")
    next_order = cursor.fetchone()[0] + 1
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute(
        "INSERT INTO ticker_items (text, is_active, sort_order, created_at) VALUES (?, 1, ?, ?)",
        (clean_text, next_order, now_str)
    )
    db.commit()
    flash("New ticker message added.", "success")
    return redirect(url_for("admin_ticker"))


@app.route("/admin/ticker/<int:item_id>/edit", methods=["POST"])
def admin_ticker_edit(item_id):
    """
    Updates the text of an existing ticker message. Admin only.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    import markupsafe
    text = request.form.get("text", "").strip()
    if not text:
        flash("Message text cannot be empty.", "warning")
        return redirect(url_for("admin_ticker"))

    clean_text = str(markupsafe.escape(text[:120]))
    db = get_db()
    db.execute("UPDATE ticker_items SET text = ? WHERE id = ?", (clean_text, item_id))
    db.commit()
    flash("Ticker message updated.", "success")
    return redirect(url_for("admin_ticker"))


@app.route("/admin/ticker/<int:item_id>/toggle", methods=["POST"])
def admin_ticker_toggle(item_id):
    """
    Toggles is_active between 1 and 0. Admin only.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    db.execute("UPDATE ticker_items SET is_active = 1 - is_active WHERE id = ?", (item_id,))
    db.commit()
    flash("Ticker message visibility toggled.", "success")
    return redirect(url_for("admin_ticker"))


@app.route("/admin/ticker/<int:item_id>/delete", methods=["POST"])
def admin_ticker_delete(item_id):
    """
    Deletes a ticker message. Admin only.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    db.execute("DELETE FROM ticker_items WHERE id = ?", (item_id,))
    db.commit()
    flash("Ticker message deleted.", "success")
    return redirect(url_for("admin_ticker"))


@app.route("/admin/ticker/<int:item_id>/move", methods=["POST"])
def admin_ticker_move(item_id):
    """
    Swaps sort_order with adjacent item up or down. Admin only.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    direction = request.form.get("direction", "").lower()
    if direction not in ("up", "down"):
        return redirect(url_for("admin_ticker"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, sort_order FROM ticker_items ORDER BY sort_order ASC, id ASC")
    all_items = cursor.fetchall()

    idx = None
    for i, it in enumerate(all_items):
        if it["id"] == item_id:
            idx = i
            break

    if idx is not None:
        target_idx = idx - 1 if direction == "up" else idx + 1
        if 0 <= target_idx < len(all_items):
            curr_item = all_items[idx]
            other_item = all_items[target_idx]
            cursor.execute("UPDATE ticker_items SET sort_order = ? WHERE id = ?", (other_item["sort_order"], curr_item["id"]))
            cursor.execute("UPDATE ticker_items SET sort_order = ? WHERE id = ?", (curr_item["sort_order"], other_item["id"]))
            db.commit()
            flash("Message reordered.", "success")

    return redirect(url_for("admin_ticker"))


@app.route("/admin/blocked-uploads")
def admin_blocked_uploads():
    """
    Admin Page: Displays list of blocked file uploads that failed the medical document check.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT b.*, u.name as patient_name
        FROM blocked_uploads b
        LEFT JOIN users u ON b.user_id = u.id
        ORDER BY b.id DESC
    """)
    blocked_list = cursor.fetchall()

    return render_template("admin_blocked_uploads.html", blocked_list=blocked_list)


@app.route("/admin/applications")
def admin_applications():
    """
    Admin Page: Review all pending pharmacy applications.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT p.*, u.name as owner_name, u.email, u.phone
        FROM pharmacies p
        JOIN users u ON p.user_id = u.id
        WHERE p.status = 'Pending'
        ORDER BY p.id DESC
    """)
    applications = cursor.fetchall()

    return render_template("admin_applications.html", applications=applications)


@app.route("/admin/approve/<int:pharmacy_id>", methods=["POST"])
def admin_approve(pharmacy_id):
    """
    Admin Action: Approve a pharmacy application so they can log in and sell medicines.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("UPDATE pharmacies SET status = 'Approved', reject_reason = NULL WHERE id = ?", (pharmacy_id,))

        # Notify pharmacy owner
        cursor.execute("SELECT user_id, name FROM pharmacies WHERE id = ?", (pharmacy_id,))
        ph_info = cursor.fetchone()
        if ph_info:
            add_notification(db, ph_info["user_id"], f"Your pharmacy application for {ph_info['name']} has been approved", "/pharmacy/dashboard")

        db.commit()
        flash("Pharmacy approved successfully! The owner can now sign in.", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("admin_applications"))


@app.route("/admin/reject/<int:pharmacy_id>", methods=["POST"])
def admin_reject(pharmacy_id):
    """
    Admin Action: Reject a pharmacy application with a specific reason.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    reason = request.form.get("reject_reason", "Document verification failed")
    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("UPDATE pharmacies SET status = 'Rejected', reject_reason = ? WHERE id = ?", (reason, pharmacy_id))

        # Notify pharmacy owner
        cursor.execute("SELECT user_id, name FROM pharmacies WHERE id = ?", (pharmacy_id,))
        ph_info = cursor.fetchone()
        if ph_info:
            add_notification(db, ph_info["user_id"], f"Your pharmacy application for {ph_info['name']} was rejected: {reason}", "/pharmacy/application-status")

        db.commit()
        flash("Pharmacy application rejected.", "info")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("admin_applications"))


@app.route("/admin/pharmacies")
def admin_pharmacies():
    """
    Admin Page: List of all pharmacies with rating summary, suspension and reactivation controls.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT p.*, u.name as owner_name, u.email, u.phone,
               AVG(r.stars) as avg_rating, COUNT(r.id) as rating_count
        FROM pharmacies p
        JOIN users u ON p.user_id = u.id
        LEFT JOIN ratings r ON p.id = r.pharmacy_id
        GROUP BY p.id
        ORDER BY p.id ASC
    """)
    pharmacies = cursor.fetchall()

    cursor.execute("""
        SELECT r.id, r.stars, r.comment, r.created_at, p.name as pharmacy_name, u.name as patient_name
        FROM ratings r
        JOIN pharmacies p ON r.pharmacy_id = p.id
        JOIN users u ON r.patient_id = u.id
        WHERE r.comment IS NOT NULL AND r.comment != ''
        ORDER BY r.id DESC
    """)
    reviews = cursor.fetchall()

    return render_template("admin_pharmacies.html", pharmacies=pharmacies, reviews=reviews)


@app.route("/admin/ratings/<int:rating_id>/delete-comment", methods=["POST"])
def admin_delete_rating_comment(rating_id):
    """
    Admin Action: Delete an inappropriate comment from a review.
    The stars stay counted.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("UPDATE ratings SET comment = NULL WHERE id = ?", (rating_id,))
        db.commit()
        flash("Review comment has been deleted. The star rating remains counted.", "info")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("admin_pharmacies"))


@app.route("/admin/suspend/<int:pharmacy_id>", methods=["POST"])
def admin_suspend(pharmacy_id):
    """
    Admin Action: Suspend an approved pharmacy.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("UPDATE pharmacies SET status = 'Suspended' WHERE id = ?", (pharmacy_id,))
        db.commit()
        flash("Pharmacy has been suspended.", "warning")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("admin_pharmacies"))


@app.route("/admin/reactivate/<int:pharmacy_id>", methods=["POST"])
def admin_reactivate(pharmacy_id):
    """
    Admin Action: Reactivate a suspended pharmacy.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("UPDATE pharmacies SET status = 'Approved' WHERE id = ?", (pharmacy_id,))
        db.commit()
        flash("Pharmacy has been reactivated.", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("admin_pharmacies"))


@app.route("/admin/patients")
def admin_patients():
    """
    Admin Page: List of registered patient accounts.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT u.*, COUNT(r.id) as reservation_count
        FROM users u
        LEFT JOIN reservations r ON u.id = r.patient_id
        WHERE u.role = 'patient'
        GROUP BY u.id
        ORDER BY u.id DESC
    """)
    patients = cursor.fetchall()

    return render_template("admin_patients.html", patients=patients)


@app.route("/admin/reservations")
def admin_reservations():
    """
    Admin Page: Audit log of all reservations across the entire system.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    check_expired_reservations(db)

    cursor = db.cursor()
    cursor.execute("""
        SELECT r.*, u.name as patient_name, u.phone as patient_phone,
               p.name as pharmacy_name, m.name as medicine_name
        FROM reservations r
        JOIN users u ON r.patient_id = u.id
        JOIN pharmacies p ON r.pharmacy_id = p.id
        JOIN medicines m ON r.medicine_id = m.id
        ORDER BY r.id DESC
    """)
    reservations = cursor.fetchall()

    return render_template("admin_reservations.html", reservations=reservations)


@app.route("/admin/support")
def admin_support():
    """
    Admin Page: Support Inbox.
    Lists all support tickets (Open tickets first).
    Accessible strictly to Admin.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT t.*,
               u.name as sender_name, u.email as sender_email, u.phone as sender_phone, u.role as sender_role,
               p.name as pharmacy_name, p.status as pharmacy_status, p.license_no,
               r.id as res_id, r.quantity as res_quantity, r.status as res_status, r.reject_reason as res_reject_reason,
               m.name as res_medicine_name,
               pat.name as res_patient_name,
               rph.name as res_pharmacy_name
        FROM support_tickets t
        LEFT JOIN users u ON t.user_id = u.id
        LEFT JOIN pharmacies p ON t.pharmacy_id = p.id
        LEFT JOIN reservations r ON t.reservation_id = r.id
        LEFT JOIN medicines m ON r.medicine_id = m.id
        LEFT JOIN users pat ON r.patient_id = pat.id
        LEFT JOIN pharmacies rph ON r.pharmacy_id = rph.id
        ORDER BY CASE WHEN t.status = 'Open' THEN 0 ELSE 1 END, t.id DESC
    """)
    tickets = cursor.fetchall()

    return render_template("admin_support.html", tickets=tickets)


@app.route("/admin/support/<int:ticket_id>/reply", methods=["POST"])
def admin_support_reply(ticket_id):
    """
    Admin Action: Reply to a support ticket and mark it 'Resolved'.
    Accessible strictly to Admin.
    Notifies the ticket owner live.
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    admin_reply = request.form.get("admin_reply", "").strip()
    if not admin_reply:
        flash("Please type a reply before resolving.", "warning")
        return redirect(url_for("admin_support"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("""
            UPDATE support_tickets
            SET admin_reply = ?, status = 'Resolved'
            WHERE id = ?
        """, (admin_reply, ticket_id))

        # Notify ticket owner live
        cursor.execute("""
            SELECT t.user_id, p.user_id as pharmacy_user_id
            FROM support_tickets t
            LEFT JOIN pharmacies p ON t.pharmacy_id = p.id
            WHERE t.id = ?
        """, (ticket_id,))
        ticket_owner = cursor.fetchone()
        if ticket_owner:
            owner_id = ticket_owner["user_id"] or ticket_owner["pharmacy_user_id"]
            if owner_id:
                add_notification(db, owner_id, f"Admin replied to your support ticket #{ticket_id}", "/support")

        db.commit()
        flash(f"Ticket #{ticket_id} marked as Resolved and reply sent.", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("admin_support"))


# ==============================================================================
# 5. PHARMACY OWNER DASHBOARD & INVENTORY MANAGEMENT
# ==============================================================================

def get_current_pharmacy(user_id):
    """
    Helper to fetch the pharmacy record belonging to the logged-in user.
    """
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM pharmacies WHERE user_id = ?", (user_id,))
    pharmacy = cursor.fetchone()
    return pharmacy


@app.route("/pharmacy/dashboard")
def pharmacy_dashboard():
    """
    Pharmacy Owner Dashboard: stat cards, reviews, and pending reservations with live countdown.
    """
    if session.get("role") != "pharmacy":
        flash("Please log in as a pharmacy owner.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    check_expired_reservations(db)

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        flash("No pharmacy profile associated with this account.", "danger")
        return redirect(url_for("login"))

    check_expiry_alerts(db, pharmacy["id"])

    if pharmacy["status"] in ["Pending", "Rejected"]:
        return redirect(url_for("pharmacy_application_status"))

    cursor = db.cursor()
    today_str = datetime.now().strftime("%Y-%m-%d")
    thirty_days_str = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")

    # Expiring soon count (within 30 days)
    expiring_soon_count = cursor.execute("""
        SELECT COUNT(*) FROM inventory 
        WHERE pharmacy_id = ? AND expiry_date IS NOT NULL AND expiry_date != '' AND expiry_date <= ?
    """, (pharmacy["id"], thirty_days_str)).fetchone()[0]

    stats = {
        "total_medicines": cursor.execute("SELECT COUNT(*) FROM inventory WHERE pharmacy_id = ?", (pharmacy["id"],)).fetchone()[0],
        "low_stock": cursor.execute("SELECT COUNT(*) FROM inventory WHERE pharmacy_id = ? AND quantity < 10", (pharmacy["id"],)).fetchone()[0],
        "pending_reservations": cursor.execute("SELECT COUNT(*) FROM reservations WHERE pharmacy_id = ? AND status = 'Pending'", (pharmacy["id"],)).fetchone()[0],
        "new_orders": cursor.execute("SELECT COUNT(*) FROM reservations WHERE pharmacy_id = ? AND status = 'Pending'", (pharmacy["id"],)).fetchone()[0],
        "today_completed": cursor.execute("""
            SELECT COUNT(*) FROM reservations 
            WHERE pharmacy_id = ? AND (status = 'Completed' OR status = 'Delivered') AND created_at LIKE ?
        """, (pharmacy["id"], f"{today_str}%")).fetchone()[0],
        "expiring_soon": expiring_soon_count,
    }

    cursor.execute("""
        SELECT r.*, u.name as patient_name, u.phone as patient_phone, m.name as medicine_name
        FROM reservations r
        JOIN users u ON r.patient_id = u.id
        JOIN medicines m ON r.medicine_id = m.id
        WHERE r.pharmacy_id = ? AND r.status = 'Pending'
        ORDER BY r.id DESC
        LIMIT 5
    """, (pharmacy["id"],))
    raw_pending = cursor.fetchall()

    # Calculate live remaining countdown for each pending reservation
    now = datetime.now()
    pending_reservations = []
    for r in raw_pending:
        item = dict(r)
        try:
            created_dt = datetime.strptime(item["created_at"], "%Y-%m-%d %H:%M:%S")
            expire_dt = created_dt + timedelta(hours=2)
            remaining_seconds = (expire_dt - now).total_seconds()
            if remaining_seconds <= 0:
                item["is_expired"] = True
                item["is_urgent"] = True
                item["time_left_str"] = "Expired"
            else:
                item["is_expired"] = False
                mins_left = int(remaining_seconds // 60)
                hours_left = mins_left // 60
                mins_rem = mins_left % 60
                item["is_urgent"] = mins_left < 15
                if hours_left > 0:
                    item["time_left_str"] = f"{hours_left}h {mins_rem}m left"
                else:
                    item["time_left_str"] = f"{mins_rem}m left"
            item["expires_iso"] = expire_dt.isoformat()
        except Exception:
            item["is_expired"] = False
            item["is_urgent"] = False
            item["time_left_str"] = "2h left"
            item["expires_iso"] = ""
        pending_reservations.append(item)

    # Average rating and total review count
    cursor.execute("""
        SELECT AVG(stars) as avg_stars, COUNT(id) as rating_count
        FROM ratings
        WHERE pharmacy_id = ?
    """, (pharmacy["id"],))
    r_row = cursor.fetchone()
    avg_stars = round(r_row["avg_stars"], 1) if r_row and r_row["avg_stars"] else None
    rating_count = r_row["rating_count"] if r_row else 0

    # Recent reviews (last 3, with stars, comment, patient's first name only)
    cursor.execute("""
        SELECT r.stars, r.comment, r.created_at, u.name as patient_name
        FROM ratings r
        JOIN users u ON r.patient_id = u.id
        WHERE r.pharmacy_id = ?
        ORDER BY r.id DESC
        LIMIT 3
    """, (pharmacy["id"],))
    recent_reviews = []
    for row in cursor.fetchall():
        p_name = row["patient_name"].strip() if row["patient_name"] else "Patient"
        first_name = p_name.split()[0] if p_name else "Patient"
        recent_reviews.append({
            "stars": row["stars"],
            "comment": row["comment"],
            "created_at": row["created_at"],
            "patient_first_name": first_name
        })

    # Stock alerts (up to 5 low or expiring medicines)
    cursor.execute("""
        SELECT i.id, i.quantity, i.expiry_date, m.name as medicine_name
        FROM inventory i
        JOIN medicines m ON i.medicine_id = m.id
        WHERE i.pharmacy_id = ? AND (i.quantity < 10 OR (i.expiry_date IS NOT NULL AND i.expiry_date != '' AND i.expiry_date <= ?))
        ORDER BY (i.quantity < 10) DESC, i.quantity ASC, i.expiry_date ASC
        LIMIT 5
    """, (pharmacy["id"], thirty_days_str))
    stock_alerts = [dict(r) for r in cursor.fetchall()]

    # Today at a glance: orders today and sales today (completed orders only)
    orders_today = cursor.execute("""
        SELECT COUNT(*) FROM reservations
        WHERE pharmacy_id = ? AND created_at LIKE ?
    """, (pharmacy["id"], f"{today_str}%")).fetchone()[0]

    sales_today_row = cursor.execute("""
        SELECT SUM(r.quantity * COALESCE(r.unit_price, 0))
        FROM reservations r
        WHERE r.pharmacy_id = ? AND (r.status = 'Completed' OR r.status = 'Delivered') AND r.created_at LIKE ?
    """, (pharmacy["id"], f"{today_str}%")).fetchone()[0]
    sales_today = float(sales_today_row) if sales_today_row else 0.0

    return render_template(
        "pharmacy_dashboard.html",
        pharmacy=pharmacy,
        stats=stats,
        pending_reservations=pending_reservations,
        avg_stars=avg_stars,
        rating_count=rating_count,
        recent_reviews=recent_reviews,
        stock_alerts=stock_alerts,
        orders_today=orders_today,
        sales_today=sales_today
    )


@app.route("/pharmacy/inventory")
def pharmacy_inventory():
    """
    Pharmacy Inventory Page: List of medicines in stock with low stock & expiry alerts.
    """
    if session.get("role") != "pharmacy":
        flash("Please log in as a pharmacy owner.", "danger")
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        flash("Pharmacy record not found.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    check_expiry_alerts(db, pharmacy["id"])
    cursor = db.cursor()

    # Get master medicines catalog for the add dropdown
    cursor.execute("SELECT * FROM medicines ORDER BY name ASC")
    catalog_medicines = cursor.fetchall()

    # Get inventory for this pharmacy
    cursor.execute("""
        SELECT i.*, m.name as medicine_name, m.salt, m.price_mrp, m.needs_prescription, m.added_by_pharmacy_id
        FROM inventory i
        JOIN medicines m ON i.medicine_id = m.id
        WHERE i.pharmacy_id = ?
        ORDER BY i.quantity ASC, i.expiry_date ASC
    """, (pharmacy["id"],))
    raw_inventory = cursor.fetchall()

    # Check for low stock (<10) and expiry dates (expired or expiring in < 30 days)
    today = datetime.now().date()
    inventory = []
    for item in raw_inventory:
        item_dict = dict(item)
        try:
            exp_date = datetime.strptime(item["expiry_date"], "%Y-%m-%d").date()
            item_dict["is_expired"] = exp_date < today
            item_dict["is_expiring_soon"] = today <= exp_date <= (today + timedelta(days=30))
        except Exception:
            item_dict["is_expired"] = False
            item_dict["is_expiring_soon"] = False

        inventory.append(item_dict)

    return render_template("pharmacy_inventory.html", pharmacy=pharmacy, inventory=inventory, catalog_medicines=catalog_medicines)


@app.route("/pharmacy/inventory/add", methods=["POST"])
def pharmacy_add_inventory():
    """
    Add a medicine from the master catalog into this pharmacy's inventory.
    Enforces selling price <= MRP and future expiry date.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))
    try:
        medicine_id = int(request.form.get("medicine_id", 0))
        quantity = int(request.form.get("quantity", 0))
        price = float(request.form.get("price", 0))
    except (ValueError, TypeError):
        flash("Please provide valid quantity and price.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    expiry_date = request.form.get("expiry_date", "").strip()

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT price_mrp FROM medicines WHERE id = ?", (medicine_id,))
    med = cursor.fetchone()
    if not med:
        flash("Selected medicine not found in catalog.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    if price > med["price_mrp"]:
        flash(f"Selling price (₹{price:.2f}) cannot be higher than MRP (₹{med['price_mrp']:.2f}).", "warning")
        return redirect(url_for("pharmacy_inventory"))

    today_str = datetime.now().strftime("%Y-%m-%d")
    if not expiry_date or expiry_date <= today_str:
        flash("Expiry date must be a future date.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    try:
        # Check if this medicine is already in inventory
        cursor.execute("""
            SELECT id, quantity FROM inventory
            WHERE pharmacy_id = ? AND medicine_id = ?
        """, (pharmacy["id"], medicine_id))
        existing = cursor.fetchone()

        if existing:
            cursor.execute("""
                UPDATE inventory
                SET quantity = quantity + ?, price = ?, expiry_date = ?
                WHERE id = ?
            """, (quantity, price, expiry_date, existing["id"]))
            flash("Existing medicine stock updated successfully!", "success")
        else:
            cursor.execute("""
                INSERT INTO inventory (pharmacy_id, medicine_id, quantity, price, expiry_date)
                VALUES (?, ?, ?, ?, ?)
            """, (pharmacy["id"], medicine_id, quantity, price, expiry_date))
            flash("Medicine added to your inventory!", "success")

        check_stock_alert(db, pharmacy["id"], medicine_id)
        db.commit()
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_inventory"))


@app.route("/pharmacy/inventory/add-new", methods=["POST"])
def pharmacy_add_new_medicine():
    """
    Register a brand-new medicine into the master medicines catalog and add to pharmacy inventory.
    In one transaction with case-insensitive duplicate check.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))

    name = request.form.get("name", "").strip()
    salt = request.form.get("salt", "").strip()
    try:
        price_mrp = float(request.form.get("price_mrp", 0))
    except (ValueError, TypeError):
        price_mrp = 0.0

    req_prescription = request.form.get("needs_prescription")
    if req_prescription is None or str(req_prescription).strip() not in ("0", "1"):
        flash("Please select whether a doctor's prescription is required (Prescription required or No prescription needed).", "warning")
        return redirect(url_for("pharmacy_inventory"))

    needs_prescription = int(req_prescription)

    # Server-side safety rule check: cannot bypass prescription-only salt requirement
    if is_rx_only_salt(salt):
        needs_prescription = 1

    try:
        quantity = int(request.form.get("quantity", 0))
        price = float(request.form.get("price", 0))
    except (ValueError, TypeError):
        quantity = 0
        price = 0.0

    expiry_date = request.form.get("expiry_date", "").strip()

    if not name or not salt or price_mrp <= 0:
        flash("Please provide valid medicine details with MRP greater than 0.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    if price > price_mrp:
        flash(f"Selling price (₹{price:.2f}) cannot be higher than MRP (₹{price_mrp:.2f}).", "warning")
        return redirect(url_for("pharmacy_inventory"))

    today_str = datetime.now().strftime("%Y-%m-%d")
    if not expiry_date or expiry_date <= today_str:
        flash("Expiry date must be a future date.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    db = get_db()
    try:
        cursor = db.cursor()
        # Case-insensitive duplicate check
        cursor.execute("SELECT id, name FROM medicines WHERE LOWER(TRIM(name)) = LOWER(?)", (name,))
        existing = cursor.fetchone()
        if existing:
            flash("This medicine already exists. Please select it from the list.", "warning")
            return redirect(url_for("pharmacy_inventory"))

        # Insert new medicine into master catalog
        cursor.execute("""
            INSERT INTO medicines (name, salt, price_mrp, needs_prescription, added_by_pharmacy_id)
            VALUES (?, ?, ?, ?, ?)
        """, (name, salt, price_mrp, needs_prescription, pharmacy["id"]))
        new_med_id = cursor.lastrowid

        # Insert into inventory table in same transaction
        cursor.execute("""
            INSERT INTO inventory (pharmacy_id, medicine_id, quantity, price, expiry_date)
            VALUES (?, ?, ?, ?, ?)
        """, (pharmacy["id"], new_med_id, quantity, price, expiry_date))

        check_stock_alert(db, pharmacy["id"], new_med_id)
        db.commit()
        flash(f"Medicine '{name}' created and added to stock!", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_inventory"))


@app.route("/pharmacy/inventory/toggle-rx/<int:medicine_id>", methods=["POST"])
def pharmacy_toggle_medicine_rx(medicine_id):
    """
    Allow pharmacy to switch prescription requirement for medicines it added itself.
    Enforces RX_ONLY_SALTS safety rule.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT id, name, salt, needs_prescription, added_by_pharmacy_id
        FROM medicines
        WHERE id = ?
    """, (medicine_id,))
    med = cursor.fetchone()

    if not med:
        flash("Medicine not found.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    if med["added_by_pharmacy_id"] != pharmacy["id"]:
        flash("You can only change prescription requirements for medicines added by your pharmacy.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    current_val = med["needs_prescription"]
    new_val = 0 if current_val == 1 else 1

    # Check RX_ONLY_SALTS rule: cannot change to No Rx if salt is prescription-only
    if new_val == 0 and is_rx_only_salt(med["salt"]):
        flash("This salt is prescription-only, so it is marked Rx and cannot be changed.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    try:
        cursor.execute("UPDATE medicines SET needs_prescription = ? WHERE id = ?", (new_val, medicine_id))
        db.commit()
        status_label = "Prescription required (Rx)" if new_val == 1 else "No prescription needed"
        flash(f"Prescription requirement for '{med['name']}' updated to: {status_label}.", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_inventory"))



@app.route("/pharmacy/inventory/update/<int:inventory_id>", methods=["POST"])
def pharmacy_inventory_update(inventory_id):
    """
    Auto-save endpoint for inventory inline edits:
    - Verifies row belongs to logged-in pharmacy
    - Quantity is whole number >= 0
    - Price > 0 and <= MRP
    - Expiry is valid date
    - One connection, one commit
    - Saving itself does NOT create any notification
    - Calls check_stock_alert if quantity changed
    """
    if session.get("role") != "pharmacy":
        return jsonify({"success": False, "error": "Unauthorized"}), 403

    pharmacy = get_current_pharmacy(session.get("user_id"))
    if not pharmacy:
        return jsonify({"success": False, "error": "Pharmacy not found"}), 404

    payload = request.get_json(silent=True) or request.form

    try:
        quantity = int(payload.get("quantity"))
        if quantity < 0:
            return jsonify({"success": False, "error": "Quantity cannot be negative"}), 400
    except (ValueError, TypeError):
        return jsonify({"success": False, "error": "Quantity must be a whole number"}), 400

    try:
        price = float(payload.get("price"))
        if price <= 0:
            return jsonify({"success": False, "error": "Price must be greater than 0"}), 400
    except (ValueError, TypeError):
        return jsonify({"success": False, "error": "Price must be a valid number"}), 400

    expiry_date = (payload.get("expiry_date") or "").strip()
    try:
        exp_dt = datetime.strptime(expiry_date, "%Y-%m-%d").date()
    except Exception:
        return jsonify({"success": False, "error": "Expiry must be a valid date"}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT i.id, i.medicine_id, i.quantity as old_qty, m.name as medicine_name, m.price_mrp
        FROM inventory i
        JOIN medicines m ON i.medicine_id = m.id
        WHERE i.id = ? AND i.pharmacy_id = ?
    """, (inventory_id, pharmacy["id"]))
    row = cursor.fetchone()
    if not row:
        return jsonify({"success": False, "error": "Inventory item not found"}), 404

    if price > row["price_mrp"]:
        return jsonify({"success": False, "error": f"Price (Rs {price:.2f}) cannot exceed MRP (Rs {row['price_mrp']:.2f})"}), 400

    try:
        cursor.execute("""
            UPDATE inventory
            SET quantity = ?, price = ?, expiry_date = ?
            WHERE id = ? AND pharmacy_id = ?
        """, (quantity, price, expiry_date, inventory_id, pharmacy["id"]))

        today = datetime.now().date()
        if exp_dt > today + timedelta(days=30):
            cursor.execute("""
                DELETE FROM stock_alerts
                WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type = 'expiry'
            """, (pharmacy["id"], row["medicine_id"]))

        if quantity != row["old_qty"]:
            check_stock_alert(db, pharmacy["id"], row["medicine_id"])

        db.commit()
        return jsonify({"success": True, "message": "Saved"})
    except Exception:
        db.rollback()
        return jsonify({"success": False, "error": "Database error saving stock"}), 500


@app.route("/pharmacy/inventory/edit/<int:item_id>", methods=["POST"])
def pharmacy_edit_inventory(item_id):
    """
    Update quantity, price, and expiry date for an inventory item.
    Enforces selling price <= MRP and future expiry date.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))
    try:
        quantity = int(request.form.get("quantity", 0))
        price = float(request.form.get("price", 0))
    except (ValueError, TypeError):
        flash("Invalid quantity or price.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    expiry_date = request.form.get("expiry_date", "").strip()

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT m.price_mrp, m.name, i.medicine_id
        FROM inventory i
        JOIN medicines m ON i.medicine_id = m.id
        WHERE i.id = ? AND i.pharmacy_id = ?
    """, (item_id, pharmacy["id"]))
    row = cursor.fetchone()
    if not row:
        flash("Inventory item not found.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    if price > row["price_mrp"]:
        flash(f"Selling price (₹{price:.2f}) cannot be higher than MRP (₹{row['price_mrp']:.2f}).", "warning")
        return redirect(url_for("pharmacy_inventory"))

    today_str = datetime.now().strftime("%Y-%m-%d")
    if not expiry_date or expiry_date <= today_str:
        flash("Expiry date must be a future date.", "warning")
        return redirect(url_for("pharmacy_inventory"))

    try:
        cursor.execute("""
            UPDATE inventory
            SET quantity = ?, price = ?, expiry_date = ?
            WHERE id = ? AND pharmacy_id = ?
        """, (quantity, price, expiry_date, item_id, pharmacy["id"]))

        today = datetime.now().date()
        if datetime.strptime(expiry_date, "%Y-%m-%d").date() > today + timedelta(days=30):
            cursor.execute("""
                DELETE FROM stock_alerts
                WHERE pharmacy_id = ? AND medicine_id = ? AND alert_type = 'expiry'
            """, (pharmacy["id"], row["medicine_id"]))

        check_stock_alert(db, pharmacy["id"], row["medicine_id"])
        db.commit()
        flash("Inventory record updated.", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_inventory"))


@app.route("/pharmacy/inventory/delete/<int:item_id>", methods=["POST"])
def pharmacy_delete_inventory(item_id):
    """
    Remove a medicine from this pharmacy's inventory.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("DELETE FROM inventory WHERE id = ? AND pharmacy_id = ?", (item_id, pharmacy["id"]))
        db.commit()
        flash("Medicine removed from inventory.", "info")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_inventory"))


@app.route("/pharmacy/reservations")
def pharmacy_reservations():
    """
    Pharmacy Page: View incoming reservations with patient details, prescription image, and fulfillment actions.
    """
    if session.get("role") != "pharmacy":
        flash("Please log in as a pharmacy owner.", "danger")
        return redirect(url_for("login"))

    db = get_db()
    check_expired_reservations(db)
    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        flash("Pharmacy record not found.", "danger")
        return redirect(url_for("login"))

    cursor = db.cursor()
    cursor.execute("""
        SELECT r.*, u.name as patient_name,
               CASE WHEN r.status IN ('Accepted', 'Ready', 'Out for delivery') THEN u.phone ELSE NULL END as patient_phone,
               m.name as medicine_name, m.needs_prescription
        FROM reservations r
        JOIN users u ON r.patient_id = u.id
        JOIN medicines m ON r.medicine_id = m.id
        WHERE r.pharmacy_id = ?
        ORDER BY r.id DESC
    """, (pharmacy["id"],))
    reservations = cursor.fetchall()

    # Map prescription_path to merged list of medicines with quantities: "Amoxicillin 500mg x 2" (no duplicate names)
    cursor.execute("""
        SELECT r.prescription_path, m.name as med_name, r.quantity
        FROM reservations r
        JOIN medicines m ON r.medicine_id = m.id
        WHERE r.pharmacy_id = ? AND r.prescription_path IS NOT NULL
        ORDER BY r.id ASC
    """, (pharmacy["id"],))
    raw_rx_rows = cursor.fetchall()

    rx_meds_dict = {}
    for row in raw_rx_rows:
        path = row["prescription_path"]
        m_name = row["med_name"]
        qty = row["quantity"]
        if path not in rx_meds_dict:
            rx_meds_dict[path] = {}
        rx_meds_dict[path][m_name] = rx_meds_dict[path].get(m_name, 0) + qty

    rx_meds_map = {}
    for path, meds in rx_meds_dict.items():
        rx_meds_map[path] = ", ".join(f"{name} x {qty}" for name, qty in meds.items())

    now = datetime.now()
    augmented_reservations = []
    for r in reservations:
        item = dict(r)
        try:
            created_dt = datetime.strptime(item["created_at"], "%Y-%m-%d %H:%M:%S")
            expire_dt = created_dt + timedelta(hours=2)
            remaining_seconds = (expire_dt - now).total_seconds()
            if remaining_seconds <= 0:
                item["is_expired"] = True
                item["is_urgent"] = True
                item["time_left_str"] = "Expired"
                item["percent_left"] = 0
            else:
                item["is_expired"] = False
                mins_left = int(remaining_seconds // 60)
                hours_left = mins_left // 60
                mins_rem = mins_left % 60
                item["is_urgent"] = mins_left < 15
                item["percent_left"] = max(0, min(100, round((remaining_seconds / 7200.0) * 100)))
                if hours_left > 0:
                    item["time_left_str"] = f"{hours_left}h {mins_rem}m"
                else:
                    item["time_left_str"] = f"{mins_rem}m"
            item["expires_iso"] = expire_dt.isoformat()
        except Exception:
            item["is_expired"] = False
            item["is_urgent"] = False
            item["time_left_str"] = "2h 00m"
            item["percent_left"] = 100
            item["expires_iso"] = ""
        augmented_reservations.append(item)

    active_statuses = ('Pending', 'Accepted', 'Ready', 'Out for delivery')
    active_reservations = [r for r in augmented_reservations if r["status"] in active_statuses]
    history_reservations = [r for r in augmented_reservations if r["status"] not in active_statuses]

    return render_template(
        "pharmacy_reservations.html",
        pharmacy=pharmacy,
        reservations=augmented_reservations,
        active_reservations=active_reservations,
        history_reservations=history_reservations,
        active_count=len(active_reservations),
        history_count=len(history_reservations),
        rx_meds_map=rx_meds_map
    )


@app.route("/prescription-file/<int:reservation_id>")
def prescription_file(reservation_id):
    """
    Serves the prescription file (image or PDF) inside the browser tab:
    - Allowed users: pharmacy that owns reservation, patient who made it, and admin.
    - Everyone else gets 403.
    - Resolves os.path.basename in static/uploads.
    - If file not found, renders friendly prescription_not_found.html with Back button.
    """
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    role = session.get("role")

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT id, patient_id, pharmacy_id, prescription_path
        FROM reservations
        WHERE id = ?
    """, (reservation_id,))
    res = cursor.fetchone()

    if not res:
        return render_template("prescription_not_found.html"), 404

    # Permission check: admin, reservation patient, or reservation pharmacy owner
    is_allowed = False
    if role == "admin":
        is_allowed = True
    elif role == "patient" and res["patient_id"] == user_id:
        is_allowed = True
    elif role == "pharmacy":
        pharmacy = get_current_pharmacy(user_id)
        if pharmacy and pharmacy["id"] == res["pharmacy_id"]:
            is_allowed = True

    if not is_allowed:
        abort(403)

    raw_path = res["prescription_path"]
    if not raw_path:
        return render_template("prescription_not_found.html"), 404

    base_file = os.path.basename(str(raw_path).strip())
    real_path = resolve_private_file(base_file)

    if not real_path:
        return render_template("prescription_not_found.html"), 404

    mime, _ = mimetypes.guess_type(real_path)
    if base_file.lower().endswith(".pdf"):
        mime = "application/pdf"
    elif not mime:
        mime = "application/octet-stream"

    if request.args.get("download") == "1":
        return send_file(real_path, mimetype=mime, as_attachment=True, download_name=base_file)

    return send_file(real_path, mimetype=mime, as_attachment=False)


@app.route("/pharmacy/reservations/<int:reservation_id>/prescription-image")
def pharmacy_prescription_image(reservation_id):
    return redirect(url_for("prescription_file", reservation_id=reservation_id))


@app.route("/prescription/<int:prescription_id>/preview")
def prescription_preview(prescription_id):
    """
    Serves prescription preview image:
    - Allowed users: admin and the patient who owns it.
    - Resolves in private_uploads first, then static/uploads.
    """
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    role = session.get("role")

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, patient_id, preview_path, file_path FROM prescriptions WHERE id = ?", (prescription_id,))
    p = cursor.fetchone()
    if not p:
        abort(404)

    is_allowed = False
    if role == "admin":
        is_allowed = True
    elif role == "patient" and p["patient_id"] == user_id:
        is_allowed = True

    if not is_allowed:
        abort(403)

    raw_path = p["preview_path"] or p["file_path"]
    if not raw_path:
        abort(404)

    real_path = resolve_private_file(raw_path)
    if not real_path:
        abort(404)

    mime, _ = mimetypes.guess_type(real_path)
    if real_path.lower().endswith(".pdf"):
        mime = "application/pdf"
    elif not mime:
        mime = "image/png" if real_path.lower().endswith(".png") else "image/jpeg"

    return send_file(real_path, mimetype=mime, as_attachment=False)


@app.route("/prescription/preview-temp/<filename>")
def prescription_temp_preview(filename):
    """
    Serves temporary prescription preview shown immediately after upload:
    - Allowed users: admin and the patient whose session matches temp_preview_file.
    - Resolves in private_uploads first, then static/uploads.
    """
    if "user_id" not in session:
        return redirect(url_for("login"))

    role = session.get("role")
    base_file = os.path.basename(filename)

    is_allowed = False
    if role == "admin":
        is_allowed = True
    elif role == "patient" and session.get("temp_preview_file") == base_file:
        is_allowed = True

    if not is_allowed:
        abort(403)

    real_path = resolve_private_file(base_file)
    if not real_path:
        abort(404)

    mime, _ = mimetypes.guess_type(real_path)
    if not mime:
        mime = "image/png" if real_path.lower().endswith(".png") else "image/jpeg"

    return send_file(real_path, mimetype=mime, as_attachment=False)


@app.route("/pharmacy/license-document/<int:pharmacy_id>")
def pharmacy_license_document(pharmacy_id):
    """
    Serves pharmacy license document with permission check:
    - Allowed users: admin and the pharmacy owner.
    - Resolves in private_uploads first, then static/uploads.
    """
    if "user_id" not in session:
        return redirect(url_for("login"))

    user_id = session["user_id"]
    role = session.get("role")

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id, user_id, document_path FROM pharmacies WHERE id = ?", (pharmacy_id,))
    p = cursor.fetchone()
    if not p:
        abort(404)

    is_allowed = False
    if role == "admin":
        is_allowed = True
    elif role == "pharmacy" and p["user_id"] == user_id:
        is_allowed = True

    if not is_allowed:
        abort(403)

    raw_path = p["document_path"]
    if not raw_path:
        abort(404)

    real_path = resolve_private_file(raw_path)
    if not real_path:
        abort(404)

    mime, _ = mimetypes.guess_type(real_path)
    if real_path.lower().endswith(".pdf"):
        mime = "application/pdf"
    elif not mime:
        mime = "application/octet-stream"

    return send_file(real_path, mimetype=mime, as_attachment=False)


@app.route("/pharmacy/reservations/accept/<int:reservation_id>", methods=["POST"])
def pharmacy_accept_reservation(reservation_id):
    """
    Accept reservation:
    - Enforces prescription check: cannot accept if prescription is unverified or invalid.
    - Atomically reduces stock and updates reservation status in the SAME transaction.
    - Single commit with rollback on error.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("""
            SELECT r.*, m.name as med_name, m.needs_prescription
            FROM reservations r
            JOIN medicines m ON r.medicine_id = m.id
            WHERE r.id = ? AND r.pharmacy_id = ?
        """, (reservation_id, pharmacy["id"]))
        res = cursor.fetchone()

        if not res:
            flash("Reservation not found.", "warning")
            return redirect(url_for("pharmacy_reservations"))

        if res["status"] != "Pending":
            flash("Reservation is not pending.", "warning")
            return redirect(url_for("pharmacy_reservations"))

        # Check prescription verification requirement
        if res["needs_prescription"] == 1:
            if res["prescription_status"] == "Pending verification":
                flash("Please verify the doctor's prescription (mark Valid) before accepting this order.", "warning")
                return redirect(url_for("pharmacy_reservations"))

            if res["prescription_status"] == "Not valid":
                flash("Cannot accept an order with an invalid prescription. Please reject the reservation.", "danger")
                return redirect(url_for("pharmacy_reservations"))

        # Deduct quantity from inventory and update status in the same transaction
        cursor.execute("""
            UPDATE inventory
            SET quantity = MAX(0, quantity - ?)
            WHERE pharmacy_id = ? AND medicine_id = ?
        """, (res["quantity"], pharmacy["id"], res["medicine_id"]))

        cursor.execute("UPDATE reservations SET status = 'Accepted' WHERE id = ?", (reservation_id,))

        # Notify patient (directing to demo pay page if Pay online (demo))
        if res["payment_method"] == "Pay online (demo)" and (res["payment_status"] or "Unpaid") != "Paid":
            total_amt = round(res["quantity"] * (res["unit_price"] or 0), 2)
            add_notification(db, res["patient_id"], f"Your reservation for {res['med_name']} was accepted by {pharmacy['name']}! Please pay online (demo): Rs {total_amt:.2f}", f"/pay/{reservation_id}", reservation_id=reservation_id)
        else:
            add_notification(db, res["patient_id"], f"Your reservation for {res['med_name']} was accepted by {pharmacy['name']}", "/my-reservations", reservation_id=reservation_id)

        # Check stock alerts (low/out)
        check_stock_alert(db, pharmacy["id"], res["medicine_id"])

        db.commit()
        flash(f"Reservation #{reservation_id} accepted! Stock reduced by {res['quantity']} units.", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_reservations"))


@app.route("/pharmacy/reservations/reject/<int:reservation_id>", methods=["POST"])
def pharmacy_reject_reservation(reservation_id):
    """
    Reject reservation: logs rejection reason.
    Restores stock if already accepted, marks payment Refunded if paid online, notifies patient.
    Marks earlier notifications about this order as read.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))

    reason = request.form.get("reject_reason", "").strip()
    if not reason:
        flash("Rejection reason is required.", "warning")
        return redirect(url_for("pharmacy_reservations"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("""
            SELECT r.*, m.name as med_name
            FROM reservations r
            JOIN medicines m ON r.medicine_id = m.id
            WHERE r.id = ? AND r.pharmacy_id = ?
        """, (reservation_id, pharmacy["id"]))
        res = cursor.fetchone()

        if res:
            # If it was previously accepted, ready, or out for delivery, return stock back to inventory
            if res["status"] in ["Accepted", "Ready", "Out for delivery"]:
                cursor.execute("""
                    UPDATE inventory
                    SET quantity = quantity + ?
                    WHERE pharmacy_id = ? AND medicine_id = ?
                """, (res["quantity"], pharmacy["id"], res["medicine_id"]))
                check_stock_alert(db, pharmacy["id"], res["medicine_id"])

            # Clear all earlier alerts for this finished order
            clear_earlier_order_notifications(db, reservation_id)

            if res["payment_method"] == "Pay online (demo)" and (res["payment_status"] or "") == "Paid":
                total_amt = round(res["quantity"] * (res["unit_price"] or 0), 2)
                cursor.execute("""
                    UPDATE reservations
                    SET status = 'Rejected', reject_reason = ?, payment_status = 'Refunded (demo)'
                    WHERE id = ?
                """, (reason, reservation_id))
                add_notification(db, res["patient_id"], f"Your payment of Rs {total_amt:.2f} will be refunded (demo). Order #{reservation_id} was rejected by {pharmacy['name']}. Reason: {reason}", "/my-reservations", reservation_id=reservation_id)
            else:
                cursor.execute("""
                    UPDATE reservations
                    SET status = 'Rejected', reject_reason = ?
                    WHERE id = ?
                """, (reason, reservation_id))
                add_notification(db, res["patient_id"], f"Your reservation for {res['med_name']} was rejected by {pharmacy['name']}. Reason: {reason}", "/my-reservations", reservation_id=reservation_id)

            db.commit()
            flash(f"Reservation #{reservation_id} rejected. Stock restored to inventory.", "info")
        else:
            flash("Reservation not found.", "warning")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_reservations"))


@app.route("/pharmacy/reservations/status/<int:reservation_id>", methods=["POST"])
@app.route("/pharmacy/reservations/status/<int:reservation_id>/<path:new_status>", methods=["POST"])
def pharmacy_update_status(reservation_id, new_status=None):
    """
    Progress reservation lifecycle: 'Ready', 'Out for delivery', 'Delivered', or 'Completed'.
    Handles counter cash payment receipt, cash on delivery receipt, and online payment lock.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))

    if not new_status:
        new_status = request.form.get("status")

    allowed_statuses = ["Ready", "Out for delivery", "Delivered", "Completed"]
    if new_status not in allowed_statuses:
        flash("Invalid status update.", "danger")
        return redirect(url_for("pharmacy_reservations"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("""
            SELECT r.*, m.name as medicine_name
            FROM reservations r
            JOIN medicines m ON r.medicine_id = m.id
            WHERE r.id = ? AND r.pharmacy_id = ?
        """, (reservation_id, pharmacy["id"]))
        res_row = cursor.fetchone()

        if res_row:
            # If Pay online (demo) and Unpaid, block Ready, Out for delivery, Delivered, Completed until paid
            if res_row["payment_method"] == "Pay online (demo)" and (res_row["payment_status"] or "Unpaid") != "Paid":
                if new_status in ["Ready", "Out for delivery", "Delivered", "Completed"]:
                    flash(f"Waiting for online payment before updating order #{reservation_id}.", "warning")
                    return redirect(url_for("pharmacy_reservations"))

            # Determine payment status updates
            pay_status = res_row["payment_status"] or "Unpaid"
            paid_at = res_row["paid_at"]
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            if new_status == "Completed" and res_row["payment_method"] == "Pay at pharmacy":
                pay_status = "Paid"
                paid_at = now_str
            elif new_status in ["Delivered", "Completed"] and res_row["payment_method"] == "Cash on delivery":
                pay_status = "Paid"
                paid_at = now_str

            cursor.execute("""
                UPDATE reservations
                SET status = ?, payment_status = ?, paid_at = ?
                WHERE id = ? AND pharmacy_id = ?
            """, (new_status, pay_status, paid_at, reservation_id, pharmacy["id"]))

            # If order is Completed or Delivered, clear earlier alerts for this order
            if new_status in ["Completed", "Delivered"]:
                clear_earlier_order_notifications(db, reservation_id)

            total_amt = round(res_row["quantity"] * (res_row["unit_price"] or 0), 2)
            if new_status == "Out for delivery" and res_row["payment_method"] == "Cash on delivery":
                add_notification(db, res_row["patient_id"], f"Keep Rs {total_amt:.2f} ready. You pay cash when the medicine arrives.", "/my-reservations", reservation_id=reservation_id)
            else:
                add_notification(db, res_row["patient_id"], f"Your reservation for {res_row['medicine_name']} was marked {new_status} by {pharmacy['name']}", "/my-reservations", reservation_id=reservation_id)

            db.commit()
            flash(f"Order #{reservation_id} marked as '{new_status}'.", "success")
        else:
            flash("Reservation not found.", "warning")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_reservations"))


@app.route("/pharmacy/reservations/verify-prescription/<int:reservation_id>", methods=["POST"])
@app.route("/pharmacy/reservations/verify-prescription/<int:reservation_id>/<int:valid>", methods=["POST"])
def pharmacy_verify_prescription(reservation_id, valid=None):
    """
    Pharmacist prescription verification action.
    Marks prescription as 'Valid' or 'Not valid' (requires reason if not valid).
    Notifies the patient and updates all reservations sharing this prescription.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session["user_id"])
    if not pharmacy:
        return redirect(url_for("login"))

    if valid is None:
        valid_val = request.form.get("valid", "1")
        valid = 1 if valid_val in ["1", 1, True, "true"] else 0

    reject_reason = request.form.get("reject_reason", "").strip()
    if valid == 0 and not reject_reason:
        flash("A reason is required when marking a prescription Not valid.", "warning")
        return redirect(url_for("pharmacy_reservations"))

    status_text = "Valid" if valid == 1 else "Not valid"

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("SELECT * FROM reservations WHERE id = ? AND pharmacy_id = ?", (reservation_id, pharmacy["id"]))
        res = cursor.fetchone()
        if not res:
            flash("Reservation not found.", "warning")
            return redirect(url_for("pharmacy_reservations"))

        # Update this reservation and any others sharing the same prescription_path
        if res["prescription_path"]:
            cursor.execute("""
                UPDATE reservations
                SET prescription_status = ?
                WHERE prescription_path = ? AND pharmacy_id = ?
            """, (status_text, res["prescription_path"], pharmacy["id"]))
        else:
            cursor.execute("""
                UPDATE reservations
                SET prescription_status = ?
                WHERE id = ? AND pharmacy_id = ?
            """, (status_text, reservation_id, pharmacy["id"]))

        # Notify patient
        notif_msg = f"Your prescription for order #{reservation_id} was marked {status_text} by {pharmacy['name']}."
        if valid == 0 and reject_reason:
            notif_msg += f" Reason: {reject_reason}"
        add_notification(db, res["patient_id"], notif_msg, "/my-reservations", reservation_id=reservation_id)

        db.commit()
        flash(f"Prescription for order #{reservation_id} marked as {status_text}.", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("pharmacy_reservations"))


# ==============================================================================
# 6. PATIENT FACING: SEARCH, DISTANCE, ALTERNATIVES & RESERVATION
# ==============================================================================

@app.route("/")
def home():
    """
    Patient Home Page: Hero search bar, geolocation button, nearby hospitals strip,
    and prescription upload CTA. Read-only.
    """
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM hospitals ORDER BY name ASC")
    hospitals = cursor.fetchall()

    return render_template("patient_home.html", hospitals=hospitals)


@app.route("/search")
def search():
    """
    Search Medicines Route:
    - Calculates distance using Haversine formula from patient location or selected hospital
    - Compares prices and badges the 'Cheapest'
    - Displays 'In Stock', 'Low Stock', or 'Out of Stock'
    - Suggests salt-based alternatives with savings calculation. Read-only.
    """
    query = request.args.get("q", "").strip()
    hospital_id = request.args.get("hospital_id", "")
    sort_by = request.args.get("sort", "nearest")

    # Default location coordinates if browser geolocation is not yet available
    default_lat, default_lng = 21.3498, 74.8812
    try:
        user_lat = float(request.args.get("lat", default_lat))
        user_lng = float(request.args.get("lng", default_lng))
    except (ValueError, TypeError):
        user_lat, user_lng = default_lat, default_lng

    active_hospital = None
    db = get_db()
    cursor = db.cursor()

    # If searching near a specific hospital, use the hospital's coordinates
    if hospital_id:
        cursor.execute("SELECT * FROM hospitals WHERE id = ?", (hospital_id,))
        active_hospital = cursor.fetchone()
        if active_hospital:
            user_lat = active_hospital["lat"]
            user_lng = active_hospital["lng"]

    # 1. Search for matching medicine and stock in approved pharmacies
    cursor.execute("""
        SELECT i.id as inventory_id, i.quantity, i.price, i.expiry_date,
               m.id as medicine_id, m.name as medicine_name, m.salt, m.price_mrp, m.needs_prescription,
               p.id as pharmacy_id, p.name as pharmacy_name, p.address, p.lat as pharma_lat, p.lng as pharma_lng,
               u.phone as pharmacy_phone
        FROM inventory i
        JOIN medicines m ON i.medicine_id = m.id
        JOIN pharmacies p ON i.pharmacy_id = p.id
        JOIN users u ON p.user_id = u.id
        WHERE p.status = 'Approved'
          AND (m.name LIKE ? OR m.salt LIKE ?)
    """, (f"%{query}%", f"%{query}%"))
    raw_results = cursor.fetchall()

    # Process results: calculate Haversine distance for each pharmacy
    results = []
    min_price = float("inf")
    matched_salt = None

    for row in raw_results:
        item = dict(row)
        dist = haversine_distance(user_lat, user_lng, item["pharma_lat"], item["pharma_lng"])
        item["distance_km"] = round(dist, 2)
        results.append(item)

        if not matched_salt:
            matched_salt = item["salt"]

        if item["quantity"] > 0 and item["price"] < min_price:
            min_price = item["price"]

    # Fetch pharmacy ratings summary
    cursor.execute("""
        SELECT pharmacy_id, AVG(stars) as avg_stars, COUNT(id) as rating_count
        FROM ratings
        GROUP BY pharmacy_id
    """)
    ratings_map = {row["pharmacy_id"]: (round(row["avg_stars"], 1), row["rating_count"]) for row in cursor.fetchall()}

    # Mark the cheapest in-stock option and attach rating info
    for item in results:
        item["is_cheapest"] = (item["quantity"] > 0 and item["price"] == min_price)
        avg_r, r_cnt = ratings_map.get(item["pharmacy_id"], (None, 0))
        item["avg_rating"] = avg_r
        item["rating_count"] = r_cnt

    # Sort results
    if sort_by == "cheapest":
        results.sort(key=lambda x: (x["quantity"] == 0, x["price"], x["distance_km"]))
    elif sort_by == "top_rated":
        results.sort(key=lambda x: (x["quantity"] == 0, -(x["avg_rating"] or 0), -(x["rating_count"] or 0), x["distance_km"]))
    else:  # 'nearest'
        results.sort(key=lambda x: (x["quantity"] == 0, x["distance_km"], x["price"]))

    # 2. Find generic alternatives with the SAME salt composition
    alternatives = []
    if matched_salt:
        cursor.execute("""
            SELECT m.id, m.name, m.salt, m.price_mrp, m.needs_prescription,
                   COUNT(DISTINCT i.pharmacy_id) as pharmacy_count,
                   MIN(i.price) as min_store_price
            FROM medicines m
            LEFT JOIN inventory i ON m.id = i.medicine_id
            WHERE m.salt = ? AND m.name NOT LIKE ?
            GROUP BY m.id
        """, (matched_salt, f"%{query}%"))
        alt_rows = cursor.fetchall()

        for alt in alt_rows:
            alt_dict = dict(alt)
            # Calculate savings compared to MRP or first searched item
            alt_price = alt_dict["min_store_price"] or alt_dict["price_mrp"]
            searched_ref_price = results[0]["price"] if results else alt_dict["price_mrp"]
            alt_dict["savings"] = max(0.0, searched_ref_price - alt_price)
            alternatives.append(alt_dict)

    # Log search query into search_log (only when query is present, avoiding duplicate logs on simple sort/filter reload)
    if query:
        last_logged = session.get("last_search_logged")
        if last_logged != query.lower():
            try:
                matched_id = results[0]["medicine_id"] if results else None
                s_now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                cursor.execute("""
                    INSERT INTO search_log (user_id, query, medicine_id, created_at)
                    VALUES (?, ?, ?, ?)
                """, (session.get("user_id"), query, matched_id, s_now))
                db.commit()
                session["last_search_logged"] = query.lower()
            except Exception as e:
                print("Search log insert error:", e)

    return render_template(
        "search_results.html",
        query=query,
        results=results,
        alternatives=alternatives,
        salt_name=matched_salt,
        user_lat=user_lat,
        user_lng=user_lng,
        sort_by=sort_by,
        hospital_id=hospital_id,
        active_hospital=active_hospital
    )


@app.route("/reserve", methods=["POST"])
def reserve():
    """
    Patient Reservation Handler:
    - Validates stock and calculates unit price on server
    - Validates payment method according to delivery type
    - Enforces prescription upload if medicine needs_prescription == 1
    - Creates a 2-hour hold reservation in one transaction
    """
    if "user_id" not in session or session.get("role") != "patient":
        flash("Please log in as a patient to reserve medicines.", "warning")
        return redirect(url_for("login"))

    patient_id = session["user_id"]
    try:
        medicine_id = int(request.form.get("medicine_id", 0))
        pharmacy_id = int(request.form.get("pharmacy_id", 0))
        quantity = max(1, int(request.form.get("quantity", 1)))
    except (ValueError, TypeError):
        flash("Invalid reservation parameters.", "warning")
        return redirect(url_for("home"))

    delivery_type = request.form.get("delivery_type", "pickup")
    address = request.form.get("address", "").strip() if delivery_type == "delivery" else None

    if delivery_type == "delivery" and not address:
        flash("Delivery address is required for home delivery.", "warning")
        return redirect(url_for("home"))

    # Server-side validation of payment method according to delivery type
    raw_payment = request.form.get("payment_method", "").strip()
    if delivery_type == "delivery":
        if raw_payment not in ["Cash on delivery", "Pay online (demo)"]:
            payment_method = "Cash on delivery"
        else:
            payment_method = raw_payment
    else:
        # Pickup: Pay online (demo) only
        payment_method = "Pay online (demo)"

    db = get_db()
    cursor = db.cursor()

    # Check medicine prescription requirement
    cursor.execute("SELECT name, needs_prescription FROM medicines WHERE id = ?", (medicine_id,))
    medicine = cursor.fetchone()
    if not medicine:
        flash("Medicine not found.", "danger")
        return redirect(url_for("home"))

    # Check inventory availability & get unit price
    cursor.execute("""
        SELECT quantity, price FROM inventory
        WHERE pharmacy_id = ? AND medicine_id = ?
    """, (pharmacy_id, medicine_id))
    inv = cursor.fetchone()

    if not inv or inv["quantity"] < quantity:
        flash("Sorry, this pharmacy does not have enough stock remaining.", "warning")
        return redirect(url_for("home"))

    unit_price = float(inv["price"])

    # Handle prescription file upload
    rx_filename = None
    rx_status = "Not required"

    if medicine["needs_prescription"] == 1:
        rx_file = request.files.get("prescription_file")
        safe_name, err_msg = validate_and_save_prescription(rx_file, patient_id)
        if not safe_name:
            flash(err_msg or "Doctor's prescription is required for this medicine. Please attach a valid file.", "warning")
            return redirect(url_for("home"))
        rx_filename = safe_name
        rx_status = "Pending verification"

    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        cursor.execute("""
            INSERT INTO reservations (
                patient_id, pharmacy_id, medicine_id, quantity, delivery_type,
                address, status, prescription_path, prescription_status, doc_check,
                unit_price, payment_method, payment_status, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'Pending', ?, ?, 'Not auto-checked', ?, ?, 'Unpaid', ?)
        """, (patient_id, pharmacy_id, medicine_id, quantity, delivery_type, address, rx_filename, rx_status, unit_price, payment_method, created_at))
        reservation_id = cursor.lastrowid

        # Notify pharmacy owner
        cursor.execute("SELECT user_id FROM pharmacies WHERE id = ?", (pharmacy_id,))
        ph_owner = cursor.fetchone()
        if ph_owner:
            add_notification(db, ph_owner["user_id"], f"New reservation: {medicine['name']} x {quantity}", "/pharmacy/reservations", reservation_id=reservation_id)

        db.commit()
        flash("Medicine reserved successfully! The pharmacy holds this order for 2 hours.", "success")
        return redirect(url_for("my_reservations"))
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")
        return redirect(url_for("home"))


@app.route("/my-reservations")
def my_reservations():
    """
    Patient Reservations Page: View order status badges, pickup details, and cancellation.
    Sweeps expired reservations before rendering. Supports Active and Past orders tabs.
    """
    if "user_id" not in session or session.get("role") != "patient":
        flash("Please log in as a patient to view your reservations.", "warning")
        return redirect(url_for("login"))

    db = get_db()
    check_expired_reservations(db)

    cursor = db.cursor()
    cursor.execute("""
        SELECT r.*, m.name as medicine_name, m.needs_prescription, p.name as pharmacy_name, p.address as pharmacy_address,
               CASE WHEN p.status = 'Approved' THEN u.phone ELSE NULL END as pharmacy_phone,
               rt.stars, rt.comment, rt.id as rating_id
        FROM reservations r
        JOIN medicines m ON r.medicine_id = m.id
        JOIN pharmacies p ON r.pharmacy_id = p.id
        JOIN users u ON p.user_id = u.id
        LEFT JOIN ratings rt ON r.id = rt.reservation_id
        WHERE r.patient_id = ?
        ORDER BY r.id DESC
    """, (session["user_id"],))
    reservations = cursor.fetchall()

    unavailable = session.pop("unavailable_medicines", None)

    active_statuses = ('Pending', 'Accepted', 'Ready', 'Out for delivery')
    active_reservations = [r for r in reservations if r["status"] in active_statuses]
    history_reservations = [r for r in reservations if r["status"] not in active_statuses]

    return render_template(
        "my_reservations.html",
        reservations=reservations,
        active_reservations=active_reservations,
        history_reservations=history_reservations,
        active_count=len(active_reservations),
        history_count=len(history_reservations),
        unavailable_medicines=unavailable
    )


@app.route("/reservations/<int:reservation_id>/rate", methods=["POST"])
def rate_reservation(reservation_id):
    """
    Patient Action: Rate a completed reservation (1 to 5 stars + optional comment up to 200 chars).
    Enforces that only the patient who made the reservation can rate, and only if status is Completed.
    """
    if "user_id" not in session or session.get("role") != "patient":
        return redirect(url_for("login"))

    patient_id = session["user_id"]
    try:
        stars = int(request.form.get("stars", 0))
    except (ValueError, TypeError):
        stars = 0

    comment = request.form.get("comment", "").strip()[:200]
    if not comment:
        comment = None

    if stars < 1 or stars > 5:
        flash("Please provide a rating between 1 and 5 stars.", "warning")
        return redirect(url_for("my_reservations"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("SELECT * FROM reservations WHERE id = ?", (reservation_id,))
        res = cursor.fetchone()

        # Server-side validation: patient ownership + status is Completed or Delivered
        if not res or res["patient_id"] != patient_id or res["status"] not in ("Completed", "Delivered"):
            flash("Only completed or delivered reservations made by your account can be rated.", "danger")
            return redirect(request.form.get("next") or url_for("my_reservations"))

        # Ensure unique rating per reservation
        cursor.execute("SELECT id FROM ratings WHERE reservation_id = ?", (reservation_id,))
        if cursor.fetchone():
            flash("You have already submitted a rating for this reservation.", "info")
            return redirect(request.form.get("next") or url_for("my_reservations"))

        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("""
            INSERT INTO ratings (reservation_id, patient_id, pharmacy_id, stars, comment, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (reservation_id, patient_id, res["pharmacy_id"], stars, comment, created_at))

        # Send notification to pharmacy owner: "You received a <stars>-star rating"
        cursor.execute("SELECT user_id FROM pharmacies WHERE id = ?", (res["pharmacy_id"],))
        ph_owner = cursor.fetchone()
        if ph_owner:
            add_notification(db, ph_owner["user_id"], f"You received a {stars}-star rating", "/pharmacy/dashboard")

        db.commit()
        flash(f"Thank you for rating {stars} star{'s' if stars > 1 else ''}!", "success")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(request.form.get("next") or url_for("my_reservations"))


@app.route("/cancel-reservation/<int:reservation_id>", methods=["POST"])
def cancel_reservation(reservation_id):
    """
    Patient Action: Cancel a pending or accepted reservation.
    Restores stock if already accepted, marks payment as 'Refunded (demo)' if paid online.
    Clears earlier notifications for this order.
    """
    if "user_id" not in session or session.get("role") != "patient":
        return redirect(url_for("login"))

    db = get_db()
    try:
        cursor = db.cursor()
        cursor.execute("SELECT * FROM reservations WHERE id = ? AND patient_id = ?", (reservation_id, session["user_id"]))
        res = cursor.fetchone()

        if not res or res["status"] not in ["Pending", "Accepted"]:
            flash("This reservation cannot be cancelled.", "warning")
            return redirect(url_for("my_reservations"))

        # Restore inventory if already accepted
        if res["status"] == "Accepted":
            cursor.execute("""
                UPDATE inventory
                SET quantity = quantity + ?
                WHERE pharmacy_id = ? AND medicine_id = ?
            """, (res["quantity"], res["pharmacy_id"], res["medicine_id"]))
            check_stock_alert(db, res["pharmacy_id"], res["medicine_id"])

        # Mark all earlier notifications about this order as read
        clear_earlier_order_notifications(db, reservation_id)

        # Notify pharmacy about patient cancellation
        cursor.execute("SELECT user_id FROM pharmacies WHERE id = ?", (res["pharmacy_id"],))
        ph_owner = cursor.fetchone()
        if ph_owner:
            add_notification(db, ph_owner["user_id"], f"Reservation #{reservation_id} was cancelled by patient.", "/pharmacy/reservations", reservation_id=reservation_id)

        if res["payment_method"] == "Pay online (demo)" and (res["payment_status"] or "") == "Paid":
            total_amt = round(res["quantity"] * (res["unit_price"] or 0), 2)
            cursor.execute("""
                UPDATE reservations
                SET status = 'Cancelled', payment_status = 'Refunded (demo)'
                WHERE id = ? AND patient_id = ?
            """, (reservation_id, session["user_id"]))
            add_notification(db, session["user_id"], f"Your payment of Rs {total_amt:.2f} will be refunded (demo)", "/my-reservations", reservation_id=reservation_id)
        else:
            cursor.execute("""
                UPDATE reservations
                SET status = 'Cancelled'
                WHERE id = ? AND patient_id = ?
            """, (reservation_id, session["user_id"]))

        db.commit()
        flash("Your reservation has been cancelled.", "info")
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")

    return redirect(url_for("my_reservations"))


# ==============================================================================
# 7. PRESCRIPTION UPLOAD & DIRECT PHARMACY RESERVATIONS
# ==============================================================================

def match_prescription_medicines(ocr_text, all_medicines):
    """
    Matches OCR text against the master medicines catalog:
    - Normalizes text & medicine names (lowercase, letters and digits only)
    - Checks if base name (before bracket) is inside normalized text
    - Uses difflib.get_close_matches (cutoff 0.85) on word windows
    - Matches salt and strength if text only names a salt (e.g. Paracetamol 650)
    - Deduplicates by medicine ID; prefers brand match over salt-only match for same salt
    """
    def _norm(s):
        return re.sub(r"[^a-z0-9]", "", (s or "").lower())

    norm_ocr = _norm(ocr_text)
    words = re.findall(r"[a-z0-9]+", ocr_text.lower())
    ignore_words = {"tab", "tablet", "daily", "after", "before", "food", "days", "night", "capsule", "cap", "syrup"}
    ocr_tokens = [w for w in words if len(w) >= 4 and w not in ignore_words]
    ocr_numbers = set(re.findall(r"\d+", ocr_text))

    brand_matches = {}  # med_id -> med
    salt_matches = {}   # (salt, strength_tuple) -> med

    for med in all_medicines:
        m_id = med["id"]
        m_name = med["name"]
        m_salt = med["salt"]

        base_name = m_name.split("(")[0].strip()
        norm_base = _norm(base_name)
        norm_base_clean = re.sub(r"(mg|ml|tablet|tab)$", "", norm_base)

        # 1. Base name inside normalized text
        if norm_base and len(norm_base) >= 4 and (norm_base in norm_ocr or (norm_base_clean and len(norm_base_clean) >= 4 and norm_base_clean in norm_ocr)):
            brand_matches[m_id] = med
            continue

        # 2. difflib word window comparison
        base_words = [w for w in re.findall(r"[a-z0-9]+", base_name.lower()) if len(w) >= 4 and w not in ignore_words]
        if base_words:
            matched_words = 0
            for bw in base_words:
                close = difflib.get_close_matches(bw, ocr_tokens, n=1, cutoff=0.85)
                if close:
                    matched_words += 1
            if matched_words == len(base_words):
                brand_matches[m_id] = med
                continue

        # 3. Salt and strength match
        salt_norm = _norm(m_salt)
        salt_words = [w for w in re.findall(r"[a-z0-9]+", m_salt.lower()) if len(w) >= 4 and w not in ignore_words]
        salt_matched = False
        if salt_norm and salt_norm in norm_ocr:
            salt_matched = True
        elif salt_words and all(difflib.get_close_matches(sw, ocr_tokens, n=1, cutoff=0.85) for sw in salt_words):
            salt_matched = True

        if salt_matched:
            med_strengths = re.findall(r"\d+", m_name)
            if med_strengths:
                if any(st in ocr_numbers for st in med_strengths):
                    salt_key = (m_salt.lower(), tuple(med_strengths))
                    if salt_key not in salt_matches:
                        salt_matches[salt_key] = med
            else:
                salt_key = (m_salt.lower(), ())
                if salt_key not in salt_matches:
                    salt_matches[salt_key] = med

    # Deduplicate: if brand match and salt-only match point to same salt, keep brand match
    brand_salts = {m["salt"].lower() for m in brand_matches.values()}
    filtered_salt_matches = [m for (salt, _), m in salt_matches.items() if salt not in brand_salts]

    combined = list(brand_matches.values()) + filtered_salt_matches
    seen = set()
    result = []
    for m in combined:
        if m["id"] not in seen:
            seen.add(m["id"])
            result.append(m["id"])
    return result


@app.route("/upload-prescription", methods=["GET", "POST"])
def upload_prescription():
    """
    Prescription Upload Page:
    - Accepts images (JPG, PNG, WEBP, BMP, TIFF) and PDF up to 10 MB
    - Clean image / PDF reading with text extraction or OCR
    - Preview generation for PDF page 1 saved next to PDF
    - Matches medicines and redirects to /prescription/<id>/compare
    """
    if "user_id" not in session or session.get("role") != "patient":
        flash("Please log in as a patient to upload a prescription.", "warning")
        return redirect(url_for("login"))

    if request.method == "POST":
        patient_id = session["user_id"]
        rx_file = request.files.get("prescription")
        if not rx_file or not rx_file.filename:
            flash("Please select a prescription file (JPG, PNG, WEBP, BMP, TIFF, PDF, up to 10 MB).", "warning")
            return render_template("upload_prescription.html")

        ext = rx_file.filename.rsplit(".", 1)[-1].lower() if "." in rx_file.filename else ""
        if ext not in ALLOWED_EXTENSIONS:
            _log_blocked_upload(patient_id, "Invalid file format")
            flash("Please upload a supported file (JPG, PNG, WEBP, BMP, TIFF, PDF, up to 10 MB).", "warning")
            return render_template("upload_prescription.html")

        try:
            content = rx_file.read()
        except Exception as e:
            print("File read error:", e)
            _log_blocked_upload(patient_id, "File read error")
            flash("Could not read uploaded file.", "danger")
            return render_template("upload_prescription.html")

        if len(content) == 0 or len(content) > 10 * 1024 * 1024:
            _log_blocked_upload(patient_id, "File too large")
            flash("Prescription file must be under 10 MB.", "warning")
            return render_template("upload_prescription.html")

        ocr_text = ""
        preview_name = None
        page_count = 1
        safe_name = None
        saved_path = None

        if ext == "pdf":
            # 2. Server checks for a PDF
            if not content.startswith(b"%PDF"):
                print("PDF failure: File does not start with %PDF magic bytes")
                _log_blocked_upload(patient_id, "Invalid PDF magic bytes")
                flash("This PDF cannot be opened. Please upload a different file.", "warning")
                return render_template("upload_prescription.html")

            if fitz is None:
                print("pymupdf import failure: fitz library is not available")
                flash("This PDF cannot be opened. Please upload a different file.", "warning")
                return render_template("upload_prescription.html")

            try:
                doc = fitz.open(stream=content, filetype="pdf")
            except Exception as e:
                print("PDF corrupt/open failure:", e)
                _log_blocked_upload(patient_id, "Corrupt PDF")
                flash("This PDF cannot be opened. Please upload a different file.", "warning")
                return render_template("upload_prescription.html")

            if doc.is_encrypted or doc.needs_pass:
                print("PDF failure: PDF is password-protected")
                doc.close()
                _log_blocked_upload(patient_id, "Password-protected PDF")
                flash("This PDF cannot be opened. Please upload a different file.", "warning")
                return render_template("upload_prescription.html")

            if doc.page_count == 0:
                print("PDF failure: PDF has 0 pages (empty)")
                doc.close()
                _log_blocked_upload(patient_id, "Empty PDF")
                flash("This PDF cannot be opened. Please upload a different file.", "warning")
                return render_template("upload_prescription.html")

            if doc.page_count > 5:
                doc.close()
                flash("Please upload a PDF with at most 5 pages.", "warning")
                return render_template("upload_prescription.html")

            page_count = doc.page_count
            safe_name = f"rx_{uuid.uuid4().hex}.pdf"
            saved_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
            try:
                with open(saved_path, "wb") as f:
                    f.write(content)
            except Exception as e:
                print("File save failure:", e)
                doc.close()
                flash("Error saving file on server.", "danger")
                return render_template("upload_prescription.html")

            # 5. Render page 1 to PNG preview (about 900 px wide)
            try:
                first_page = doc[0]
                p_width = first_page.rect.width
                scale = (900.0 / p_width) if p_width > 0 else 1.0
                mat = fitz.Matrix(scale, scale)
                pix = first_page.get_pixmap(matrix=mat)
                preview_name = f"rx_prev_{uuid.uuid4().hex}.png"
                preview_path = os.path.join(app.config["UPLOAD_FOLDER"], preview_name)
                pix.save(preview_path)
            except Exception as e:
                print("PDF render failure (preview):", e)

            # 3. Reading a PDF
            # 3a. Try text inside the PDF first (read up to 3 pages)
            num_read = min(doc.page_count, 3)
            extracted_text = ""
            try:
                for p_idx in range(num_read):
                    t = doc[p_idx].get_text()
                    if t:
                        extracted_text += t + "\n"
            except Exception as e:
                print("PDF text extraction failure:", e)

            if len(extracted_text.strip()) > 50:
                ocr_text = extracted_text.strip()
            else:
                # 3b. Render each page (first 3) at ~200 dpi, convert to Pillow, run OCR cleaning & pytesseract
                page_texts = []
                for p_idx in range(num_read):
                    try:
                        page = doc[p_idx]
                        mat = fitz.Matrix(200.0 / 72.0, 200.0 / 72.0)
                        pix = page.get_pixmap(matrix=mat)
                        img = Image.open(io.BytesIO(pix.tobytes("png")))

                        # OCR cleaning
                        img = img.convert("L")
                        img = ImageOps.autocontrast(img)
                        if img.width < 1500:
                            s = 1500.0 / img.width
                            img = img.resize((1500, int(img.height * s)), Image.Resampling.LANCZOS)
                        img = img.filter(ImageFilter.SHARPEN)

                        txt = pytesseract.image_to_string(img)
                        if txt:
                            page_texts.append(txt)
                    except Exception as e:
                        print(f"PDF OCR / render failure on page {p_idx + 1}:", e)

                ocr_text = "\n".join(page_texts).strip()

            doc.close()
            # 3c. If both fail, ocr_text remains empty, continue without error
        else:
            # Existing image flow
            try:
                verify_img = Image.open(io.BytesIO(content))
                verify_img.verify()
            except Exception as e:
                print("Image verify failure:", e)
                _log_blocked_upload(patient_id, "Corrupt image")
                flash("Invalid or corrupted image file.", "warning")
                return render_template("upload_prescription.html")

            safe_name = f"rx_{uuid.uuid4().hex}.{ext}"
            preview_name = safe_name
            page_count = 1
            saved_path = os.path.join(app.config["UPLOAD_FOLDER"], safe_name)
            try:
                with open(saved_path, "wb") as f:
                    f.write(content)
            except Exception as e:
                print("File save failure:", e)
                flash("Error saving file on server.", "danger")
                return render_template("upload_prescription.html")

            try:
                img = Image.open(io.BytesIO(content))
                img = img.convert("L")
                img = ImageOps.autocontrast(img)
                if img.width < 1500:
                    scale = 1500.0 / img.width
                    new_h = int(img.height * scale)
                    img = img.resize((1500, new_h), Image.Resampling.LANCZOS)
                img = img.filter(ImageFilter.SHARPEN)
            except Exception as e:
                print("Image preprocessing error:", e)
                img = None

            try:
                if img is not None:
                    ocr_text = pytesseract.image_to_string(img)
                else:
                    ocr_text = ""
            except Exception as e:
                print("OCR error:", e)
                flash("Automatic reading is not available on this computer.", "warning")
                return render_template("upload_prescription.html")

        # 4. Medicine matching, health-document check, and compare-page flow
        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT id, name, salt, price_mrp, needs_prescription FROM medicines")
        all_medicines = cursor.fetchall()

        matched_medicine_ids = match_prescription_medicines(ocr_text, all_medicines)

        # Health document check
        ocr_words = set(re.findall(r"[a-z0-9]+", ocr_text.lower()))
        found_medical_words = {w for w in MEDICAL_WORDS if w in ocr_words}

        if ocr_text.strip() and len(found_medical_words) < 3 and len(matched_medicine_ids) == 0:
            try:
                if saved_path and os.path.exists(saved_path):
                    os.remove(saved_path)
                if preview_name and preview_name != safe_name:
                    p_path = os.path.join(app.config["UPLOAD_FOLDER"], preview_name)
                    if os.path.exists(p_path):
                        os.remove(p_path)
            except Exception:
                pass
            _log_blocked_upload(patient_id, "Not a medical document")
            flash("This does not look like a medical or health document.", "warning")
            return render_template("upload_prescription.html")

        # If NO medicines were detected
        if len(matched_medicine_ids) == 0:
            session["temp_preview_file"] = preview_name
            return render_template("upload_prescription.html", no_medicines_found=True, preview_path=preview_name, page_count=page_count, is_pdf=(ext == "pdf"))

        # Save to prescriptions table and redirect to /prescription/<id>/compare
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ids_str = ",".join(str(m_id) for m_id in matched_medicine_ids)
        cursor.execute("""
            INSERT INTO prescriptions (patient_id, file_path, detected_medicine_ids, created_at, preview_path, page_count)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (patient_id, safe_name, ids_str, created_at, preview_name, page_count))
        db.commit()
        prescription_id = cursor.lastrowid

        return redirect(url_for("prescription_compare", prescription_id=prescription_id))

    return render_template("upload_prescription.html")


@app.route("/prescription/<int:prescription_id>/compare")
def prescription_compare(prescription_id):
    """
    Compare pharmacies page:
    - Only the patient who owns the prescription can view it
    - Prescription thumbnail and link to upload different prescription
    - Medicines found checklist (auto-submitting GET form)
    - Nearby approved pharmacies with availability counts, line prices, totals
    - Best match sorting by default (availability count, nearest, lowest total)
    """
    if "user_id" not in session or session.get("role") != "patient":
        flash("Please log in as a patient to view this page.", "warning")
        return redirect(url_for("login"))

    patient_id = session["user_id"]
    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT * FROM prescriptions WHERE id = ?", (prescription_id,))
    prescription = cursor.fetchone()
    if not prescription or prescription["patient_id"] != patient_id:
        flash("Prescription not found or unauthorized.", "warning")
        return redirect(url_for("home"))

    # Ensure preview exists for PDF prescriptions
    if prescription["file_path"] and prescription["file_path"].lower().endswith(".pdf"):
        cols = prescription.keys()
        if "preview_path" not in cols or not prescription["preview_path"]:
            prev_file, p_cnt = ensure_pdf_preview(prescription["file_path"])
            if prev_file:
                try:
                    cursor.execute("UPDATE prescriptions SET preview_path = ?, page_count = ? WHERE id = ?", (prev_file, p_cnt, prescription_id))
                    db.commit()
                    cursor.execute("SELECT * FROM prescriptions WHERE id = ?", (prescription_id,))
                    prescription = cursor.fetchone()
                except Exception:
                    pass

    # Parse detected medicine IDs
    raw_ids = [int(x.strip()) for x in prescription["detected_medicine_ids"].split(",") if x.strip().isdigit()]
    if not raw_ids:
        flash("No medicines found in this prescription.", "warning")
        return redirect(url_for("upload_prescription"))

    placeholders = ",".join(["?"] * len(raw_ids))
    cursor.execute(f"SELECT * FROM medicines WHERE id IN ({placeholders})", raw_ids)
    detected_medicines = cursor.fetchall()
    med_lookup = {m["id"]: m for m in detected_medicines}

    # Selected medicines and quantities from GET query parameters
    is_submitted = request.args.get("submitted") == "1"
    if is_submitted:
        selected_ids = [int(x) for x in request.args.getlist("med_ids") if x.isdigit()]
    else:
        selected_ids = [m["id"] for m in detected_medicines]

    requested_quantities = {}
    for m in detected_medicines:
        m_id = m["id"]
        qty_param = request.args.get(f"qty_{m_id}", "1")
        try:
            requested_quantities[m_id] = max(1, int(qty_param))
        except (ValueError, TypeError):
            requested_quantities[m_id] = 1

    # Location coordinates
    user_lat = request.args.get("lat")
    user_lng = request.args.get("lng")
    try:
        user_lat = float(user_lat) if user_lat is not None and user_lat != "" else None
        user_lng = float(user_lng) if user_lng is not None and user_lng != "" else None
    except (ValueError, TypeError):
        user_lat, user_lng = None, None

    sort_by = request.args.get("sort_by", "best_match")

    # Fetch approved pharmacies
    cursor.execute("""
        SELECT p.*, u.phone as pharmacy_phone
        FROM pharmacies p
        JOIN users u ON p.user_id = u.id
        WHERE p.status = 'Approved'
        ORDER BY p.name ASC
    """)
    raw_pharmacies = cursor.fetchall()

    # Ratings map
    cursor.execute("""
        SELECT pharmacy_id, AVG(stars) as avg_stars, COUNT(id) as rating_count
        FROM ratings
        GROUP BY pharmacy_id
    """)
    ratings_map = {row["pharmacy_id"]: (round(row["avg_stars"], 1), row["rating_count"]) for row in cursor.fetchall()}

    today_str = datetime.now().strftime("%Y-%m-%d")
    pharmacy_cards = []

    for ph in raw_pharmacies:
        p_dict = dict(ph)
        avg_r, r_cnt = ratings_map.get(ph["id"], (None, 0))
        p_dict["avg_rating"] = avg_r
        p_dict["rating_count"] = r_cnt

        if user_lat is not None and user_lng is not None and ph["lat"] is not None and ph["lng"] is not None:
            dist = haversine_distance(user_lat, user_lng, ph["lat"], ph["lng"])
            p_dict["distance_km"] = round(dist, 1)
        else:
            p_dict["distance_km"] = None

        # Check availability for selected medicines
        available_count = 0
        total_price = 0.0
        med_lines = []

        for m_id in selected_ids:
            med_obj = med_lookup.get(m_id)
            if not med_obj:
                continue

            req_qty = requested_quantities.get(m_id, 1)

            cursor.execute("""
                SELECT quantity, price, expiry_date
                FROM inventory
                WHERE pharmacy_id = ? AND medicine_id = ?
            """, (ph["id"], m_id))
            inv_item = cursor.fetchone()

            is_avail = False
            left_qty = 0
            unit_price = 0.0
            line_price = 0.0

            if inv_item:
                exp = inv_item["expiry_date"]
                stock_qty = inv_item["quantity"]
                unit_price = inv_item["price"]
                if exp > today_str:
                    if stock_qty >= req_qty:
                        is_avail = True
                        line_price = unit_price * req_qty
                        total_price += line_price
                        available_count += 1
                    elif 0 < stock_qty < req_qty:
                        left_qty = stock_qty

            med_lines.append({
                "medicine_id": m_id,
                "name": med_obj["name"],
                "salt": med_obj["salt"],
                "needs_prescription": med_obj["needs_prescription"],
                "req_qty": req_qty,
                "is_available": is_avail,
                "unit_price": unit_price,
                "line_price": line_price,
                "left_qty": left_qty
            })

        p_dict["med_lines"] = med_lines
        p_dict["available_count"] = available_count
        p_dict["total_medicines"] = len(selected_ids)
        p_dict["total_price"] = round(total_price, 2)
        p_dict["all_available"] = (available_count == len(selected_ids) and len(selected_ids) > 0)
        p_dict["is_cheapest"] = False

        pharmacy_cards.append(p_dict)

    # Determine 'Cheapest' badge among pharmacies with the highest availability count
    max_avail = max((p["available_count"] for p in pharmacy_cards), default=0)
    if max_avail > 0:
        top_avail_pharma = [p for p in pharmacy_cards if p["available_count"] == max_avail and p["total_price"] > 0]
        if top_avail_pharma:
            min_top_price = min(p["total_price"] for p in top_avail_pharma)
            for p in top_avail_pharma:
                if p["total_price"] == min_top_price:
                    p["is_cheapest"] = True
                    break

    # Sort pharmacies
    if sort_by == "nearest":
        pharmacy_cards.sort(key=lambda x: (
            x["distance_km"] is None,
            x["distance_km"] or 999999,
            -x["available_count"],
            x["total_price"]
        ))
    elif sort_by == "cheapest":
        pharmacy_cards.sort(key=lambda x: (
            x["available_count"] == 0,
            x["total_price"] if x["total_price"] > 0 else 999999,
            -x["available_count"]
        ))
    elif sort_by == "top_rated":
        pharmacy_cards.sort(key=lambda x: (
            x["available_count"] == 0,
            -(x["avg_rating"] or 0),
            -x["available_count"]
        ))
    else:  # 'best_match' (most available, then nearest, then lowest total)
        pharmacy_cards.sort(key=lambda x: (
            -x["available_count"],
            x["distance_km"] is None,
            x["distance_km"] or 999999,
            x["total_price"]
        ))

    return render_template(
        "prescription_compare.html",
        prescription=prescription,
        detected_medicines=detected_medicines,
        selected_ids=selected_ids,
        requested_quantities=requested_quantities,
        pharmacy_cards=pharmacy_cards,
        user_lat=user_lat,
        user_lng=user_lng,
        sort_by=sort_by
    )


@app.route("/prescription/<int:prescription_id>/reserve", methods=["POST"])
def prescription_reserve(prescription_id):
    """
    Submits medicine reservations for a prescription:
    - Server recomputes availability and prices (never trusts browser values)
    - One reservation row per available medicine
    - prescription_path = prescription file_path, status = 'Pending', prescription_status = 'Pending verification'
    - Sends ONE notification to pharmacy owner: 'New prescription reservation from <patient>: N medicines'
    - Single transaction, single commit
    """
    if "user_id" not in session or session.get("role") != "patient":
        flash("Please log in as a patient to complete your reservation.", "warning")
        return redirect(url_for("login"))

    patient_id = session["user_id"]
    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT * FROM prescriptions WHERE id = ? AND patient_id = ?", (prescription_id, patient_id))
    prescription = cursor.fetchone()
    if not prescription:
        flash("Prescription not found.", "warning")
        return redirect(url_for("home"))

    try:
        pharmacy_id = int(request.form.get("pharmacy_id", 0))
    except (ValueError, TypeError):
        flash("Please select a pharmacy.", "warning")
        return redirect(url_for("prescription_compare", prescription_id=prescription_id))

    cursor.execute("SELECT user_id, name FROM pharmacies WHERE id = ? AND status = 'Approved'", (pharmacy_id,))
    ph_row = cursor.fetchone()
    if not ph_row:
        flash("Selected pharmacy is not available.", "warning")
        return redirect(url_for("prescription_compare", prescription_id=prescription_id))

    delivery_type = request.form.get("delivery_type", "pickup")
    address = request.form.get("address", "").strip() if delivery_type == "delivery" else None
    if delivery_type == "delivery" and not address:
        flash("Delivery address is required for home delivery.", "warning")
        return redirect(url_for("prescription_compare", prescription_id=prescription_id))

    # Server-side validation of payment method
    raw_payment = request.form.get("payment_method", "").strip()
    if delivery_type == "delivery":
        if raw_payment not in ["Cash on delivery", "Pay online (demo)"]:
            payment_method = "Cash on delivery"
        else:
            payment_method = raw_payment
    else:
        # Pickup: Pay online (demo) only
        payment_method = "Pay online (demo)"

    med_ids = request.form.getlist("med_ids")
    if not med_ids:
        flash("No medicines selected to reserve.", "warning")
        return redirect(url_for("prescription_compare", prescription_id=prescription_id))

    today_str = datetime.now().strftime("%Y-%m-%d")
    available_items = []

    # Server recomputes availability and prices for requested medicines
    for m_id_str in med_ids:
        try:
            m_id = int(m_id_str)
            req_qty = max(1, int(request.form.get(f"qty_{m_id}", 1)))
        except (ValueError, TypeError):
            continue

        cursor.execute("""
            SELECT quantity, price, expiry_date
            FROM inventory
            WHERE pharmacy_id = ? AND medicine_id = ?
        """, (pharmacy_id, m_id))
        inv_item = cursor.fetchone()

        if inv_item and inv_item["expiry_date"] > today_str and inv_item["quantity"] >= req_qty:
            available_items.append((m_id, req_qty, float(inv_item["price"])))

    if not available_items:
        flash("None of the selected medicines are currently available at this pharmacy.", "warning")
        return redirect(url_for("prescription_compare", prescription_id=prescription_id))

    cursor.execute("SELECT name FROM users WHERE id = ?", (patient_id,))
    patient_row = cursor.fetchone()
    patient_name = patient_row["name"] if patient_row else "Patient"

    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        first_res_id = None
        for m_id, qty, u_price in available_items:
            cursor.execute("""
                INSERT INTO reservations (
                    patient_id, pharmacy_id, medicine_id, quantity, delivery_type,
                    address, status, prescription_path, prescription_status, doc_check,
                    unit_price, payment_method, payment_status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'Pending', ?, 'Pending verification', 'Not auto-checked', ?, ?, 'Unpaid', ?)
            """, (patient_id, pharmacy_id, m_id, qty, delivery_type, address, prescription["file_path"], u_price, payment_method, created_at))
            if first_res_id is None:
                first_res_id = cursor.lastrowid

        n_meds = len(available_items)
        add_notification(db, ph_row["user_id"], f"New prescription reservation from {patient_name}: {n_meds} medicine{'s' if n_meds > 1 else ''}", "/pharmacy/reservations", reservation_id=first_res_id)

        db.commit()
        flash(f"Reservation submitted to {ph_row['name']}! The pharmacist will verify your prescription and prepare your order.", "success")
        return redirect(url_for("my_reservations"))
    except Exception:
        db.rollback()
        flash("Something went wrong, please try again", "danger")
        return redirect(url_for("prescription_compare", prescription_id=prescription_id))


@app.route("/pay/<int:reservation_id>", methods=["GET", "POST"], endpoint="pay")
@app.route("/pay/<int:reservation_id>", methods=["GET", "POST"], endpoint="demo_payment")
def pay(reservation_id):
    """
    Demo payment page (no real money charged):
    - Displays order details and 'Demo payment. No real money is charged.'
    - Two demo payment options: UPI and Card
    - Clicking marks payment 'Paid', creates DEMO-<8 random chars> transaction id,
      saves paid_at, and notifies pharmacy 'Payment received for order #<id>'
    """
    if "user_id" not in session or session.get("role") != "patient":
        flash("Please log in as a patient to continue.", "warning")
        return redirect(url_for("login"))

    patient_id = session["user_id"]
    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        SELECT r.*, m.name as medicine_name, m.salt as medicine_salt,
               p.name as pharmacy_name, p.address as pharmacy_address
        FROM reservations r
        JOIN medicines m ON r.medicine_id = m.id
        JOIN pharmacies p ON r.pharmacy_id = p.id
        WHERE r.id = ? AND r.patient_id = ?
    """, (reservation_id, patient_id))
    order = cursor.fetchone()

    if not order:
        flash("Reservation not found or unauthorized.", "warning")
        return redirect(url_for("my_reservations"))

    if (order["payment_status"] or "Unpaid") == "Paid":
        flash(f"Order #{reservation_id} is already paid.", "info")
        return redirect(url_for("receipt", reservation_id=reservation_id))

    unit_price = float(order["unit_price"]) if order["unit_price"] is not None else 0.0
    total_amount = round(order["quantity"] * unit_price, 2)

    if request.method == "POST":
        txn_id = f"DEMO-{uuid.uuid4().hex[:8].upper()}"
        paid_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            cursor.execute("""
                UPDATE reservations
                SET payment_status = 'Paid', transaction_id = ?, paid_at = ?
                WHERE id = ? AND patient_id = ?
            """, (txn_id, paid_at, reservation_id, patient_id))

            # Notify the pharmacy
            cursor.execute("SELECT user_id FROM pharmacies WHERE id = ?", (order["pharmacy_id"],))
            ph_owner = cursor.fetchone()
            if ph_owner:
                add_notification(db, ph_owner["user_id"], f"Payment received for order #{reservation_id}", "/pharmacy/reservations", reservation_id=reservation_id)

            # Notify patient
            add_notification(db, patient_id, f"Payment confirmed for order #{reservation_id} ({txn_id})", f"/receipt/{reservation_id}", reservation_id=reservation_id)

            db.commit()
            flash(f"Demo payment successful! Transaction ID: {txn_id}. (No real money was charged)", "success")
            return redirect(url_for("receipt", reservation_id=reservation_id))
        except Exception:
            db.rollback()
            flash("Something went wrong, please try again", "danger")
            return redirect(url_for("my_reservations"))

    return render_template("demo_payment.html", order=order, total_amount=total_amount)


@app.route("/receipt/<int:reservation_id>")
def receipt(reservation_id):
    """
    Receipt page /receipt/<reservation_id>:
    - Accessible to patient owner, receiving pharmacy, and admin
    - Shows pharmacy details, patient name, order id, date, medicine,
      quantity, unit price, total, payment method, payment status, transaction id
    - Clean print layout with window.print()
    """
    if "user_id" not in session:
        flash("Please log in to view receipt.", "warning")
        return redirect(url_for("login"))

    user_id = session["user_id"]
    role = session.get("role")

    db = get_db()
    cursor = db.cursor()
    cursor.execute("""
        SELECT r.*, m.name as medicine_name, m.salt as medicine_salt,
               p.name as pharmacy_name, p.address as pharmacy_address,
               u_ph.phone as pharmacy_phone, u_pat.name as patient_name,
               u_pat.email as patient_email, u_pat.phone as patient_phone,
               rt.stars, rt.comment, rt.id as rating_id
        FROM reservations r
        JOIN medicines m ON r.medicine_id = m.id
        JOIN pharmacies p ON r.pharmacy_id = p.id
        JOIN users u_ph ON p.user_id = u_ph.id
        JOIN users u_pat ON r.patient_id = u_pat.id
        LEFT JOIN ratings rt ON r.id = rt.reservation_id
        WHERE r.id = ?
    """, (reservation_id,))
    order = cursor.fetchone()

    if not order:
        flash("Receipt not found.", "warning")
        return redirect(url_for("home"))

    # Permission check: patient owner, receiving pharmacy, or admin
    is_allowed = False
    if role == "admin":
        is_allowed = True
    elif role == "patient" and order["patient_id"] == user_id:
        is_allowed = True
    elif role == "pharmacy":
        pharmacy = get_current_pharmacy(user_id)
        if pharmacy and pharmacy["id"] == order["pharmacy_id"]:
            is_allowed = True

    if not is_allowed:
        abort(403)

    unit_price = float(order["unit_price"]) if order["unit_price"] is not None else 0.0
    total_amount = round(order["quantity"] * unit_price, 2)

    return render_template("receipt.html", order=order, total_amount=total_amount)


@app.route("/admin/reports")
def admin_reports():
    """
    Admin Reports Page:
    - Period filter: Last 7 days, Last 30 days, All time
    - Summary cards: total orders, completed orders, rejected/expired rate in %,
      total sales value, approved pharmacies, new patients
    - Orders per day HTML/CSS bar chart
    - Order status breakdown bars
    - Sales by payment method bars
    - Top 5 reserved medicines and Top 5 searched medicines
    - Top pharmacies table
    - Support tickets and blocked uploads count
    - CSV download button
    """
    if session.get("role") != "admin":
        flash("Admin access required.", "danger")
        return redirect(url_for("login"))

    period = request.args.get("period", "30d")
    now = datetime.now()
    if period == "7d":
        cutoff = (now - timedelta(days=7)).strftime("%Y-%m-%d 00:00:00")
        period_label = "Last 7 days"
    elif period == "all":
        cutoff = None
        period_label = "All time"
    else:
        period = "30d"
        cutoff = (now - timedelta(days=30)).strftime("%Y-%m-%d 00:00:00")
        period_label = "Last 30 days"

    db = get_db()
    cursor = db.cursor()

    if cutoff:
        date_cond = "WHERE r.created_at >= ?"
        date_params = (cutoff,)
        s_date_cond = "WHERE created_at >= ?"
        s_date_params = (cutoff,)
    else:
        date_cond = ""
        date_params = ()
        s_date_cond = ""
        s_date_params = ()

    # 1. Total orders
    cursor.execute(f"SELECT COUNT(*) FROM reservations r {date_cond}", date_params)
    total_orders = cursor.fetchone()[0]

    # 2. Completed orders
    comp_cond = (date_cond + " AND " if date_cond else "WHERE ") + "r.status IN ('Completed', 'Delivered')"
    cursor.execute(f"SELECT COUNT(*) FROM reservations r {comp_cond}", date_params)
    completed_orders = cursor.fetchone()[0]

    # 3. Not fulfilled (rejected, cancelled or expired)
    unfulfilled_cond = (date_cond + " AND " if date_cond else "WHERE ") + "r.status IN ('Rejected', 'Expired', 'Cancelled')"
    cursor.execute(f"SELECT COUNT(*) FROM reservations r {unfulfilled_cond}", date_params)
    not_fulfilled_orders = cursor.fetchone()[0]
    not_fulfilled_pct = round((not_fulfilled_orders / total_orders * 100), 1) if total_orders > 0 else 0.0
    rejection_rate = not_fulfilled_pct

    # Open orders
    open_orders = max(0, total_orders - completed_orders - not_fulfilled_orders)

    # 4. Total sales value
    cursor.execute(f"SELECT COALESCE(SUM(r.unit_price * r.quantity), 0) FROM reservations r {comp_cond}", date_params)
    total_sales_value = round(cursor.fetchone()[0], 2)

    # Summary sentence
    period_phrase = "In the last 7 days" if period == "7d" else ("In the last 30 days" if period == "30d" else "In all time")
    if total_orders > 0:
        summary_sentence = f"{period_phrase} there were {total_orders} orders. {completed_orders} were completed (Rs {int(round(total_sales_value)):,} in sales), {not_fulfilled_orders} were rejected or expired, and {open_orders} are still open."
    else:
        summary_sentence = f"{period_phrase} there were 0 orders recorded."

    # 5. Approved pharmacies
    cursor.execute("SELECT COUNT(*) FROM pharmacies WHERE status = 'Approved'")
    approved_pharmacies_count = cursor.fetchone()[0]

    # 6. Patients in period
    cursor.execute(f"""
        SELECT COUNT(DISTINCT r.patient_id)
        FROM reservations r
        JOIN users u ON r.patient_id = u.id
        {date_cond}
    """, date_params)
    active_patients_count = cursor.fetchone()[0]

    # 7. Orders per day stacked chart data & sales per day
    cursor.execute(f"""
        SELECT 
            SUBSTR(r.created_at, 1, 10) as day,
            COUNT(*) as total_cnt,
            COUNT(CASE WHEN r.status IN ('Completed', 'Delivered') THEN 1 END) as completed_cnt,
            COUNT(CASE WHEN r.status IN ('Pending', 'Accepted', 'Ready', 'Out for delivery') THEN 1 END) as open_cnt,
            COUNT(CASE WHEN r.status IN ('Rejected', 'Expired', 'Cancelled') THEN 1 END) as unfulfilled_cnt,
            COALESCE(SUM(CASE WHEN r.status IN ('Completed', 'Delivered') THEN r.unit_price * r.quantity ELSE 0 END), 0) as sales
        FROM reservations r
        {date_cond}
        GROUP BY day
        ORDER BY day ASC
    """, date_params)
    day_rows = cursor.fetchall()
    orders_per_day = []
    for r in day_rows:
        d_str = r["day"]
        try:
            dt = datetime.strptime(d_str, "%Y-%m-%d")
            d_lbl = dt.strftime("%d %b").lstrip("0")
        except Exception:
            d_lbl = d_str[5:]
        orders_per_day.append({
            "day": d_str,
            "label": d_lbl,
            "count": r["total_cnt"],
            "completed": r["completed_cnt"],
            "open": r["open_cnt"],
            "unfulfilled": r["unfulfilled_cnt"],
            "sales": round(r["sales"], 2),
        })

    max_daily_orders = max((d["count"] for d in orders_per_day), default=1) or 1
    max_daily_sales = max((d["sales"] for d in orders_per_day), default=1.0) or 1.0

    step = max(1, len(orders_per_day) // 7)
    for i, d in enumerate(orders_per_day):
        d["bar_pct"] = max(4, round((d["count"] / max_daily_orders) * 100, 1)) if d["count"] > 0 else 0
        d["completed_pct"] = round((d["completed"] / d["count"]) * 100, 1) if d["count"] > 0 else 0
        d["open_pct"] = round((d["open"] / d["count"]) * 100, 1) if d["count"] > 0 else 0
        d["unfulfilled_pct"] = round((d["unfulfilled"] / d["count"]) * 100, 1) if d["count"] > 0 else 0
        d["sales_bar_pct"] = max(4, round((d["sales"] / max_daily_sales) * 100, 1)) if d["sales"] > 0 else 0
        d["show_label"] = (i % step == 0) or (i == len(orders_per_day) - 1)

    # Chart 1 & Chart 2 lines
    busiest_row = max(orders_per_day, key=lambda x: x["count"]) if orders_per_day else None
    busiest_text = f"{busiest_row['label']} ({busiest_row['count']} orders)" if busiest_row and busiest_row["count"] > 0 else "None"
    avg_orders = round(total_orders / (len(orders_per_day) or 1), 1) if total_orders > 0 else 0.0
    chart1_line = f"Busiest day: {busiest_text}. Average: {avg_orders} orders per day."

    best_sales_row = max(orders_per_day, key=lambda x: x["sales"]) if orders_per_day else None
    best_sales_text = f"{best_sales_row['label']} (Rs {int(round(best_sales_row['sales'])):,})" if best_sales_row and best_sales_row["sales"] > 0 else "None"
    chart2_line = f"Total sales: Rs {int(round(total_sales_value)):,}. Best day: {best_sales_text}."

    # Grid steps for charts
    y_step_orders = max(1, (max_daily_orders + 3) // 4)
    y_max_orders = y_step_orders * 4
    y_grid_orders = [y_max_orders, y_step_orders * 3, y_step_orders * 2, y_step_orders, 0]

    y_step_sales = max(10, int(round((max_daily_sales + 3) / 4 / 10)) * 10) or 10
    y_max_sales = y_step_sales * 4
    y_grid_sales = [y_max_sales, y_step_sales * 3, y_step_sales * 2, y_step_sales, 0]

    # 8. Order status breakdown
    cursor.execute(f"""
        SELECT r.status, COUNT(*) as cnt
        FROM reservations r
        {date_cond}
        GROUP BY r.status
    """, date_params)
    status_map = {row["status"]: row["cnt"] for row in cursor.fetchall()}
    display_statuses = ["Pending", "Accepted", "Ready", "Completed", "Rejected", "Expired", "Cancelled"]
    status_breakdown = []
    for s in display_statuses:
        c = status_map.get(s, 0)
        if s == "Completed":
            c += status_map.get("Delivered", 0)
        pct = round((c / total_orders * 100), 1) if total_orders > 0 else 0.0
        status_breakdown.append({"status": s, "count": c, "pct": pct})

    # 9. Sales by payment method
    cursor.execute(f"""
        SELECT COALESCE(r.payment_method, 'Pay at pharmacy') as p_method,
               COUNT(*) as cnt,
               COALESCE(SUM(CASE WHEN r.status IN ('Completed', 'Delivered') THEN r.unit_price * r.quantity ELSE 0 END), 0) as sales
        FROM reservations r
        {date_cond}
        GROUP BY p_method
    """, date_params)
    pm_rows = cursor.fetchall()
    pm_data = []
    total_pm_sales = sum(r["sales"] for r in pm_rows) or 1.0
    for pm in ["Cash on delivery", "Pay online (demo)"]:
        row = next((r for r in pm_rows if r["p_method"] == pm), None)
        cnt = row["cnt"] if row else 0
        sales = round(row["sales"] if row else 0, 2)
        pct = max(6, int((sales / total_pm_sales) * 100)) if total_pm_sales > 0 and sales > 0 else 0
        pm_data.append({"method": pm, "count": cnt, "sales": sales, "pct": pct})
    old_row = next((r for r in pm_rows if r["p_method"] == "Pay at pharmacy" and r["cnt"] > 0), None)
    if old_row:
        cnt = old_row["cnt"]
        sales = round(old_row["sales"], 2)
        pct = max(6, int((sales / total_pm_sales) * 100)) if total_pm_sales > 0 and sales > 0 else 0
        pm_data.append({"method": "Pay at pharmacy (old)", "count": cnt, "sales": sales, "pct": pct})

    # 10. Top 5 reserved medicines
    cursor.execute(f"""
        SELECT m.name as medicine_name, COUNT(r.id) as res_count, SUM(r.quantity) as total_qty
        FROM reservations r
        JOIN medicines m ON r.medicine_id = m.id
        {date_cond}
        GROUP BY m.id
        ORDER BY res_count DESC
        LIMIT 5
    """, date_params)
    top_reserved = cursor.fetchall()
    max_res = max((r["res_count"] for r in top_reserved), default=1)
    top_reserved_list = []
    for r in top_reserved:
        top_reserved_list.append({
            "name": r["medicine_name"],
            "count": r["res_count"],
            "qty": r["total_qty"],
            "pct": max(8, int((r["res_count"] / max_res) * 100))
        })

    # 11. Top 5 searched medicines
    cursor.execute(f"""
        SELECT query, COUNT(*) as search_count
        FROM search_log
        {s_date_cond}
        GROUP BY LOWER(query)
        ORDER BY search_count DESC
        LIMIT 5
    """, s_date_params)
    top_searches = cursor.fetchall()
    max_search = max((s["search_count"] for s in top_searches), default=1)
    top_searches_list = []
    for s in top_searches:
        top_searches_list.append({
            "query": s["query"],
            "count": s["search_count"],
            "pct": max(8, int((s["search_count"] / max_search) * 100))
        })

    # 12. Top pharmacies
    ph_date_cond = "AND r.created_at >= ?" if cutoff else ""
    ph_params = (cutoff,) if cutoff else ()
    cursor.execute(f"""
        SELECT p.id, p.name as pharmacy_name,
               COUNT(CASE WHEN r.status IN ('Completed', 'Delivered') THEN 1 END) as completed_count,
               COALESCE(SUM(CASE WHEN r.status IN ('Completed', 'Delivered') THEN r.unit_price * r.quantity ELSE 0 END), 0) as total_sales,
               (SELECT ROUND(AVG(stars), 1) FROM ratings WHERE pharmacy_id = p.id) as avg_rating
        FROM pharmacies p
        LEFT JOIN reservations r ON p.id = r.pharmacy_id {ph_date_cond}
        WHERE p.status = 'Approved'
        GROUP BY p.id
        ORDER BY total_sales DESC
        LIMIT 5
    """, ph_params)
    top_pharmacies = cursor.fetchall()

    # 13. Support stats
    cursor.execute("SELECT COUNT(*) FROM support_tickets WHERE status = 'Open'")
    open_tickets = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM support_tickets WHERE status = 'Resolved'")
    resolved_tickets = cursor.fetchone()[0]
    cursor.execute("SELECT COUNT(*) FROM blocked_uploads")
    blocked_uploads_count = cursor.fetchone()[0]

    return render_template(
        "admin_reports.html",
        period=period,
        period_label=period_label,
        summary_sentence=summary_sentence,
        total_orders=total_orders,
        completed_orders=completed_orders,
        not_fulfilled_orders=not_fulfilled_orders,
        not_fulfilled_pct=not_fulfilled_pct,
        open_orders=open_orders,
        rejection_rate=rejection_rate,
        total_sales_value=total_sales_value,
        approved_pharmacies_count=approved_pharmacies_count,
        active_patients_count=active_patients_count,
        orders_per_day=orders_per_day,
        chart1_line=chart1_line,
        chart2_line=chart2_line,
        y_grid_orders=y_grid_orders,
        y_grid_sales=y_grid_sales,
        status_breakdown=status_breakdown,
        pm_data=pm_data,
        top_reserved=top_reserved_list,
        top_searches=top_searches_list,
        top_pharmacies=top_pharmacies,
        open_tickets=open_tickets,
        resolved_tickets=resolved_tickets,
        blocked_uploads_count=blocked_uploads_count
    )


@app.route("/admin/reports/csv")
def admin_reports_csv():
    """
    Exports admin orders of the selected period as CSV using Python built-in csv module.
    """
    if session.get("role") != "admin":
        return redirect(url_for("login"))

    period = request.args.get("period", "30d")
    now = datetime.now()
    if period == "7d":
        cutoff = (now - timedelta(days=7)).strftime("%Y-%m-%d 00:00:00")
    elif period == "all":
        cutoff = None
    else:
        period = "30d"
        cutoff = (now - timedelta(days=30)).strftime("%Y-%m-%d 00:00:00")

    db = get_db()
    cursor = db.cursor()

    if cutoff:
        date_cond = "WHERE r.created_at >= ?"
        date_params = (cutoff,)
    else:
        date_cond = ""
        date_params = ()

    cursor.execute(f"""
        SELECT r.id, r.created_at, u.name as patient_name, p.name as pharmacy_name,
               m.name as medicine_name, r.quantity, r.unit_price,
               (r.quantity * COALESCE(r.unit_price, 0)) as total_price,
               r.status, r.payment_status, r.payment_method
        FROM reservations r
        JOIN users u ON r.patient_id = u.id
        JOIN pharmacies p ON r.pharmacy_id = p.id
        JOIN medicines m ON r.medicine_id = m.id
        {date_cond}
        ORDER BY r.id DESC
    """, date_params)
    rows = cursor.fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Order ID", "Date", "Patient", "Pharmacy", "Medicine",
        "Quantity", "Unit Price", "Total", "Status", "Payment Status", "Payment Method"
    ])

    for r in rows:
        writer.writerow([
            r["id"],
            r["created_at"],
            r["patient_name"],
            r["pharmacy_name"],
            r["medicine_name"],
            r["quantity"],
            f"{r['unit_price']:.2f}" if r["unit_price"] is not None else "0.00",
            f"{r['total_price']:.2f}" if r["total_price"] is not None else "0.00",
            r["status"],
            r["payment_status"] or "Unpaid",
            r["payment_method"] or "Pay at pharmacy"
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=medifind_admin_orders_{period}.csv"}
    )


@app.route("/pharmacy/reports")
def pharmacy_reports():
    """
    Pharmacy Reports Page:
    Shows ONLY this pharmacy's own numbers (strictly checked on server).
    - Period filter: Last 7 days, Last 30 days, All time
    - Cards: orders, completed, sales value, pending requests, average rating
    - HTML/CSS bar chart: Orders per day
    - Sales by payment method bars
    - Most reserved medicines table
    - Needs attention box (low stock <= 10 or expiring within 30 days)
    - Download CSV button
    """
    if session.get("role") != "pharmacy":
        flash("Pharmacy access required.", "danger")
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session.get("user_id"))
    if not pharmacy:
        flash("Pharmacy not found.", "warning")
        return redirect(url_for("login"))

    pharma_id = pharmacy["id"]
    period = request.args.get("period", "30d")
    now = datetime.now()
    if period == "7d":
        cutoff = (now - timedelta(days=7)).strftime("%Y-%m-%d 00:00:00")
        period_label = "Last 7 days"
    elif period == "all":
        cutoff = None
        period_label = "All time"
    else:
        period = "30d"
        cutoff = (now - timedelta(days=30)).strftime("%Y-%m-%d 00:00:00")
        period_label = "Last 30 days"

    db = get_db()
    cursor = db.cursor()

    if cutoff:
        date_cond = "AND r.created_at >= ?"
        date_params = (pharma_id, cutoff)
    else:
        date_cond = ""
        date_params = (pharma_id,)

    # 1. Total orders placed with this pharmacy in period
    cursor.execute(f"SELECT COUNT(*) FROM reservations r WHERE r.pharmacy_id = ? {date_cond}", date_params)
    total_orders = cursor.fetchone()[0]

    # 2. Completed orders in period
    comp_cond = f"WHERE r.pharmacy_id = ? {date_cond} AND r.status IN ('Completed', 'Delivered')"
    cursor.execute(f"SELECT COUNT(*) FROM reservations r {comp_cond}", date_params)
    completed_orders = cursor.fetchone()[0]

    # 3. Not fulfilled (rejected, cancelled or expired)
    unfulfilled_cond = f"WHERE r.pharmacy_id = ? {date_cond} AND r.status IN ('Rejected', 'Expired', 'Cancelled')"
    cursor.execute(f"SELECT COUNT(*) FROM reservations r {unfulfilled_cond}", date_params)
    not_fulfilled_orders = cursor.fetchone()[0]
    not_fulfilled_pct = round((not_fulfilled_orders / total_orders * 100), 1) if total_orders > 0 else 0.0

    # Open orders
    open_orders = max(0, total_orders - completed_orders - not_fulfilled_orders)

    # 4. Total sales value in period
    cursor.execute(f"SELECT COALESCE(SUM(r.unit_price * r.quantity), 0) FROM reservations r {comp_cond}", date_params)
    total_sales_value = round(cursor.fetchone()[0], 2)

    # Summary sentence
    period_phrase = "In the last 7 days" if period == "7d" else ("In the last 30 days" if period == "30d" else "In all time")
    if total_orders > 0:
        summary_sentence = f"{period_phrase} there were {total_orders} orders. {completed_orders} were completed (Rs {int(round(total_sales_value)):,} in sales), {not_fulfilled_orders} were rejected or expired, and {open_orders} are still open."
    else:
        summary_sentence = f"{period_phrase} there were 0 orders recorded."

    # 5. Pending requests right now
    cursor.execute("SELECT COUNT(*) FROM reservations WHERE pharmacy_id = ? AND status = 'Pending'", (pharma_id,))
    pending_count = cursor.fetchone()[0]

    # 6. Average rating
    cursor.execute("SELECT ROUND(AVG(stars), 1), COUNT(id) FROM ratings WHERE pharmacy_id = ?", (pharma_id,))
    r_row = cursor.fetchone()
    avg_rating = r_row[0] if r_row and r_row[0] else None
    rating_count = r_row[1] if r_row else 0

    # 7. Orders per day stacked chart & sales per day
    cursor.execute(f"""
        SELECT 
            SUBSTR(r.created_at, 1, 10) as day,
            COUNT(*) as total_cnt,
            COUNT(CASE WHEN r.status IN ('Completed', 'Delivered') THEN 1 END) as completed_cnt,
            COUNT(CASE WHEN r.status IN ('Pending', 'Accepted', 'Ready', 'Out for delivery') THEN 1 END) as open_cnt,
            COUNT(CASE WHEN r.status IN ('Rejected', 'Expired', 'Cancelled') THEN 1 END) as unfulfilled_cnt,
            COALESCE(SUM(CASE WHEN r.status IN ('Completed', 'Delivered') THEN r.unit_price * r.quantity ELSE 0 END), 0) as sales
        FROM reservations r
        WHERE r.pharmacy_id = ? {date_cond}
        GROUP BY day
        ORDER BY day ASC
    """, date_params)
    day_rows = cursor.fetchall()
    orders_per_day = []
    for r in day_rows:
        d_str = r["day"]
        try:
            dt = datetime.strptime(d_str, "%Y-%m-%d")
            d_lbl = dt.strftime("%d %b").lstrip("0")
        except Exception:
            d_lbl = d_str[5:]
        orders_per_day.append({
            "day": d_str,
            "label": d_lbl,
            "count": r["total_cnt"],
            "completed": r["completed_cnt"],
            "open": r["open_cnt"],
            "unfulfilled": r["unfulfilled_cnt"],
            "sales": round(r["sales"], 2),
        })

    max_daily_orders = max((d["count"] for d in orders_per_day), default=1) or 1
    max_daily_sales = max((d["sales"] for d in orders_per_day), default=1.0) or 1.0

    step = max(1, len(orders_per_day) // 7)
    for i, d in enumerate(orders_per_day):
        d["bar_pct"] = max(4, round((d["count"] / max_daily_orders) * 100, 1)) if d["count"] > 0 else 0
        d["completed_pct"] = round((d["completed"] / d["count"]) * 100, 1) if d["count"] > 0 else 0
        d["open_pct"] = round((d["open"] / d["count"]) * 100, 1) if d["count"] > 0 else 0
        d["unfulfilled_pct"] = round((d["unfulfilled"] / d["count"]) * 100, 1) if d["count"] > 0 else 0
        d["sales_bar_pct"] = max(4, round((d["sales"] / max_daily_sales) * 100, 1)) if d["sales"] > 0 else 0
        d["show_label"] = (i % step == 0) or (i == len(orders_per_day) - 1)

    # Chart 1 & Chart 2 lines
    busiest_row = max(orders_per_day, key=lambda x: x["count"]) if orders_per_day else None
    busiest_text = f"{busiest_row['label']} ({busiest_row['count']} orders)" if busiest_row and busiest_row["count"] > 0 else "None"
    avg_orders = round(total_orders / (len(orders_per_day) or 1), 1) if total_orders > 0 else 0.0
    chart1_line = f"Busiest day: {busiest_text}. Average: {avg_orders} orders per day."

    best_sales_row = max(orders_per_day, key=lambda x: x["sales"]) if orders_per_day else None
    best_sales_text = f"{best_sales_row['label']} (Rs {int(round(best_sales_row['sales'])):,})" if best_sales_row and best_sales_row["sales"] > 0 else "None"
    chart2_line = f"Total sales: Rs {int(round(total_sales_value)):,}. Best day: {best_sales_text}."

    # Grid steps for charts
    y_step_orders = max(1, (max_daily_orders + 3) // 4)
    y_max_orders = y_step_orders * 4
    y_grid_orders = [y_max_orders, y_step_orders * 3, y_step_orders * 2, y_step_orders, 0]

    y_step_sales = max(10, int(round((max_daily_sales + 3) / 4 / 10)) * 10) or 10
    y_max_sales = y_step_sales * 4
    y_grid_sales = [y_max_sales, y_step_sales * 3, y_step_sales * 2, y_step_sales, 0]

    # Order status breakdown for this pharmacy
    cursor.execute(f"""
        SELECT r.status, COUNT(*) as cnt
        FROM reservations r
        WHERE r.pharmacy_id = ? {date_cond}
        GROUP BY r.status
    """, date_params)
    status_map = {row["status"]: row["cnt"] for row in cursor.fetchall()}
    display_statuses = ["Pending", "Accepted", "Ready", "Completed", "Rejected", "Expired", "Cancelled"]
    status_breakdown = []
    for s in display_statuses:
        c = status_map.get(s, 0)
        if s == "Completed":
            c += status_map.get("Delivered", 0)
        pct = round((c / total_orders * 100), 1) if total_orders > 0 else 0.0
        status_breakdown.append({"status": s, "count": c, "pct": pct})

    # 8. Sales by payment method (only 'Online (demo)' and 'Cash on delivery')
    cursor.execute(f"""
        SELECT COALESCE(r.payment_method, 'Pay at pharmacy') as p_method,
               COUNT(*) as cnt,
               COALESCE(SUM(CASE WHEN r.status IN ('Completed', 'Delivered') THEN r.unit_price * r.quantity ELSE 0 END), 0) as sales
        FROM reservations r
        WHERE r.pharmacy_id = ? {date_cond}
        GROUP BY p_method
    """, date_params)
    pm_rows = cursor.fetchall()
    pm_data = []
    total_pm_sales = sum(r["sales"] for r in pm_rows) or 1.0
    for pm in ["Cash on delivery", "Pay online (demo)"]:
        row = next((r for r in pm_rows if r["p_method"] == pm), None)
        cnt = row["cnt"] if row else 0
        sales = round(row["sales"] if row else 0, 2)
        pct = max(6, int((sales / total_pm_sales) * 100)) if total_pm_sales > 0 and sales > 0 else 0
        display_label = "Online (demo)" if "online" in pm.lower() else "Cash on delivery"
        pm_data.append({"method": display_label, "count": cnt, "sales": sales, "pct": pct})

    # 9. Most reserved medicines
    cursor.execute(f"""
        SELECT m.name as medicine_name, COUNT(r.id) as res_count,
               SUM(r.quantity) as total_qty,
               COALESCE(SUM(CASE WHEN r.status IN ('Completed', 'Delivered') THEN r.unit_price * r.quantity ELSE 0 END), 0) as total_sales
        FROM reservations r
        JOIN medicines m ON r.medicine_id = m.id
        WHERE r.pharmacy_id = ? {date_cond}
        GROUP BY m.id
        ORDER BY res_count DESC
        LIMIT 6
    """, date_params)
    most_reserved = cursor.fetchall()

    # 10. Needs attention box: low stock (<= 10) or expiring within 30 days
    today_str = now.strftime("%Y-%m-%d")
    thirty_days_str = (now + timedelta(days=30)).strftime("%Y-%m-%d")
    cursor.execute("""
        SELECT i.id, i.quantity, i.price, i.expiry_date, m.name as medicine_name
        FROM inventory i
        JOIN medicines m ON i.medicine_id = m.id
        WHERE i.pharmacy_id = ?
          AND (i.quantity <= 10 OR i.expiry_date <= ?)
        ORDER BY i.quantity ASC, i.expiry_date ASC
    """, (pharma_id, thirty_days_str))
    needs_attention = cursor.fetchall()

    return render_template(
        "pharmacy_reports.html",
        pharmacy=pharmacy,
        period=period,
        period_label=period_label,
        summary_sentence=summary_sentence,
        total_orders=total_orders,
        completed_orders=completed_orders,
        not_fulfilled_orders=not_fulfilled_orders,
        not_fulfilled_pct=not_fulfilled_pct,
        open_orders=open_orders,
        total_sales_value=total_sales_value,
        pending_count=pending_count,
        avg_rating=avg_rating,
        rating_count=rating_count,
        orders_per_day=orders_per_day,
        chart1_line=chart1_line,
        chart2_line=chart2_line,
        y_grid_orders=y_grid_orders,
        y_grid_sales=y_grid_sales,
        status_breakdown=status_breakdown,
        pm_data=pm_data,
        most_reserved=most_reserved,
        needs_attention=needs_attention,
        today_str=today_str
    )


@app.route("/pharmacy/reports/csv")
def pharmacy_reports_csv():
    """
    Exports this pharmacy's own orders of the selected period as CSV.
    """
    if session.get("role") != "pharmacy":
        return redirect(url_for("login"))

    pharmacy = get_current_pharmacy(session.get("user_id"))
    if not pharmacy:
        return redirect(url_for("login"))

    pharma_id = pharmacy["id"]
    period = request.args.get("period", "30d")
    now = datetime.now()
    if period == "7d":
        cutoff = (now - timedelta(days=7)).strftime("%Y-%m-%d 00:00:00")
    elif period == "all":
        cutoff = None
    else:
        period = "30d"
        cutoff = (now - timedelta(days=30)).strftime("%Y-%m-%d 00:00:00")

    db = get_db()
    cursor = db.cursor()

    if cutoff:
        date_cond = "AND r.created_at >= ?"
        date_params = (pharma_id, cutoff)
    else:
        date_cond = ""
        date_params = (pharma_id,)

    cursor.execute(f"""
        SELECT r.id, r.created_at, u.name as patient_name,
               m.name as medicine_name, r.quantity, r.unit_price,
               (r.quantity * COALESCE(r.unit_price, 0)) as total_price,
               r.status, r.payment_status, r.payment_method
        FROM reservations r
        JOIN users u ON r.patient_id = u.id
        JOIN medicines m ON r.medicine_id = m.id
        WHERE r.pharmacy_id = ? {date_cond}
        ORDER BY r.id DESC
    """, date_params)
    rows = cursor.fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Order ID", "Date", "Patient", "Medicine",
        "Quantity", "Unit Price", "Total", "Status", "Payment Status", "Payment Method"
    ])

    for r in rows:
        writer.writerow([
            r["id"],
            r["created_at"],
            r["patient_name"],
            r["medicine_name"],
            r["quantity"],
            f"{r['unit_price']:.2f}" if r["unit_price"] is not None else "0.00",
            f"{r['total_price']:.2f}" if r["total_price"] is not None else "0.00",
            r["status"],
            r["payment_status"] or "Unpaid",
            r["payment_method"] or "Pay at pharmacy"
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=medifind_pharmacy_orders_{period}.csv"}
    )


# ==============================================================================
# 9. STATIC INFORMATION PAGES & PUBLIC BROWSE DIRECTORIES
# ==============================================================================

@app.route("/about")
def about():
    """Public About Us page."""
    sections = [
        {
            "heading": "Connecting Patients with Verified Local Pharmacies",
            "text": "MediFind is a healthcare discovery platform that connects patients with approved, licensed medical stores in their immediate locality. We help you check whether your prescribed medicine is in stock right now, without having to travel between multiple pharmacies."
        },
        {
            "heading": "Live Availability & Transparent Counter Pricing",
            "text": "View real-time stock status across pharmacies, compare counter prices, and discover verified same-salt generic alternatives to reduce medical expenses safely."
        },
        {
            "heading": "Dispensation & Independent Operations",
            "text": "MediFind is an informational discovery and reservation service. MediFind does not sell, stock, or dispense medicines directly. All medications are supplied by independent licensed pharmacies verified by our administration team. Prescription medications are dispensed strictly against a valid doctor's prescription."
        }
    ]
    return render_template(
        "static_page.html",
        page_title="About Us",
        page_subtitle="Connecting patients with verified local pharmacies for fast, transparent medicine access.",
        sections=sections
    )


@app.route("/how-it-works")
def how_it_works():
    """Public How It Works page with three steps."""
    steps = [
        {
            "num": 1,
            "title": "Search or Upload Prescription",
            "desc": "Search for your prescribed medicine by brand name or composition, or upload a clear photo/PDF of your doctor's prescription."
        },
        {
            "num": 2,
            "title": "Compare Nearby Pharmacies & Reserve",
            "desc": "Check real-time stock levels, compare prices, and reserve your medicine. The selected pharmacy holds your order at the counter for 2 hours."
        },
        {
            "num": 3,
            "title": "Pick Up or Delivery, and Pay Your Way",
            "desc": "Pay online and collect from the pharmacy counter, or choose home delivery with Cash on Delivery or online payment."
        }
    ]
    return render_template(
        "static_page.html",
        page_title="How It Works",
        page_subtitle="Three simple steps to find, compare, and reserve medicines nearby.",
        steps=steps
    )


@app.route("/faqs")
def faqs():
    """Public FAQs page with 8 collapsible details questions."""
    faq_items = [
        {
            "q": "How does medicine reservation work?",
            "a": "Search for your required medicine, choose an approved local pharmacy that has it in stock, and click Reserve. Once accepted by the pharmacy, your reservation is confirmed."
        },
        {
            "q": "What is the 2-hour reservation hold?",
            "a": "When a pharmacy accepts your reservation, your medicine is held exclusively for you at the counter for 2 hours. If not collected or dispatched within 2 hours, the reservation automatically expires to free up stock."
        },
        {
            "q": "Do I need a doctor's prescription?",
            "a": "Prescription-only medicines (marked with an Rx badge) require a valid prescription. You can upload an image or PDF during checkout, and the pharmacist verifies it before accepting your order. Over-the-counter medicines do not require a prescription."
        },
        {
            "q": "What payment options are supported?",
            "a": "For store pickup, pay online and collect from the pharmacy counter. For home delivery orders, you can choose Cash on Delivery (default) or Pay online (demo)."
        },
        {
            "q": "How do generic and same-salt alternatives work?",
            "a": "MediFind automatically suggests medicines with the exact same active pharmaceutical ingredient (salt) and strength. This ensures you can find an affordable, effective alternative even if your primary brand is out of stock."
        },
        {
            "q": "Can I cancel a reservation after placing it?",
            "a": "Yes. You can cancel any reservation from the 'My Reservations' page as long as it has not already been completed or picked up."
        },
        {
            "q": "Is home delivery available for all pharmacies?",
            "a": "Home delivery is available if the selected pharmacy supports delivery service in your local area. You can choose between Store Pickup and Home Delivery during checkout."
        },
        {
            "q": "How can I contact customer support?",
            "a": "Logged-in users can submit a ticket from the Help & Support page. You can also contact our support team via WhatsApp or telephone call using the buttons in the footer and contact page."
        }
    ]
    return render_template(
        "static_page.html",
        page_title="Frequently Asked Questions",
        page_subtitle="Clear answers about reservations, prescriptions, pricing, and deliveries.",
        faqs=faq_items
    )


@app.route("/contact")
def contact():
    """Public Contact page."""
    return render_template(
        "static_page.html",
        page_title="Contact Us",
        page_subtitle="Reach out for help with your medicine reservations or platform questions.",
        is_contact=True
    )


@app.route("/privacy")
def privacy():
    """Public Privacy Policy page."""
    sections = [
        {
            "heading": "Information We Collect",
            "text": "MediFind collects necessary account details such as your name, mobile phone number, and email address to facilitate order reservations and communication with local pharmacies."
        },
        {
            "heading": "Prescription Confidentiality",
            "text": "Prescriptions and previews are private records. They are accessible solely by the patient who uploaded them, the partner pharmacy receiving the reservation, and authorized platform administrators. Prescriptions are never exposed publicly or shared with unauthorized third parties."
        },
        {
            "heading": "Pharmacy Order Scope",
            "text": "Partner pharmacies see only the orders directed specifically to their store. They do not have access to your browsing history or reservations with other pharmacies."
        },
        {
            "heading": "Account & Security Standards",
            "text": "All user passwords are encrypted using secure cryptographic hashing. Sessions are protected with modern cookie security headers."
        }
    ]
    return render_template(
        "static_page.html",
        page_title="Privacy Policy",
        page_subtitle="How MediFind safeguards your personal information and prescriptions.",
        sections=sections
    )


@app.route("/terms")
def terms():
    """Public Terms & Conditions page."""
    sections = [
        {
            "heading": "1. Informational Service",
            "text": "MediFind is a digital platform connecting patients with independent, licensed pharmacies. MediFind does not manufacture, package, or sell medications directly."
        },
        {
            "heading": "2. Prescription Requirements",
            "text": "Prescription medicines are dispensed solely upon verification of a valid doctor's prescription by the licensed pharmacist. Providing an invalid or altered prescription is prohibited."
        },
        {
            "heading": "3. 2-Hour Reservation Hold",
            "text": "Accepted reservations are held at the counter for 2 hours. Pharmacies reserve the right to release stock back to other patients if uncollected after this window."
        },
        {
            "heading": "4. Payment Demonstration",
            "text": "Online payment methods provided within this system are for demo and simulation purposes. Settlement for medicine purchases occurs directly with the dispensing pharmacy."
        }
    ]
    return render_template(
        "static_page.html",
        page_title="Terms & Conditions",
        page_subtitle="Terms governing the use of the MediFind medicine reservation platform.",
        sections=sections
    )


@app.route("/refund-policy")
def refund_policy():
    """Public Refund & Cancellation Policy page."""
    sections = [
        {
            "heading": "Order Cancellation",
            "text": "You can cancel a reservation at no cost from 'My Reservations' at any time before the order has been collected or dispatched by the pharmacy."
        },
        {
            "heading": "Medicine Return Regulations",
            "text": "Due to pharmaceutical storage regulations and safety standards, medications cannot be returned once they have left the pharmacy counter, except in the case of unopened, tamper-evident sealed packaging as permitted by the individual pharmacy's policy."
        },
        {
            "heading": "Direct Settlement",
            "text": "Payments made online or via cash on delivery are handled and tracked directly for your order with the partner pharmacy."
        }
    ]
    return render_template(
        "static_page.html",
        page_title="Refund & Cancellation Policy",
        page_subtitle="Guidelines regarding reservation cancellations and medicine returns.",
        sections=sections
    )


@app.route("/disclaimer")
def disclaimer():
    """Public Medical & Service Disclaimer page."""
    sections = [
        {
            "heading": "Not Medical Advice",
            "text": "The information, drug availability data, and generic composition alternatives presented on MediFind are for informational purposes only and do not constitute professional medical advice, diagnosis, or treatment. Always consult a qualified medical professional before taking any medication."
        },
        {
            "heading": "Pharmacy Responsibility",
            "text": "Medicine pricing, inventory availability, and drug dispensing are managed independently by each licensed partner pharmacy under its respective retail drug license."
        },
        {
            "heading": "Regulatory Statement",
            "text": "MediFind makes no claim to clinical or governmental certification beyond acting as an informational technology platform connecting patients with licensed retail pharmacies."
        }
    ]
    return render_template(
        "static_page.html",
        page_title="Medical Disclaimer",
        page_subtitle="Important notice regarding health information and pharmacy services.",
        sections=sections
    )


@app.route("/browse/pharmacies")
def browse_pharmacies():
    """
    Public directory of approved pharmacies.
    Searchable by name, nearest first if GPS coordinates provided, otherwise alphabetical.
    """
    db = get_db()
    cursor = db.cursor()

    q = request.args.get("q", "").strip()
    try:
        user_lat = float(request.args.get("lat", 0.0))
        user_lng = float(request.args.get("lng", 0.0))
    except (ValueError, TypeError):
        user_lat = 0.0
        user_lng = 0.0

    query = """
        SELECT p.*, u.phone
        FROM pharmacies p
        JOIN users u ON p.user_id = u.id
        WHERE p.status = 'Approved'
    """
    params = []
    if q:
        query += " AND (p.name LIKE ? OR p.address LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%"])

    query += " ORDER BY p.name ASC"
    cursor.execute(query, params)
    raw_pharmacies = cursor.fetchall()

    pharmacy_list = []
    for row in raw_pharmacies:
        ph_dict = dict(row)
        # Fetch rating summary
        r_row = cursor.execute("SELECT AVG(stars), COUNT(*) FROM ratings WHERE pharmacy_id = ?", (row["id"],)).fetchone()
        if r_row and r_row[1] and r_row[1] > 0 and r_row[0] is not None:
            ph_dict["avg_rating"] = round(float(r_row[0]), 1)
            ph_dict["review_count"] = r_row[1]
        else:
            ph_dict["avg_rating"] = None
            ph_dict["review_count"] = 0

        # Calculate distance if GPS location provided
        if user_lat != 0.0 and user_lng != 0.0:
            ph_dict["distance_km"] = round(haversine_distance(user_lat, user_lng, row["lat"], row["lng"]), 1)
        else:
            ph_dict["distance_km"] = None

        pharmacy_list.append(ph_dict)

    # Sort nearest first if coordinates available
    if user_lat != 0.0 and user_lng != 0.0:
        pharmacy_list.sort(key=lambda p: (p["distance_km"] if p["distance_km"] is not None else 99999, p["name"]))

    return render_template(
        "browse_pharmacies.html",
        pharmacies=pharmacy_list,
        q=q,
        user_lat=user_lat,
        user_lng=user_lng
    )


@app.route("/browse/medicines")
def browse_medicines():
    """
    Public directory of medicines from A to Z with salt/composition, Rx badges,
    alphabet filter bar, and search links.
    """
    db = get_db()
    cursor = db.cursor()

    q = request.args.get("q", "").strip()
    selected_letter = request.args.get("letter", "").upper().strip()
    if len(selected_letter) > 1 or not selected_letter.isalpha():
        selected_letter = ""

    query = "SELECT * FROM medicines"
    params = []

    if q:
        query += " WHERE (name LIKE ? OR salt LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%"])
    elif selected_letter:
        query += " WHERE name LIKE ?"
        params.append(f"{selected_letter}%")

    query += " ORDER BY name ASC"
    cursor.execute(query, params)
    medicines = cursor.fetchall()

    alphabet = [chr(c) for c in range(ord('A'), ord('Z') + 1)]

    return render_template(
        "browse_medicines.html",
        medicines=medicines,
        q=q,
        selected_letter=selected_letter,
        alphabet=alphabet
    )


# ==============================================================================
# MAIN ENTRY POINT
# ==============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print(" MediFind Server Starting...")
    print(" URL: http://127.0.0.1:5000")
    print(" Database: medifind.db (SQLite)")
    print("=" * 60)
    is_debug = os.environ.get("MEDIFIND_DEBUG") == "1"
    app.run(debug=is_debug, host="127.0.0.1", port=5000)
