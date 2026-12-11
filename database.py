# database.py - Database setup and seed data for MediFind
# Creates SQLite tables and seeds the master admin and medicines catalog.

import sqlite3
import os
import sys
import re
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash
from dotenv import load_dotenv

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

# Load environment variables from local .env file
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

# Master Admin Credentials Configuration
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")

if not ADMIN_EMAIL:
    print("Warning: ADMIN_EMAIL environment variable not set.")
if not ADMIN_PASSWORD:
    print("Warning: ADMIN_PASSWORD environment variable not set.")

# ==============================================================================
# VARIABLES for Demo Setup (Clearly marked for easy editing)
# ==============================================================================
SEED_LAT = 21.3487
SEED_LNG = 74.8800
DEMO_PATIENT_EMAIL = "demo.patient@medifind.test"
DEMO_PATIENT_PASSWORD = "Patient@123"
DEMO_PHARMACY_EMAIL = "demo.pharmacy@medifind.test"
DEMO_PHARMACY_PASSWORD = "Pharmacy@123"
DEMO_EXTRA_PATIENT_PASSWORD = "Patient@123"
DEMO_EXTRA_PHARMACY_PASSWORD = "Pharmacy@123"

DB_NAME = "medifind.db"


def get_db_connection():
    """
    Connect to the SQLite database.
    row_factory = sqlite3.Row allows column access by name (e.g. row['name']).
    """
    conn = sqlite3.connect(DB_NAME, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db():
    """
    Create all required tables in the database if they do not exist already.
    Uses CREATE TABLE IF NOT EXISTS so existing data is never wiped.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Users table (Stores admin, patients, and pharmacy owners)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT NOT NULL,
        phone TEXT,
        phone_digits TEXT
    );
    """)

    # 2. Pharmacies table (Stores details, location, and approval status of each pharmacy)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS pharmacies (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        address TEXT NOT NULL,
        lat REAL NOT NULL,
        lng REAL NOT NULL,
        license_no TEXT NOT NULL,
        gst_no TEXT NOT NULL,
        document_path TEXT,
        status TEXT NOT NULL DEFAULT 'Pending',
        reject_reason TEXT,
        FOREIGN KEY (user_id) REFERENCES users (id)
    );
    """)

    # 3. Hospitals table (Stores registered hospital locations)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS hospitals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        lat REAL NOT NULL,
        lng REAL NOT NULL
    );
    """)

    # 4. Medicines table (Common master catalog with active salt/composition)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS medicines (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        salt TEXT NOT NULL,
        price_mrp REAL NOT NULL,
        needs_prescription INTEGER NOT NULL DEFAULT 0,
        added_by_pharmacy_id INTEGER REFERENCES pharmacies (id)
    );
    """)

    # Safe column migration for existing databases
    cursor.execute("PRAGMA table_info(medicines)")
    med_cols = [r[1] for r in cursor.fetchall()]
    if "added_by_pharmacy_id" not in med_cols:
        cursor.execute("ALTER TABLE medicines ADD COLUMN added_by_pharmacy_id INTEGER REFERENCES pharmacies(id)")

    # 5. Inventory table (Stores stock and selling price per pharmacy)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS inventory (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pharmacy_id INTEGER NOT NULL,
        medicine_id INTEGER NOT NULL,
        quantity INTEGER NOT NULL,
        price REAL NOT NULL,
        expiry_date TEXT NOT NULL,
        FOREIGN KEY (pharmacy_id) REFERENCES pharmacies (id),
        FOREIGN KEY (medicine_id) REFERENCES medicines (id)
    );
    """)

    # 6. Reservations table (Stores patient medicine reservations)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS reservations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        patient_id INTEGER NOT NULL,
        pharmacy_id INTEGER NOT NULL,
        medicine_id INTEGER NOT NULL,
        quantity INTEGER NOT NULL,
        delivery_type TEXT NOT NULL,
        address TEXT,
        status TEXT NOT NULL DEFAULT 'Pending',
        prescription_path TEXT,
        prescription_status TEXT DEFAULT 'Not required',
        reject_reason TEXT,
        unit_price REAL,
        payment_method TEXT,
        payment_status TEXT DEFAULT 'Unpaid',
        transaction_id TEXT,
        paid_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (patient_id) REFERENCES users (id),
        FOREIGN KEY (pharmacy_id) REFERENCES pharmacies (id),
        FOREIGN KEY (medicine_id) REFERENCES medicines (id)
    );
    """)

    # 7. Support Tickets table (For patient and pharmacy communication with admin)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS support_tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pharmacy_id INTEGER,
        user_id INTEGER,
        reservation_id INTEGER,
        subject TEXT NOT NULL,
        message TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'Open',
        admin_reply TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (pharmacy_id) REFERENCES pharmacies (id),
        FOREIGN KEY (user_id) REFERENCES users (id),
        FOREIGN KEY (reservation_id) REFERENCES reservations (id)
    );
    """)

    # Safe ALTER TABLE checks if columns missing in existing tables
    cursor.execute("PRAGMA table_info(support_tickets)")
    st_cols = [row[1] for row in cursor.fetchall()]
    if "reservation_id" not in st_cols:
        cursor.execute("ALTER TABLE support_tickets ADD COLUMN reservation_id INTEGER")
    if "user_id" not in st_cols:
        cursor.execute("ALTER TABLE support_tickets ADD COLUMN user_id INTEGER")

    # 8. Notifications table (Stores in-app user notifications)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        message TEXT NOT NULL,
        link TEXT,
        is_read INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        reservation_id INTEGER,
        FOREIGN KEY (user_id) REFERENCES users (id),
        FOREIGN KEY (reservation_id) REFERENCES reservations (id)
    );
    """)

    # Safe ALTER TABLE checks for notifications and users
    cursor.execute("PRAGMA table_info(notifications)")
    notif_cols = [row[1] for row in cursor.fetchall()]
    if "reservation_id" not in notif_cols:
        cursor.execute("ALTER TABLE notifications ADD COLUMN reservation_id INTEGER REFERENCES reservations(id)")

    cursor.execute("PRAGMA table_info(users)")
    user_cols = [row[1] for row in cursor.fetchall()]
    if "last_cleanup" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN last_cleanup TEXT")

    # 9. Ratings table (Stores patient pharmacy ratings and reviews)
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

    # 10. Blocked uploads table (Stores log of uploads that failed health check)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS blocked_uploads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        reason TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users (id)
    );
    """)

    # 11. Prescriptions table (Stores uploaded prescriptions and detected medicine IDs)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS prescriptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        patient_id INTEGER,
        file_path TEXT,
        detected_medicine_ids TEXT,
        created_at TEXT,
        preview_path TEXT,
        page_count INTEGER,
        FOREIGN KEY (patient_id) REFERENCES users (id)
    );
    """)

    # Safe ALTER TABLE checks for prescriptions preview_path and page_count
    cursor.execute("PRAGMA table_info(prescriptions)")
    rx_cols = [row[1] for row in cursor.fetchall()]
    if "preview_path" not in rx_cols:
        cursor.execute("ALTER TABLE prescriptions ADD COLUMN preview_path TEXT")
    if "page_count" not in rx_cols:
        cursor.execute("ALTER TABLE prescriptions ADD COLUMN page_count INTEGER")

    # 12. Stock Alerts table (Tracks active low, out, and expiry alerts)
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

    # 13. App Settings table (Key-value store for announcements and site configurations)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT
    );
    """)

    # 13b. Ticker Items table (Admin-controlled scrolling messages)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS ticker_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        text TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );
    """)

    # Seed default ticker settings if missing
    cursor.execute("SELECT value FROM app_settings WHERE key = 'ticker_enabled'")
    if not cursor.fetchone():
        cursor.execute("INSERT INTO app_settings (key, value) VALUES ('ticker_enabled', '1')")
    cursor.execute("SELECT value FROM app_settings WHERE key = 'ticker_speed'")
    if not cursor.fetchone():
        cursor.execute("INSERT INTO app_settings (key, value) VALUES ('ticker_speed', 'normal')")

    # Migrate old announcement_text if active and not already migrated
    cursor.execute("SELECT COUNT(*) FROM ticker_items")
    t_count = cursor.fetchone()[0]
    if t_count == 0:
        cursor.execute("SELECT value FROM app_settings WHERE key = 'announcement_active'")
        ann_act_row = cursor.fetchone()
        cursor.execute("SELECT value FROM app_settings WHERE key = 'announcement_text'")
        ann_txt_row = cursor.fetchone()
        ann_act = ann_act_row[0] if ann_act_row else "0"
        ann_txt = ann_txt_row[0].strip() if ann_txt_row and ann_txt_row[0] else ""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if ann_act == "1" and ann_txt:
            cursor.execute("INSERT INTO ticker_items (text, is_active, sort_order, created_at) VALUES (?, 1, 1, ?)", (ann_txt, now_str))

        # Check if table still empty, seed 3 default messages
        cursor.execute("SELECT COUNT(*) FROM ticker_items")
        if cursor.fetchone()[0] == 0:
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

    # Safe ALTER TABLE checks for reservations doc_check and payment columns
    cursor.execute("PRAGMA table_info(reservations)")
    res_cols = [row[1] for row in cursor.fetchall()]
    if "doc_check" not in res_cols:
        cursor.execute("ALTER TABLE reservations ADD COLUMN doc_check TEXT DEFAULT 'Not auto-checked'")
    if "unit_price" not in res_cols:
        cursor.execute("ALTER TABLE reservations ADD COLUMN unit_price REAL")
    if "payment_method" not in res_cols:
        cursor.execute("ALTER TABLE reservations ADD COLUMN payment_method TEXT")
    if "payment_status" not in res_cols:
        cursor.execute("ALTER TABLE reservations ADD COLUMN payment_status TEXT DEFAULT 'Unpaid'")
    if "transaction_id" not in res_cols:
        cursor.execute("ALTER TABLE reservations ADD COLUMN transaction_id TEXT")
    if "paid_at" not in res_cols:
        cursor.execute("ALTER TABLE reservations ADD COLUMN paid_at TEXT")

    # 13. Search Log table (Stores patient medicine searches)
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

    # Safe ALTER TABLE checks for pharmacies last_expiry_check
    cursor.execute("PRAGMA table_info(pharmacies)")
    ph_cols = [row[1] for row in cursor.fetchall()]
    if "last_expiry_check" not in ph_cols:
        cursor.execute("ALTER TABLE pharmacies ADD COLUMN last_expiry_check TEXT")

    # Safe ALTER TABLE checks for users phone_digits
    cursor.execute("PRAGMA table_info(users)")
    user_cols = [row[1] for row in cursor.fetchall()]
    if "phone_digits" not in user_cols:
        cursor.execute("ALTER TABLE users ADD COLUMN phone_digits TEXT")

    # Backfill phone_digits for all existing users using normalize_phone
    cursor.execute("SELECT id, phone FROM users")
    all_users = cursor.fetchall()
    for u in all_users:
        p_dig = normalize_phone(u["phone"])
        cursor.execute("UPDATE users SET phone_digits = ? WHERE id = ?", (p_dig, u["id"]))

    # Try to create unique index on phone_digits for patients only
    try:
        cursor.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_patient_phone_digits
            ON users(phone_digits)
            WHERE role = 'patient' AND phone_digits != '' AND phone_digits IS NOT NULL
        """)
    except sqlite3.OperationalError as e:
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

    # 14. Login attempts table (Stores failed login attempts for rate limiting)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS login_attempts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        identifier TEXT NOT NULL,
        attempted_at TEXT NOT NULL
    );
    """)

    # Ensure demo pharmacies have valid 10-digit phone numbers
    cursor.execute("""
        UPDATE users
        SET phone = '9876543211', phone_digits = '9876543211'
        WHERE role = 'pharmacy' AND (phone IS NULL OR length(phone) < 10)
    """)

    conn.commit()
    conn.close()
    print("Database tables initialized successfully.")


def create_sample_assets():
    """
    Creates sample prescription and drug license images in static/uploads/
    if they do not already exist, so demo reservations and pharmacy applications
    can preview realistic medical documents.
    """
    uploads_dir = os.path.join("static", "uploads")
    os.makedirs(uploads_dir, exist_ok=True)

    prescription_path = os.path.join(uploads_dir, "sample_prescription.png")
    license_path = os.path.join(uploads_dir, "sample_license.png")

    try:
        from PIL import Image, ImageDraw

        # 1. Sample prescription image
        if not os.path.exists(prescription_path):
            img = Image.new("RGB", (640, 800), color="#ffffff")
            draw = ImageDraw.Draw(img)

            # Border
            draw.rectangle([(20, 20), (620, 780)], outline="#0f766e", width=3)
            # Clinic Header
            draw.text((40, 50), "DR. SAMPLE CLINIC & HEALTHCARE", fill="#0f766e")
            draw.text((40, 80), "Medical Registration No: MC-987654", fill="#64748b")
            draw.line([(40, 110), (600, 110)], fill="#cbd5e1", width=2)

            # Patient details
            draw.text((40, 130), "Patient Name: Demo Patient", fill="#1e293b")
            draw.text((40, 155), "Age/Gender: 28 / Male", fill="#1e293b")
            draw.text((40, 180), "Date: 2026-10-10", fill="#1e293b")
            draw.line([(40, 210), (600, 210)], fill="#cbd5e1", width=1)

            # Rx section
            draw.text((40, 230), "Rx", fill="#0f766e")
            draw.text((70, 280), "1. Azithromycin 500mg", fill="#0f172a")
            draw.text((95, 305), "Dosage: 1 tablet daily after dinner (3 days)", fill="#475569")

            draw.text((70, 350), "2. Amoxicillin 500mg", fill="#0f172a")
            draw.text((95, 375), "Dosage: 1 capsule twice daily after meals (5 days)", fill="#475569")

            draw.text((70, 420), "3. Pantoprazole 40mg", fill="#0f172a")
            draw.text((95, 445), "Dosage: 1 tablet empty stomach in morning (5 days)", fill="#475569")

            # Doctor sign
            draw.line([(380, 640), (580, 640)], fill="#0f172a", width=1)
            draw.text((400, 650), "Dr. S. K. Sharma, M.D.", fill="#0f172a")
            draw.text((410, 670), "(Authorized Physician)", fill="#64748b")

            # Disclaimer
            draw.text((200, 740), "Sample for demo only", fill="#94a3b8")
            img.save(prescription_path)

        # 2. Sample license image
        if not os.path.exists(license_path):
            img = Image.new("RGB", (650, 850), color="#ffffff")
            draw = ImageDraw.Draw(img)

            # Borders
            draw.rectangle([(20, 20), (630, 830)], outline="#0f766e", width=4)
            draw.rectangle([(28, 28), (622, 822)], outline="#0d9488", width=1)

            # Header
            draw.text((160, 60), "FOOD AND DRUGS ADMINISTRATION", fill="#0f766e")
            draw.text((195, 90), "GOVERNMENT LICENSING AUTHORITY", fill="#0f766e")
            draw.text((170, 130), "CERTIFICATE OF DRUG LICENSE", fill="#1e293b")
            draw.text((215, 160), "Form 20 / Form 21 (Retail)", fill="#64748b")
            draw.line([(50, 195), (600, 195)], fill="#0f766e", width=2)

            # License Details
            draw.text((60, 230), "Drug License", fill="#0f766e")
            draw.text((60, 260), "License No: DL-12345", fill="#1e293b")
            draw.text((60, 300), "Store Name       : Licensed Medical Store", fill="#1e293b")
            draw.text((60, 340), "Constitution     : Retail Pharmacy Outlet", fill="#1e293b")
            draw.text((60, 380), "Pharmacist       : Qualified Pharmacist, B.Pharm", fill="#1e293b")
            draw.text((60, 420), "Date of Issue    : 01-Jan-2024", fill="#1e293b")
            draw.text((60, 460), "Valid Up To      : 31-Dec-2028", fill="#1e293b")

            # Conditions
            draw.line([(50, 500), (600, 500)], fill="#cbd5e1", width=1)
            draw.text((60, 520), "Conditions of License:", fill="#475569")
            draw.text((60, 550), "1. Drugs to be sold under active supervision of registered pharmacist.", fill="#64748b")
            draw.text((60, 580), "2. Schedule H / X medicines dispensed only against original prescription.", fill="#64748b")

            # Stamp
            draw.rectangle([(400, 680), (580, 750)], outline="#0f766e", width=2)
            draw.text((435, 700), "FDA APPROVED", fill="#0f766e")
            draw.text((425, 720), "Licensing Authority", fill="#64748b")

            # Disclaimer
            draw.text((210, 790), "Sample for demo only", fill="#94a3b8")
            img.save(license_path)

    except Exception:
        pass


def seed_data():
    """
    Seed admin, medicines catalog, sample pharmacies, extra patients,
    sample reservations with prescription verification, and support tickets.
    """
    create_sample_assets()

    conn = get_db_connection()
    cursor = conn.cursor()

    # 1. Seed Single Admin Account (if not already present)
    if ADMIN_EMAIL and ADMIN_PASSWORD:
        cursor.execute("SELECT id FROM users WHERE email = ?", (ADMIN_EMAIL,))
        if not cursor.fetchone():
            hashed_pwd = generate_password_hash(ADMIN_PASSWORD)
            cursor.execute("""
                INSERT INTO users (name, email, password, role, phone, phone_digits)
                VALUES (?, ?, ?, 'admin', ?, ?)
            """, ("System Administrator", ADMIN_EMAIL, hashed_pwd, None, None))
            print(f"Master admin created: {ADMIN_EMAIL}")
    else:
        print("Warning: Skipping admin seed because ADMIN_EMAIL or ADMIN_PASSWORD is not set.")

    # 2. Seed 30 Common Medicines Catalog (if empty)
    cursor.execute("SELECT COUNT(*) FROM medicines")
    if cursor.fetchone()[0] == 0:
        medicines_data = [
            # (name, salt, price_mrp, needs_prescription)
            ("Paracetamol 500mg", "Paracetamol", 15.00, 0),
            ("Dolo 650", "Paracetamol", 30.00, 0),
            ("Crocin 650", "Paracetamol", 32.00, 0),
            ("Calpol 500", "Paracetamol", 18.00, 0),
            ("Azithromycin 500mg", "Azithromycin", 120.00, 1),
            ("Zithromax 500", "Azithromycin", 140.00, 1),
            ("Azee 500", "Azithromycin", 115.00, 1),
            ("Cetirizine 10mg", "Cetirizine", 20.00, 0),
            ("Cetzine 10mg", "Cetirizine", 25.00, 0),
            ("Okacet 10mg", "Cetirizine", 22.00, 0),
            ("Pantoprazole 40mg", "Pantoprazole", 85.00, 0),
            ("Pan 40", "Pantoprazole", 95.00, 0),
            ("Pantocid 40", "Pantoprazole", 92.00, 0),
            ("Metformin 500mg", "Metformin", 35.00, 1),
            ("Glycomet 500", "Metformin", 42.00, 1),
            ("Amoxicillin 500mg", "Amoxicillin", 75.00, 1),
            ("Novamox 500", "Amoxicillin", 85.00, 1),
            ("Mox 500", "Amoxicillin", 80.00, 1),
            ("Ibuprofen 400mg", "Ibuprofen", 25.00, 0),
            ("Brufen 400", "Ibuprofen", 30.00, 0),
            ("Combiflam", "Ibuprofen + Paracetamol", 45.00, 0),
            ("Flexon", "Ibuprofen + Paracetamol", 40.00, 0),
            ("Telmisartan 40mg", "Telmisartan", 70.00, 1),
            ("Telma 40", "Telmisartan", 90.00, 1),
            ("Atorvastatin 10mg", "Atorvastatin", 80.00, 1),
            ("Atorva 10", "Atorvastatin", 105.00, 1),
            ("Montelukast 10mg", "Montelukast", 110.00, 1),
            ("Montair 10", "Montelukast", 135.00, 1),
            ("Omeprazole 20mg", "Omeprazole", 45.00, 0),
            ("Omez 20", "Omeprazole", 60.00, 0),
        ]

        for m_name, m_salt, m_mrp, m_rx in medicines_data:
            cursor.execute("""
                INSERT INTO medicines (name, salt, price_mrp, needs_prescription)
                VALUES (?, ?, ?, ?)
            """, (m_name, m_salt, m_mrp, m_rx))
        print("Master medicines catalog seeded (30 items).")

    # 3. Seed Demo Patient Account (if not already present)
    cursor.execute("SELECT id FROM users WHERE email = ?", (DEMO_PATIENT_EMAIL,))
    patient_row = cursor.fetchone()
    if not patient_row:
        patient_pwd = generate_password_hash(DEMO_PATIENT_PASSWORD)
        cursor.execute("""
            INSERT INTO users (name, email, password, role, phone, phone_digits)
            VALUES (?, ?, ?, 'patient', ?, ?)
        """, ("Demo Patient", DEMO_PATIENT_EMAIL, patient_pwd, "9876543210", "9876543210"))
        demo_patient_id = cursor.lastrowid
    else:
        demo_patient_id = patient_row[0]

    # 4. Seed 6 Additional Indian Patients (if not already present)
    extra_patients = [
        ("Rahul Patil", "rahul.patient@medifind.test", "9822100001"),
        ("Sneha Deshmukh", "sneha.patient@medifind.test", "9822100002"),
        ("Amit Jadhav", "amit.patient@medifind.test", "9822100003"),
        ("Priya Sharma", "priya.patient@medifind.test", "9822100004"),
        ("Vikas More", "vikas.patient@medifind.test", "9822100005"),
        ("Neha Kulkarni", "neha.patient@medifind.test", "9822100006"),
    ]
    extra_patient_pwd = generate_password_hash(DEMO_EXTRA_PATIENT_PASSWORD)
    extra_patient_ids = []
    for p_name, p_email, p_phone in extra_patients:
        cursor.execute("SELECT id FROM users WHERE email = ?", (p_email,))
        row = cursor.fetchone()
        if not row:
            cursor.execute("""
                INSERT INTO users (name, email, password, role, phone, phone_digits)
                VALUES (?, ?, ?, 'patient', ?, ?)
            """, (p_name, p_email, extra_patient_pwd, p_phone, normalize_phone(p_phone)))
            extra_patient_ids.append(cursor.lastrowid)
        else:
            extra_patient_ids.append(row[0])

    # 5. Seed Sample Pharmacies, Inventory, Tickets, and Reservations (only if empty)
    cursor.execute("SELECT COUNT(*) FROM pharmacies")
    if cursor.fetchone()[0] == 0:
        # A. Approved Demo Pharmacy
        demo_pharma_pwd = generate_password_hash(DEMO_PHARMACY_PASSWORD)
        cursor.execute("""
            INSERT INTO users (name, email, password, role, phone, phone_digits)
            VALUES (?, ?, ?, 'pharmacy', ?, ?)
        """, ("Demo Pharmacy Owner", DEMO_PHARMACY_EMAIL, demo_pharma_pwd, "9876543211", "9876543211"))
        demo_pharma_user_id = cursor.lastrowid

        cursor.execute("""
            INSERT INTO pharmacies (user_id, name, address, lat, lng, license_no, gst_no, document_path, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'sample_license.png', 'Approved')
        """, (demo_pharma_user_id, "Demo Pharmacy", "Shop 1, Ground Floor, Central Market",
              SEED_LAT, SEED_LNG, "DL-DEMO-001", "27DEMO1234A1Z1"))
        demo_pharmacy_id = cursor.lastrowid

        # B. Three more Approved sample pharmacies with small offsets (0.5 km to 3 km)
        sample_pharmacies = [
            ("Health Plus Pharmacy", "Shop 12, Station Road Complex",
             round(SEED_LAT + 0.0080, 4), round(SEED_LNG + 0.0065, 4),
             "DL-HP-1029", "27AACHP1029B1Z4", "Health Plus Owner", "9822011223"),
            ("City Care Medicos", "Plot 45, Hospital Square Gate",
             round(SEED_LAT - 0.0125, 4), round(SEED_LNG + 0.0090, 4),
             "DL-CC-2048", "27AABCC2048C1Z6", "City Care Owner", "9822033445"),
            ("Apollo Wellness Store", "78 Ring Road, Near Bypass",
             round(SEED_LAT + 0.0160, 4), round(SEED_LNG - 0.0145, 4),
             "DL-AW-3096", "27AAAAP3096D1Z8", "Apollo Wellness Owner", "9822055667"),
        ]

        pharma_ids = [demo_pharmacy_id]
        for p_name, p_addr, p_lat, p_lng, p_lic, p_gst, p_owner, p_phone in sample_pharmacies:
            dummy_pwd = generate_password_hash(os.urandom(16).hex())
            dummy_email = f"owner_{p_lic.lower().replace('-', '_')}@medifind.test"
            cursor.execute("""
                INSERT INTO users (name, email, password, role, phone, phone_digits)
                VALUES (?, ?, ?, 'pharmacy', ?, ?)
            """, (p_owner, dummy_email, dummy_pwd, p_phone, normalize_phone(p_phone)))
            u_id = cursor.lastrowid

            cursor.execute("""
                INSERT INTO pharmacies (user_id, name, address, lat, lng, license_no, gst_no, document_path, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'sample_license.png', 'Approved')
            """, (u_id, p_name, p_addr, p_lat, p_lng, p_lic, p_gst))
            pharma_ids.append(cursor.lastrowid)

        # Dates for expiry demonstration
        exp_soon = (datetime.now() + timedelta(days=14)).strftime("%Y-%m-%d")
        exp_normal1 = (datetime.now() + timedelta(days=365)).strftime("%Y-%m-%d")
        exp_normal2 = (datetime.now() + timedelta(days=540)).strftime("%Y-%m-%d")

        # C. Inventory for all 4 approved pharmacies (17-18 medicines each, varying stock & prices)
        inv_demo = [
            (1, 25, 14.00, exp_normal1),
            (2, 40, 28.50, exp_normal1),
            (3, 15, 30.00, exp_normal2),
            (5, 12, 110.00, exp_normal1),
            (7, 20, 105.00, exp_normal1),
            (8, 30, 18.00, exp_normal2),
            (9, 6, 22.00, exp_soon),       # Low stock & expiring soon
            (11, 22, 78.00, exp_normal1),
            (12, 18, 88.00, exp_normal1),
            (14, 25, 32.00, exp_normal2),
            (16, 5, 68.00, exp_normal1),   # Low stock
            (18, 0, 75.00, exp_normal1),   # Out of stock
            (19, 30, 22.00, exp_normal2),
            (21, 20, 42.00, exp_normal1),
            (23, 15, 65.00, exp_normal2),
            (25, 12, 75.00, exp_normal1),
            (27, 8, 102.00, exp_normal1),  # Low stock
            (29, 25, 40.00, exp_normal2),
        ]
        for m_id, qty, price, exp in inv_demo:
            cursor.execute("""
                INSERT INTO inventory (pharmacy_id, medicine_id, quantity, price, expiry_date)
                VALUES (?, ?, ?, ?, ?)
            """, (demo_pharmacy_id, m_id, qty, price, exp))

        inv_hp = [
            (1, 35, 13.50, exp_normal2),
            (2, 50, 27.00, exp_normal1),   # Cheapest Dolo 650
            (4, 20, 16.00, exp_normal1),
            (5, 15, 108.00, exp_normal2),
            (6, 4, 130.00, exp_soon),      # Low stock & expiring soon
            (8, 25, 17.50, exp_normal1),
            (10, 18, 20.00, exp_normal1),
            (11, 30, 75.00, exp_normal2),
            (13, 0, 85.00, exp_normal1),   # Out of stock
            (14, 20, 30.00, exp_normal1),
            (15, 7, 38.00, exp_normal2),   # Low stock
            (16, 22, 70.00, exp_normal1),
            (17, 14, 80.00, exp_normal2),
            (20, 25, 26.00, exp_normal1),
            (21, 30, 39.00, exp_normal1),  # Cheapest Combiflam
            (24, 15, 82.00, exp_normal2),
            (26, 10, 98.00, exp_normal1),
            (30, 20, 54.00, exp_normal1),
        ]
        for m_id, qty, price, exp in inv_hp:
            cursor.execute("""
                INSERT INTO inventory (pharmacy_id, medicine_id, quantity, price, expiry_date)
                VALUES (?, ?, ?, ?, ?)
            """, (pharma_ids[1], m_id, qty, price, exp))

        inv_cc = [
            (2, 30, 29.00, exp_normal1),
            (3, 20, 29.50, exp_normal2),
            (4, 0, 17.00, exp_normal1),    # Out of stock
            (5, 18, 112.00, exp_normal1),
            (7, 15, 106.00, exp_normal2),
            (8, 7, 19.00, exp_soon),       # Low stock & expiring soon
            (9, 20, 23.00, exp_normal1),
            (11, 15, 76.00, exp_normal1),
            (12, 25, 84.00, exp_normal2),  # Cheapest Pan 40
            (14, 30, 31.00, exp_normal1),
            (16, 12, 72.00, exp_normal1),
            (19, 20, 23.00, exp_normal2),
            (21, 6, 41.00, exp_normal1),   # Low stock
            (22, 25, 36.00, exp_normal2),
            (25, 16, 74.00, exp_normal1),
            (27, 20, 104.00, exp_normal2),
            (29, 18, 41.00, exp_normal1),
        ]
        for m_id, qty, price, exp in inv_cc:
            cursor.execute("""
                INSERT INTO inventory (pharmacy_id, medicine_id, quantity, price, expiry_date)
                VALUES (?, ?, ?, ?, ?)
            """, (pharma_ids[2], m_id, qty, price, exp))

        inv_aw = [
            (1, 40, 12.00, exp_normal1),   # Cheapest Paracetamol 500mg
            (2, 0, 28.00, exp_normal1),    # Out of stock Dolo (shows generic alt)
            (3, 25, 28.50, exp_normal2),   # Cheapest Crocin alternative
            (5, 10, 115.00, exp_normal1),
            (6, 12, 132.00, exp_normal2),
            (8, 35, 16.50, exp_normal1),   # Cheapest Cetirizine
            (10, 8, 21.00, exp_soon),      # Low stock & expiring soon
            (12, 20, 89.00, exp_normal1),
            (13, 15, 86.00, exp_normal2),
            (14, 5, 33.00, exp_normal1),   # Low stock
            (17, 20, 78.00, exp_normal1),
            (18, 16, 76.00, exp_normal2),
            (20, 22, 27.00, exp_normal1),
            (23, 18, 64.00, exp_normal1),
            (26, 14, 96.00, exp_normal2),
            (28, 12, 125.00, exp_normal1),
            (30, 25, 52.00, exp_normal2),
        ]
        for m_id, qty, price, exp in inv_aw:
            cursor.execute("""
                INSERT INTO inventory (pharmacy_id, medicine_id, quantity, price, expiry_date)
                VALUES (?, ?, ?, ?, ?)
            """, (pharma_ids[3], m_id, qty, price, exp))

        # D. Seed 1 Metro Health Chemist (Pending)
        pending_pwd = generate_password_hash(DEMO_EXTRA_PHARMACY_PASSWORD)
        cursor.execute("""
            INSERT INTO users (name, email, password, role, phone)
            VALUES (?, ?, ?, 'pharmacy', ?)
        """, ("Suresh Patil", "pending.pharmacy@medifind.test", pending_pwd, "9822077889"))
        pending_user_id = cursor.lastrowid

        cursor.execute("""
            INSERT INTO pharmacies (user_id, name, address, lat, lng, license_no, gst_no, document_path, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'sample_license.png', 'Pending')
        """, (pending_user_id, "Metro Health Chemist", "Plot 5, New Sector Colony",
              round(SEED_LAT - 0.0060, 4), round(SEED_LNG - 0.0050, 4),
              "DL-MH-4012", "27AABMH4012E1Z2"))
        pending_pharmacy_id = cursor.lastrowid

        cursor.execute("""
            INSERT INTO support_tickets (pharmacy_id, subject, message, status, created_at)
            VALUES (?, ?, ?, 'Open', ?)
        """, (pending_pharmacy_id,
              "Inquiry about drug license document verification status",
              "Hello admin team, we submitted our drug license certificate yesterday. Could you please review and approve our store so we can start listing medicines? Thank you.",
              (datetime.now() - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")))

        # E. Seed 6 More Pharmacy Applications (4 Pending, 2 Rejected)
        extra_pharmacy_pwd = generate_password_hash(DEMO_EXTRA_PHARMACY_PASSWORD)
        extra_pharmacies = [
            # 4 Pending
            ("Sai Medico", "Ramesh Patil", "sai.pharmacy@medifind.test", "9822200001",
             "Shop 4, Gandhi Chowk Market", "DL-SM-5011", "27AAASM5011F1Z1",
             0.0110, 0.0120, "Pending", None),
            ("Shree Medical Store", "Suresh Deshmukh", "shree.pharmacy@medifind.test", "9822200002",
             "18 Station Road, Near Post Office", "DL-SMS-5022", "27AAASS5022G1Z3",
             -0.0140, -0.0110, "Pending", None),
            ("Jeevan Chemist", "Anita Jadhav", "jeevan.pharmacy@medifind.test", "9822200003",
             "Plot 22, Bypass Service Road", "DL-JC-5033", "27AAAJC5033H1Z5",
             0.0180, -0.0160, "Pending", None),
            ("Lifeline Pharmacy", "Prakash More", "lifeline.pharmacy@medifind.test", "9822200004",
             "Shop 9, Commercial Hub, Sector 3", "DL-LP-5044", "27AAALP5044I1Z7",
             -0.0090, 0.0150, "Pending", None),
            # 2 Rejected
            ("Om Sai Drugs", "Kiran Sharma", "omsai.pharmacy@medifind.test", "9822200005",
             "Building B, Bus Stand Road", "DL-OS-6011", "27AAAOS6011J1Z9",
             0.0210, 0.0080, "Rejected", "Drug license number could not be verified"),
            ("Care Plus Medicos", "Meena Kulkarni", "careplus.pharmacy@medifind.test", "9822200006",
             "14 East Ring Road, Corner Shop", "DL-CP-6022", "27AAACP6022K1Z2",
             -0.0190, -0.0130, "Rejected", "License document is not clear, please upload again"),
        ]

        extra_pharma_ids = []
        for ph_name, ph_owner, ph_email, ph_phone, ph_addr, ph_lic, ph_gst, lat_off, lng_off, ph_status, ph_rej in extra_pharmacies:
            cursor.execute("""
                INSERT INTO users (name, email, password, role, phone)
                VALUES (?, ?, ?, 'pharmacy', ?)
            """, (ph_owner, ph_email, extra_pharmacy_pwd, ph_phone))
            u_id = cursor.lastrowid

            cursor.execute("""
                INSERT INTO pharmacies (user_id, name, address, lat, lng, license_no, gst_no, document_path, status, reject_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'sample_license.png', ?, ?)
            """, (u_id, ph_name, ph_addr, round(SEED_LAT + lat_off, 4), round(SEED_LNG + lng_off, 4), ph_lic, ph_gst, ph_status, ph_rej))
            extra_pharma_ids.append(cursor.lastrowid)

        # F. Add 2 more support tickets (1 Open, 1 Resolved with admin reply)
        cursor.execute("""
            INSERT INTO support_tickets (pharmacy_id, subject, message, status, created_at)
            VALUES (?, ?, ?, 'Open', ?)
        """, (extra_pharma_ids[0],
              "Urgent application status inquiry for hospital opening",
              "Respected admin, our pharmacy is located right next to the upcoming community hospital. We request prompt review of our Form 20 license so patients can reserve medicines.",
              (datetime.now() - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M:%S")))

        cursor.execute("""
            INSERT INTO support_tickets (pharmacy_id, subject, message, status, admin_reply, created_at)
            VALUES (?, ?, ?, 'Resolved', ?, ?)
        """, (extra_pharma_ids[5],
              "Clarification on rejected drug license document",
              "We received notice that our license certificate was not clear. We have scanned a high-resolution 300 DPI copy. How can we submit the fresh copy?",
              "Please use the pharmacy application status page or submit an updated license scan for review.",
              (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")))

        # G. Two sample reservations from demo patient to demo pharmacy (including Rx verification)
        # Reservation 1: Pending with sample prescription attached (Azithromycin 500mg, needs_prescription = 1)
        cursor.execute("""
            INSERT INTO reservations (patient_id, pharmacy_id, medicine_id, quantity, delivery_type, address, status, prescription_path, prescription_status, created_at)
            VALUES (?, ?, ?, ?, 'pickup', NULL, 'Pending', 'sample_prescription.png', 'Pending verification', ?)
        """, (demo_patient_id, demo_pharmacy_id, 5, 2, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

        # Reservation 2: Completed OTC reservation
        cursor.execute("""
            INSERT INTO reservations (patient_id, pharmacy_id, medicine_id, quantity, delivery_type, address, status, prescription_path, prescription_status, created_at)
            VALUES (?, ?, ?, ?, 'delivery', 'Flat 204, Green Heights', 'Completed', NULL, 'Not required', ?)
        """, (demo_patient_id, demo_pharmacy_id, 2, 1, (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")))

        # H. Five sample reservations from new patients to approved pharmacies
        new_reservations = [
            # 1. Pending with prescription verification
            (extra_patient_ids[0], pharma_ids[1], 5, 1, 'pickup', None, 'Pending', 'sample_prescription.png', 'Pending verification', None,
             (datetime.now() - timedelta(minutes=45)).strftime("%Y-%m-%d %H:%M:%S")),
            # 2. Accepted home delivery
            (extra_patient_ids[1], pharma_ids[2], 12, 2, 'delivery', '15 Rose Villa, Park Street', 'Accepted', None, 'Not required', None,
             (datetime.now() - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")),
            # 3. Ready for counter pickup
            (extra_patient_ids[2], demo_pharmacy_id, 2, 1, 'pickup', None, 'Ready', None, 'Not required', None,
             (datetime.now() - timedelta(hours=1, minutes=30)).strftime("%Y-%m-%d %H:%M:%S")),
            # 4. Rejected prescription
            (extra_patient_ids[3], pharma_ids[3], 16, 2, 'pickup', None, 'Rejected', 'sample_prescription.png', 'Not valid', 'Prescription expired or doctor signature missing',
             (datetime.now() - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")),
            # 5. Cancelled reservation
            (extra_patient_ids[4], pharma_ids[1], 1, 1, 'pickup', None, 'Cancelled', None, 'Not required', 'Cancelled by patient',
             (datetime.now() - timedelta(hours=4)).strftime("%Y-%m-%d %H:%M:%S")),
        ]

        for p_id, ph_id, m_id, qty, del_type, addr, r_status, rx_path, rx_status, rej_reason, r_time in new_reservations:
            cursor.execute("""
                INSERT INTO reservations (patient_id, pharmacy_id, medicine_id, quantity, delivery_type, address, status, prescription_path, prescription_status, reject_reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (p_id, ph_id, m_id, qty, del_type, addr, r_status, rx_path, rx_status, rej_reason, r_time))

        print("Sample pharmacies and demo data seeded.")

    # 6. Synchronize extra pharmacies and pending applicant if already seeded with previous names/emails
    pharmacy_sync_list = [
        # (old_email, new_name, new_owner, new_email, status, reject_reason)
        ("pending.applicant@medifind.test", "Metro Health Chemist", "Suresh Patil", "pending.pharmacy@medifind.test", "Pending", None),
        ("kalyan.pharmacy@medifind.test", "Sai Medico", "Ramesh Patil", "sai.pharmacy@medifind.test", "Pending", None),
        ("shivam.pharmacy@medifind.test", "Shree Medical Store", "Suresh Deshmukh", "shree.pharmacy@medifind.test", "Pending", None),
        ("universal.pharmacy@medifind.test", "Jeevan Chemist", "Anita Jadhav", "jeevan.pharmacy@medifind.test", "Pending", None),
        ("prabhat.pharmacy@medifind.test", "Lifeline Pharmacy", "Prakash More", "lifeline.pharmacy@medifind.test", "Pending", None),
        ("ganesh.pharmacy@medifind.test", "Om Sai Drugs", "Kiran Sharma", "omsai.pharmacy@medifind.test", "Rejected", "Drug license number could not be verified"),
        ("quickcare.pharmacy@medifind.test", "Care Plus Medicos", "Meena Kulkarni", "careplus.pharmacy@medifind.test", "Rejected", "License document is not clear, please upload again"),
    ]
    sync_pharma_pwd = generate_password_hash(DEMO_EXTRA_PHARMACY_PASSWORD)
    for old_email, ph_name, ph_owner, ph_email, ph_status, ph_rej in pharmacy_sync_list:
        # If user with old email exists, update email, name, password, and pharmacy info
        cursor.execute("SELECT id FROM users WHERE email = ?", (old_email,))
        old_u = cursor.fetchone()
        if old_u:
            u_id = old_u[0]
            cursor.execute("UPDATE users SET name = ?, email = ?, password = ? WHERE id = ?",
                           (ph_owner, ph_email, sync_pharma_pwd, u_id))
            cursor.execute("UPDATE pharmacies SET name = ?, status = ?, reject_reason = ? WHERE user_id = ?",
                           (ph_name, ph_status, ph_rej, u_id))
        else:
            # If user already has new email, ensure name, password, and pharmacy details match
            cursor.execute("SELECT id FROM users WHERE email = ?", (ph_email,))
            new_u = cursor.fetchone()
            if new_u:
                u_id = new_u[0]
                cursor.execute("UPDATE users SET name = ?, password = ? WHERE id = ?",
                               (ph_owner, sync_pharma_pwd, u_id))
                cursor.execute("UPDATE pharmacies SET name = ?, status = ?, reject_reason = ? WHERE user_id = ?",
                               (ph_name, ph_status, ph_rej, u_id))

    # 7. Seed Sample Notifications (only if empty)
    cursor.execute("SELECT COUNT(*) FROM notifications")
    if cursor.fetchone()[0] == 0:
        if ADMIN_EMAIL:
            cursor.execute("SELECT id FROM users WHERE email = ?", (ADMIN_EMAIL,))
            admin_row = cursor.fetchone()
        else:
            admin_row = None
        admin_uid = admin_row[0] if admin_row else 1

        cursor.execute("SELECT id FROM users WHERE email = ?", (DEMO_PATIENT_EMAIL,))
        pat_row = cursor.fetchone()
        pat_uid = pat_row[0] if pat_row else 2

        cursor.execute("SELECT id FROM users WHERE email = ?", (DEMO_PHARMACY_EMAIL,))
        ph_row = cursor.fetchone()
        ph_uid = ph_row[0] if ph_row else 9

        sample_notifications = [
            # Patient notifications
            (pat_uid, "Your reservation for Dolo 650 was accepted by Demo Pharmacy", "/my-reservations", 0,
             (datetime.now() - timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S")),
            (pat_uid, "Your reservation for Azithromycin 500mg is ready for pickup", "/my-reservations", 0,
             (datetime.now() - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")),
            (pat_uid, "Your reservation for Cetirizine 10mg expired", "/my-reservations", 1,
             (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")),

            # Pharmacy notifications
            (ph_uid, "New reservation: Paracetamol 500mg x 2", "/pharmacy/reservations", 0,
             (datetime.now() - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")),
            (ph_uid, "Your pharmacy application for Demo Pharmacy has been approved", "/pharmacy/dashboard", 1,
             (datetime.now() - timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")),
            (ph_uid, "Low stock alert: Pantoprazole 40mg has only 6 units remaining", "/pharmacy/inventory", 0,
             (datetime.now() - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M:%S")),

            # Admin notifications
            (admin_uid, "New support ticket", "/admin/support", 0,
             (datetime.now() - timedelta(minutes=20)).strftime("%Y-%m-%d %H:%M:%S")),
            (admin_uid, "New pharmacy registration submitted for review", "/admin/applications", 0,
             (datetime.now() - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")),
            (admin_uid, "Support inquiry received from partner pharmacy", "/admin/support", 1,
             (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")),
        ]
        for u_id, msg, lnk, is_r, c_at in sample_notifications:
            cursor.execute("""
                INSERT INTO notifications (user_id, message, link, is_read, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (u_id, msg, lnk, is_r, c_at))
        print("Sample notifications seeded.")

    # 8. Seed Sample Ratings (only if empty)
    cursor.execute("SELECT COUNT(*) FROM ratings")
    if cursor.fetchone()[0] == 0:
        cursor.execute("SELECT id FROM pharmacies WHERE status = 'Approved' ORDER BY id ASC")
        appr_ph_ids = [row[0] for row in cursor.fetchall()]
        if not appr_ph_ids:
            appr_ph_ids = [1]

        cursor.execute("SELECT id FROM users WHERE role = 'patient' ORDER BY id ASC")
        pat_ids = [row[0] for row in cursor.fetchall()]
        if not pat_ids:
            pat_ids = [2]

        cursor.execute("SELECT id, patient_id, pharmacy_id FROM reservations WHERE status = 'Completed' ORDER BY id ASC")
        existing_completed = cursor.fetchall()

        # 9 varied ratings across approved pharmacies with short comments
        sample_ratings_plan = [
            (0, 0, 2, 5, "Quick service and genuine medicines. Very satisfied!", 2),
            (1, 0, 5, 4, "Medicines were packed neatly and ready on arrival.", 3),
            (2, 0, 1, 5, "Prompt response and helpful counter pharmacist.", 4),
            (3, 1, 8, 5, "Fast home delivery and authentic medicines.", 1),
            (4, 1, 12, 4, "Good service, verified prescription smoothly.", 2),
            (5, 2, 3, 4, "Reliable pharmacy with reasonable prices.", 3),
            (6, 2, 15, 3, "Stock was available though counter wait was slightly long.", 4),
            (1, 3, 18, 5, "Excellent stock availability and kind behavior.", 1),
            (2, 3, 2, 2, "Waiting time at billing counter could be improved.", 5),
        ]

        for idx, (p_idx, ph_idx, m_id, stars, comment, d_ago) in enumerate(sample_ratings_plan):
            patient_id = pat_ids[p_idx % len(pat_ids)]
            pharmacy_id = appr_ph_ids[ph_idx % len(appr_ph_ids)]
            c_time = (datetime.now() - timedelta(days=d_ago)).strftime("%Y-%m-%d %H:%M:%S")

            if idx == 0 and existing_completed:
                res_id = existing_completed[0]["id"]
                patient_id = existing_completed[0]["patient_id"]
                pharmacy_id = existing_completed[0]["pharmacy_id"]
            else:
                cursor.execute("""
                    INSERT INTO reservations (patient_id, pharmacy_id, medicine_id, quantity, delivery_type, address, status, prescription_path, prescription_status, created_at)
                    VALUES (?, ?, ?, 1, 'pickup', NULL, 'Completed', NULL, 'Not required', ?)
                """, (patient_id, pharmacy_id, m_id, c_time))
                res_id = cursor.lastrowid

            cursor.execute("""
                INSERT INTO ratings (reservation_id, patient_id, pharmacy_id, stars, comment, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (res_id, patient_id, pharmacy_id, stars, comment, c_time))

        print("Sample pharmacy ratings seeded.")

    conn.commit()
    conn.close()
    print("Database seeding completed.")


if __name__ == "__main__":
    if "--reset" in sys.argv and os.path.exists(DB_NAME):
        os.remove(DB_NAME)
        print("Existing database removed for clean reset.")
    init_db()
    seed_data()
