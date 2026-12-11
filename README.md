# MediFind - Medicine Availability & Reservation System

MediFind is a web application built for college engineering presentation that helps patients locate medicine in nearby licensed pharmacies, compare prices, check live stock, view salt-based generic alternatives, and hold a 2-hour reservation with optional home delivery.

---

## 🚀 How to Run the Project

### 1. Requirements
- Python 3.10+ (Standard Python installation)
- SQLite3 (Included built-in with Python)
- Web Browser (Chrome, Firefox, Edge, etc.)

### 2. Install Dependencies
Run in your terminal / command prompt:
```bash
pip install flask werkzeug pillow
```

### 3. Initialize & Seed Database
Initialize or reset the SQLite database with the 30 medicines catalog and the single admin account:
```bash
python database.py --reset
```

### 4. Start the Application
```bash
python app.py
```
Open your browser and navigate to: **http://127.0.0.1:5000**

---

## 🔑 Admin Login Credentials

MediFind seeds exactly one administrative account configured directly in `database.py`:

| **Admin** | Set via `ADMIN_EMAIL` env var (in `.env`) | Set via `ADMIN_PASSWORD` env var (in `.env`) | Single admin account. Full control panel, review applications, customer support inbox, manage pharmacies. |

- **Patients:** Register a new account via the **Register** link (`/register`).
- **Pharmacies:** Submit a partnership application via the **Pharmacy Partner** link (`/pharmacy/apply`).
- If an application is pending or rejected, log in to view the **Application Status** page and contact customer support.

---

## 📁 File Structure & One-Line Explanations

| File / Folder | Purpose & One-Line Explanation |
| :--- | :--- |
| **`app.py`** | Contains all Flask route controllers, session handling, 2-hour hold check, Haversine distance, customer support tickets, and business logic. |
| **`database.py`** | Creates all 7 SQLite tables, seeds the single admin account and 30-medicine catalog, with `--reset` command. |
| **`medifind.db`** | The SQLite database file storing users, pharmacies, inventory, medicines, hospitals, reservations, and support tickets. |
| **`templates/base.html`** | The master Jinja2 template containing the sticky navbar with logo, search bar, role-based navigation, support badge, and footer. |
| **`templates/login.html`** | Clean login form with logo for all user roles with links to Register and Apply. |
| **`templates/register.html`** | Patient registration form. |
| **`templates/patient_home.html`** | Patient homepage featuring a big medicine search bar, browser geolocation button, and prescription upload card. |
| **`templates/search_results.html`** | Medicine search results listing pharmacies sorted by distance/price, stock badges, cheapest tag, empty state, and salt alternatives. |
| **`templates/my_reservations.html`** | Patient reservations history showing statuses (Pending, Accepted, Ready, Expired, etc.) and cancellation. |
| **`templates/upload_prescription.html`**| Upload a prescription (JPG, PNG, WEBP or PDF) and send multi-medicine reservations to a chosen pharmacy. |
| **`templates/pharmacy_apply.html`** | Onboarding application form for pharmacy owners with GPS location picker and license document upload. |
| **`templates/pharmacy_application_status.html`** | Dedicated status page for pending/rejected pharmacies with Contact Support form and ticket history. |
| **`templates/pharmacy_dashboard.html`**| Approved pharmacy dashboard with KPI cards and incoming order queue. |
| **`templates/pharmacy_inventory.html`**| Pharmacy stock table with low-stock & expiry warnings and inline quantity/price edit. |
| **`templates/pharmacy_reservations.html`**| Pharmacy incoming orders page with prescription viewer, verify buttons, accept/reject, and delivery statuses. |
| **`templates/admin_dashboard.html`** | Admin control panel featuring statistical metric cards, open support tickets card, and recent applications. |
| **`templates/admin_applications.html`**| Admin interface to review pharmacy legal certificates and Approve or Reject applications. |
| **`templates/admin_support.html`** | Admin customer support inbox listing applicant tickets (Open first) with reply and resolution action. |
| **`templates/admin_pharmacies.html`** | Admin table of all pharmacies with controls to Suspend or Reactivate partner stores. |
| **`templates/admin_patients.html`** | Admin listing of all registered patient accounts and their reservation counts. |
| **`templates/admin_reservations.html`**| System-wide audit log of all medicine reservations and their live statuses. |
| **`static/img/logo.svg`** | Flat teal location pin logo with white medical cross and bold MediFind branding. |
| **`static/css/style.css`** | Clean medical styling (teal theme), card layouts, responsive grids, and colored status badges. |
| **`static/js/main.js`** | Vanilla JavaScript for browser geolocation, delivery address toggling, and flash alert dismissal. |
| **`static/uploads/`** | Directory holding uploaded prescription files and pharmacy drug license certificates. |

---

## 🌟 Unique College Features Explained

1. **2-Hour Reservation Hold:**
   - Every medicine reservation is held for 2 hours.
   - When any page is loaded, the `check_expired_reservations()` function checks if `status == 'Pending'` and the reservation was created over 2 hours ago. If so, it marks it `Expired`. No heavy background Celery/cron tasks are required!

2. **Salt-Based Generic Alternatives:**
   - In medicine, the active chemical ingredient is the "salt" (e.g., *Paracetamol* in *Dolo 650* and *Crocin 650*).
   - If a patient searches for a medicine, MediFind automatically checks for other medicines with the identical salt and shows a **"Save ₹X"** badge if an alternative is cheaper.

3. **Haversine Distance Formula in Python:**
   - Distances in kilometers between the user's location (or selected hospital) and each pharmacy are calculated using the Haversine spherical trigonometric formula directly in `app.py`.

4. **Prescription Verification by Pharmacist (Not AI):**
   - When a patient uploads a prescription, it is tagged as `Pending verification`.
   - The file is validated (format and size) and stored securely.
   - The legal genuineness and stamp/signature check is performed by the licensed human pharmacist before accepting the reservation, ensuring compliance and patient safety.

5. **Automated Stock Deduction:**
   - When a pharmacist clicks **"Accept"**, the quantity is automatically decremented from `inventory`. If rejected or expired, stock remains protected.
