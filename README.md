# SecureVault — BLP & Clark-Wilson Security Demo

A Flask + SQLite web application demonstrating:
- **Part 1: Bell-LaPadula Model (BLP)** — Confidentiality via MAC
- **Part 2: Clark-Wilson Model** — Integrity via TPs, CDIs, and IVPs

---

## 🏃 Run Locally (5 minutes)

### Prerequisites
- Python 3.10+ installed

### Steps

```bash
# 1. Create a virtual environment
python -m venv venv

# Windows:
venv\Scripts\activate
# Mac/Linux:
source venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

Open http://localhost:5000 in your browser.

---

## 👤 Demo Accounts

| Username | Password  | Clearance | Level        |
|----------|-----------|-----------|--------------|
| alice    | alice123  | 1         | Unclassified |
| bob      | bob123    | 2         | Confidential |
| carol    | carol123  | 3         | Top Secret   |

All accounts start with **$1,000.00** balance.

---

## 🔒 Part 1 — BLP (Bell-LaPadula) Confidentiality

### Simple Security Property (No Read Up)
- `GET /api/messages` returns only messages where `classification <= user.clearance`
- Alice (clearance 1) sees only level-1 messages
- Bob (clearance 2) sees levels 1 and 2
- Carol (clearance 3) sees all levels

### ★ Star Property (No Write Down)
- `POST /api/messages` enforces `classification >= user.clearance`
- Bob (clearance 2) CANNOT post a level-1 message
- Doing so would leak confidential info to uncleared readers
- Returns HTTP 403 with a clear violation explanation

---

## ⚖️ Part 2 — Clark-Wilson Integrity

### Transformation Procedure (TP) — `POST /api/transfer`
The `_execute_transfer()` function is the **only place** in the entire codebase
where `UPDATE accounts SET balance = ...` is called. This enforces:

1. **IVP Check**: Verifies sender has sufficient funds before any change
2. **Audit Log Written First**: The audit_log INSERT happens BEFORE the balance
   UPDATE — so even if the DB crashes mid-commit, the intent is recorded
3. **Atomic Transaction**: Both the audit log entry and balance changes commit
   together — no partial state possible
4. **Constrained Data Item (CDI)**: The `accounts.balance` column is protected —
   it can ONLY be modified through `_execute_transfer()`, enforcing the TP constraint

### IVP — Integrity Verification Procedure
- Every transfer (success or failure) is written to `audit_log`
- The Audit Log tab shows the full tamper-evident history

---

## 🚀 Deploy Free on Render.com (Teacher Can Check Online)

### Steps:

1. **Create a GitHub repository**
   ```bash
   git init
   git add .
   git commit -m "BLP and Clark-Wilson security demo"
   git branch -M main
   git remote add origin https://github.com/YOUR_USERNAME/YOUR_REPO.git
   git push -u origin main
   ```

2. **Sign up at https://render.com** (free, no credit card needed)

3. **Create a new Web Service**
   - Click **New → Web Service**
   - Connect your GitHub repo
   - Render auto-detects `render.yaml` and configures everything

4. **Manual settings** (if not using render.yaml):
   - **Environment**: Python 3
   - **Build Command**: `pip install -r requirements.txt`
   - **Start Command**: `gunicorn app:app`
   - **Instance Type**: Free

5. Wait ~2 minutes for build. Your app will be live at:
   `https://your-app-name.onrender.com`

### ⚠️ SQLite Note for Render:
Render's free tier has ephemeral storage — the SQLite file resets on redeploy.
For a persistent demo, the app auto-seeds data on every startup (`init_db()`),
so users and sample messages will always be present. Transfer history resets on
redeploy (which is fine for a demo).

---

## 📁 File Structure

```
security_app/
├── app.py            ← Main Flask app (all logic in one file)
├── requirements.txt  ← Flask + Gunicorn
├── Procfile          ← For Render/Heroku deployment
├── render.yaml       ← Render auto-deploy config
└── README.md         ← This file
```

---

## 🗄️ Database Schema

```sql
users      (id, username, password, clearance [1-3])
messages   (id, author, content, classification [1-3], created_at)
accounts   (id, user_id FK, balance)
audit_log  (id, timestamp, from_user, to_user, amount, status, note)
```
