import os
import sqlite3
import datetime
import uuid
from flask import (
    Flask, render_template, request, redirect, url_for, 
    session, flash, jsonify, g
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'ecoc-secure-prototype-key-change-in-production'
DATABASE = os.path.join(app.root_path, 'database', 'ecoc.db')

os.makedirs(os.path.join(app.root_path, 'database'), exist_ok=True)

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_name TEXT NOT NULL,
                office TEXT NOT NULL,
                group_code TEXT UNIQUE NOT NULL,
                administrator_id INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                personnel_id TEXT UNIQUE NOT NULL,
                position TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT CHECK(role IN ('ADMIN', 'MEMBER')) NOT NULL,
                status TEXT CHECK(status IN ('PENDING', 'APPROVED', 'REJECTED', 'SUSPENDED')) NOT NULL,
                group_id INTEGER,
                verification_reference TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (group_id) REFERENCES groups (id)
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id TEXT UNIQUE NOT NULL,
                case_number TEXT NOT NULL,
                evidence_type TEXT NOT NULL,
                description TEXT NOT NULL,
                location_found TEXT NOT NULL,
                date_collected TEXT NOT NULL,
                packaging_type TEXT NOT NULL,
                registered_by INTEGER NOT NULL,
                current_custodian INTEGER NOT NULL,
                group_id INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'IN_CUSTODY',
                qr_identifier TEXT UNIQUE NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (registered_by) REFERENCES users (id),
                FOREIGN KEY (current_custodian) REFERENCES users (id),
                FOREIGN KEY (group_id) REFERENCES groups (id)
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS coc_transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                released_by INTEGER NOT NULL,
                received_by INTEGER NOT NULL,
                purpose TEXT NOT NULL,
                location TEXT NOT NULL,
                notes TEXT,
                transaction_id TEXT UNIQUE NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (evidence_id) REFERENCES evidence (id),
                FOREIGN KEY (released_by) REFERENCES users (id),
                FOREIGN KEY (received_by) REFERENCES users (id)
            )
        ''')
        db.commit()

def login_required(role=None):
    def decorator(f):
        def wrapped(*args, **kwargs):
            if 'user_id' not in session:
                flash('Please log in to access this page.', 'warning')
                return redirect(url_for('login'))
            if role and session.get('role') != role:
                flash('Unauthorized access privileges.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        wrapped.__name__ = f.__name__
        return wrapped
    return decorator

@app.route('/')
def welcome():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('welcome.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    db = get_db()
    if request.method == 'POST':
        full_name = request.form['full_name']
        personnel_id = request.form['personnel_id']
        position = request.form['position']
        email = request.form['email']
        password = request.form['password']
        role = request.form['role']
        verification_ref = request.form.get('verification_reference', '')
        group_id = request.form.get('group_id', None)

        password_hash = generate_password_hash(password)

        cursor = db.cursor()
        cursor.execute("SELECT COUNT(*) as count FROM users WHERE role = 'ADMIN'")
        admin_count = cursor.fetchone()['count']
        
        status = 'PENDING'
        if role == 'ADMIN' and admin_count == 0:
            status = 'APPROVED'

        try:
            cursor.execute('''
                INSERT INTO users (full_name, personnel_id, position, email, password_hash, role, status, group_id, verification_reference)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (full_name, personnel_id, position, email, password_hash, role, status, group_id, verification_ref))
            db.commit()

            user_id = cursor.lastrowid

            if role == 'ADMIN' and admin_count == 0:
                session['user_id'] = user_id
                session['role'] = role
                session['full_name'] = full_name
                flash('First Administrator created and verified automatically! Please set up your group.', 'success')
                return redirect(url_for('group_setup'))
            elif role == 'ADMIN':
                flash('Administrator registration submitted. Pending verification.', 'info')
            else:
                flash('Member registration submitted. Pending administrator verification.', 'info')
            
            return redirect(url_for('login'))

        except sqlite3.IntegrityError:
            flash('Error: Personnel ID or Email already exists.', 'danger')

    cursor = db.cursor()
    cursor.execute("SELECT id, group_name, group_code FROM groups")
    groups = cursor.fetchall()
    return render_template('register.html', groups=groups)

@app.route('/group-setup', methods=['GET', 'POST'])
@login_required('ADMIN')
def group_setup():
    db = get_db()
    cursor = db.cursor()
    
    cursor.execute("SELECT * FROM groups WHERE administrator_id = ?", (session['user_id'],))
    existing_group = cursor.fetchone()
    if existing_group:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        group_name = request.form['group_name']
        office = request.form['office']
        group_code = 'ECOC-' + uuid.uuid4().hex[:6].upper()

        cursor.execute('''
            INSERT INTO groups (group_name, office, group_code, administrator_id)
            VALUES (?, ?, ?, ?)
        ''', (group_name, office, group_code, session['user_id']))
        group_id = cursor.lastrowid

        cursor.execute("UPDATE users SET group_id = ? WHERE id = ?", (group_id, session['user_id']))
        db.commit()
        session['group_id'] = group_id
        flash(f'Group created! Group Code: {group_code}', 'success')
        return redirect(url_for('dashboard'))

    return render_template('group_setup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        login_id = request.form['login_id']
        password = request.form['password']

        db = get_db()
        cursor = db.cursor()
        cursor.execute('''
            SELECT * FROM users WHERE email = ? OR personnel_id = ?
        ''', (login_id, login_id))
        user = cursor.fetchone()

        if user and check_password_hash(user['password_hash'], password):
            if user['status'] != 'APPROVED':
                flash(f'Account state is {user["status"]}. Access denied until approved.', 'warning')
                return redirect(url_for('login'))

            session['user_id'] = user['id']
            session['role'] = user['role']
            session['full_name'] = user['full_name']
            session['group_id'] = user['group_id']
            session['personnel_id'] = user['personnel_id']

            return redirect(url_for('dashboard'))

        flash('Invalid personnel credentials.', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required()
def dashboard():
    db = get_db()
    cursor = db.cursor()
    user_id = session['user_id']
    group_id = session['group_id']

    if session['role'] == 'ADMIN':
        cursor.execute("SELECT * FROM groups WHERE administrator_id = ?", (user_id,))
        group = cursor.fetchone()
        
        if not group:
            return redirect(url_for('group_setup'))

        cursor.execute("SELECT COUNT(*) as count FROM users WHERE group_id = ? AND status = 'APPROVED'", (group_id,))
        members_count = cursor.fetchone()['count']

        cursor.execute("SELECT COUNT(*) as count FROM users WHERE group_id = ? AND status = 'PENDING'", (group_id,))
        pending_count = cursor.fetchone()['count']

        cursor.execute("SELECT COUNT(*) as count FROM evidence WHERE group_id = ?", (group_id,))
        evidence_count = cursor.fetchone()['count']

        return render_template('admin_dashboard.html', group=group, members_count=members_count, 
                               pending_count=pending_count, evidence_count=evidence_count)
    else:
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        user_info = cursor.fetchone()
        cursor.execute("SELECT group_name FROM groups WHERE id = ?", (group_id,))
        group = cursor.fetchone()
        return render_template('member_dashboard.html', user=user_info, group=group)

@app.route('/members', methods=['GET', 'POST'])
@login_required('ADMIN')
def members():
    db = get_db()
    cursor = db.cursor()
    group_id = session['group_id']

    if request.method == 'POST':
        member_id = request.form['member_id']
        action = request.form['action']
        status = 'APPROVED' if action == 'APPROVE' else 'REJECTED'

        cursor.execute("UPDATE users SET status = ? WHERE id = ? AND group_id = ?", (status, member_id, group_id))
        db.commit()
        flash(f'User status updated to {status}.', 'success')

    cursor.execute("SELECT * FROM users WHERE group_id = ? ORDER BY status DESC, created_at DESC", (group_id,))
    all_members = cursor.fetchall()
    return render_template('members.html', members=all_members)

@app.route('/evidence', methods=['GET', 'POST'])
@login_required()
def evidence():
    db = get_db()
    cursor = db.cursor()
    group_id = session['group_id']

    if request.method == 'POST':
        evidence_id = request.form['evidence_id']
        case_number = request.form['case_number']
        evidence_type = request.form['evidence_type']
        description = request.form['description']
        location_found = request.form['location_found']
        date_collected = request.form['date_collected']
        packaging_type = request.form['packaging_type']

        qr_identifier = f"EVIDENCE-QR-{uuid.uuid4().hex[:10].upper()}"

        try:
            cursor.execute('''
                INSERT INTO evidence (evidence_id, case_number, evidence_type, description, location_found, 
                                      date_collected, packaging_type, registered_by, current_custodian, group_id, qr_identifier)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (evidence_id, case_number, evidence_type, description, location_found, 
                  date_collected, packaging_type, session['user_id'], session['user_id'], group_id, qr_identifier))
            
            db_id = cursor.lastrowid
            
            txn_id = f"TXN-{datetime.datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:5].upper()}"
            cursor.execute('''
                INSERT INTO coc_transactions (evidence_id, released_by, received_by, purpose, location, notes, transaction_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (db_id, session['user_id'], session['user_id'], 'Initial Collection & Registration', location_found, 'Evidence logged into e-COC system', txn_id))

            db.commit()
            flash('Evidence item registered into system successfully!', 'success')
        except sqlite3.IntegrityError:
            flash('Evidence ID already exists in the system database.', 'danger')

    cursor.execute('''
        SELECT e.*, u.full_name as custodian_name 
        FROM evidence e 
        JOIN users u ON e.current_custodian = u.id 
        WHERE e.group_id = ? 
        ORDER BY e.created_at DESC
    ''', (group_id,))
    evidence_list = cursor.fetchall()
    return render_template('evidence.html', evidence_list=evidence_list)

@app.route('/evidence/<int:id>')
@login_required()
def evidence_detail(id):
    db = get_db()
    cursor = db.cursor()
    cursor.execute('''
        SELECT e.*, u1.full_name as reg_by_name, u2.full_name as custodian_name 
        FROM evidence e
        JOIN users u1 ON e.registered_by = u1.id
        JOIN users u2 ON e.current_custodian = u2.id
        WHERE e.id = ? AND e.group_id = ?
    ''', (id, session['group_id']))
    item = cursor.fetchone()

    if not item:
        flash('Evidence record not found or access unauthorized.', 'danger')
        return redirect(url_for('evidence'))

    cursor.execute('''
        SELECT t.*, u1.full_name as rel_name, u1.position as rel_pos,
               u2.full_name as rec_name, u2.position as rec_pos
        FROM coc_transactions t
        JOIN users u1 ON t.released_by = u1.id
        JOIN users u2 ON t.received_by = u2.id
        WHERE t.evidence_id = ?
        ORDER BY t.timestamp DESC
    ''', (id,))
    history = cursor.fetchall()

    return render_template('evidence_detail.html', item=item, history=history)

@app.route('/transfer/<int:id>', methods=['GET', 'POST'])
@login_required()
def transfer(id):
    db = get_db()
    cursor = db.cursor()

    cursor.execute("SELECT * FROM evidence WHERE id = ? AND group_id = ?", (id, session['group_id']))
    item = cursor.fetchone()

    if not item:
        flash('Evidence not found or group access restricted.', 'danger')
        return redirect(url_for('evidence'))

    if item['current_custodian'] != session['user_id']:
        flash('Only the current custodian can initiate transfer.', 'danger')
        return redirect(url_for('evidence_detail', id=id))

    if request.method == 'POST':
        receiver_personnel_id = request.form['receiver_personnel_id']
        purpose = request.form['purpose']
        location = request.form['location']
        notes = request.form.get('notes', '')

        cursor.execute("SELECT * FROM users WHERE personnel_id = ? AND group_id = ? AND status = 'APPROVED'", 
                       (receiver_personnel_id, session['group_id']))
        receiver = cursor.fetchone()

        if not receiver:
            flash('Target receiver not found, unverified, or belongs to a different security group.', 'danger')
            return redirect(url_for('transfer', id=id))

        txn_id = f"TXN-{datetime.datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:5].upper()}"

        cursor.execute('''
            INSERT INTO coc_transactions (evidence_id, released_by, received_by, purpose, location, notes, transaction_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (id, session['user_id'], receiver['id'], purpose, location, notes, txn_id))

        cursor.execute("UPDATE evidence SET current_custodian = ? WHERE id = ?", (receiver['id'], id))
        db.commit()

        flash(f'Custody successfully transferred to {receiver["full_name"]}. Transaction ID: {txn_id}', 'success')
        return redirect(url_for('evidence_detail', id=id))

    cursor.execute("SELECT * FROM users WHERE group_id = ? AND status = 'APPROVED' AND id != ?", 
                   (session['group_id'], session['user_id']))
    group_members = cursor.fetchall()

    return render_template('transfer.html', item=item, group_members=group_members)

@app.route('/audit')
@login_required('ADMIN')
def audit():
    db = get_db()
    cursor = db.cursor()
    cursor.execute('''
        SELECT t.*, e.evidence_id as ev_code, e.evidence_type,
               u1.full_name as released_by_name, u2.full_name as received_by_name
        FROM coc_transactions t
        JOIN evidence e ON t.evidence_id = e.id
        JOIN users u1 ON t.released_by = u1.id
        JOIN users u2 ON t.received_by = u2.id
        WHERE e.group_id = ?
        ORDER BY t.timestamp DESC
    ''', (session['group_id'],))
    logs = cursor.fetchall()
    return render_template('audit.html', logs=logs)

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=True)