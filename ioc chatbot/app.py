"""
app.py - Flask backend for Incident Manager ChatBot

Features:
- SQLite via SQLAlchemy
- Session-based auth with password hashing
- Endpoints: /api/login, /api/whoami, /api/logout, /api/history (GET/POST/DELETE), /api/action
- ServiceNow integration stubs via env vars (SERVICE_NOW_INSTANCE, SERVICE_NOW_USER, SERVICE_NOW_PASS)
- DB auto-init with default admin user: admin / Password123!
Run:
    python app.py
"""

import os
import json
import random
from datetime import datetime
from flask import Flask, request, jsonify, session, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import requests

# -----------------------
# CONFIG
# -----------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.environ.get('INCIDENT_DB_PATH', os.path.join(BASE_DIR, 'database', 'chatbot.db'))
SERVICE_NOW_INSTANCE = os.environ.get('SERVICE_NOW_INSTANCE')  # e.g. 'yourinstance.service-now.com'
SERVICE_NOW_USER = os.environ.get('SERVICE_NOW_USER')
SERVICE_NOW_PASS = os.environ.get('SERVICE_NOW_PASS')
SECRET_KEY = os.environ.get('FLASK_SECRET_KEY', 'dev-secret-key-change-me')

# Ensure database directory exists
db_dir = os.path.dirname(DB_PATH)
if db_dir and not os.path.exists(db_dir):
    os.makedirs(db_dir, exist_ok=True)

app = Flask(__name__, static_folder='static', static_url_path='/static', template_folder='templates')
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DB_PATH}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SECRET_KEY'] = SECRET_KEY

db = SQLAlchemy(app)

# -----------------------
# MODELS
# -----------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(40), nullable=True)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {'id': self.id, 'username': self.username, 'role': self.role}


class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    sender = db.Column(db.String(10), nullable=False)  # 'bot' or 'user'
    message = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            'id': self.id,
            'sender': self.sender,
            'message': self.message,
            'created_at': self.created_at.isoformat()
        }

# -----------------------
# DB init / helpers
# -----------------------
with app.app_context():
    db.create_all()
    # Create default admin user if not exists
    if not User.query.filter_by(username='admin').first():
        pw = 'Password123!'
        u = User(username='admin', password_hash=generate_password_hash(pw), role='manager')
        db.session.add(u)
        db.session.commit()
        print(f"Created default admin user -> username: 'admin' password: '{pw}' (change immediately)")

def get_current_user():
    uid = session.get('user_id')
    if not uid:
        return None
    return User.query.get(uid)

# -----------------------
# Static file serving / homepage
# -----------------------
@app.route('/')
def index():
    index_path = os.path.join(app.template_folder or 'templates', 'main.html')
    # If logged in, serve main.html else send login page
    if os.path.exists(index_path):
        return send_from_directory(app.template_folder, 'main.html')
    return jsonify({'ok': True, 'msg': 'Place frontend at templates/main.html or static/main.html.'})

# Also expose login page route (frontend uses '/login' implicit)
@app.route('/login')
def login_route():
    return send_from_directory(app.template_folder, 'login.html')

# -----------------------
# AUTH / WHOAMI
# -----------------------
@app.route('/api/login', methods=['POST'])
def api_login():
    data = request.get_json() or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')
    if not username or not password:
        return jsonify({'ok': False, 'error': 'username and password required'}), 400
    user = User.query.filter_by(username=username).first()
    if not user or not user.check_password(password):
        return jsonify({'ok': False, 'error': 'invalid credentials'}), 401
    session['user_id'] = user.id
    session['username'] = user.username
    session.permanent = True
    return jsonify({'ok': True, 'username': user.username, 'role': user.role})


@app.route('/api/whoami', methods=['GET'])
def api_whoami():
    user = get_current_user()
    if not user:
        return jsonify({'ok': False, 'error': 'not authenticated'}), 401
    return jsonify({'ok': True, 'username': user.username, 'role': user.role})


@app.route('/api/logout', methods=['POST'])
def api_logout():
    session_keys = ['user_id', 'username']
    for k in session_keys:
        session.pop(k, None)
    return jsonify({'ok': True})

# -----------------------
# CHAT HISTORY
# -----------------------
@app.route('/api/history', methods=['GET'])
def api_history_get():
    user = get_current_user()
    if not user:
        return jsonify({'ok': False, 'error': 'not authenticated'}), 401
    msgs = Message.query.filter_by(user_id=user.id).order_by(Message.id).all()
    return jsonify({'ok': True, 'history': [m.to_dict() for m in msgs]})


@app.route('/api/history', methods=['POST'])
def api_history_post():
    user = get_current_user()
    if not user:
        return jsonify({'ok': False, 'error': 'not authenticated'}), 401
    data = request.get_json() or {}
    sender = data.get('sender')
    message = data.get('message')
    if sender not in ('bot', 'user') or not message:
        return jsonify({'ok': False, 'error': 'invalid payload'}), 400
    m = Message(user_id=user.id, sender=sender, message=message)
    db.session.add(m)
    db.session.commit()
    return jsonify({'ok': True, 'id': m.id})


@app.route('/api/history', methods=['DELETE'])
def api_history_delete():
    user = get_current_user()
    if not user:
        return jsonify({'ok': False, 'error': 'not authenticated'}), 401
    deleted = Message.query.filter_by(user_id=user.id).delete()
    db.session.commit()
    return jsonify({'ok': True, 'deleted': deleted})

# -----------------------
# ACTIONS endpoint
# -----------------------
@app.route('/api/action', methods=['POST'])
def api_action():
    user = get_current_user()
    if not user:
        return jsonify({'ok': False, 'error': 'not authenticated'}), 401
    data = request.get_json() or {}
    action = data.get('action')
    payload = data.get('payload') or {}

    responses = []

    try:
        if action == 'start_eGCR':
            incident = payload.get('incident') or payload.get('incident_no') or 'UNKNOWN'
            egcr = generate_egcr_number()
            if SERVICE_NOW_INSTANCE and SERVICE_NOW_USER and SERVICE_NOW_PASS:
                try:
                    sn_response = create_servicenow_change(incident, egcr, user.username)
                    responses.append({'message': f'eGCR created: <strong>{egcr}</strong>. ServiceNow: {sn_response}', 'is_html': True})
                except Exception as e:
                    responses.append({'message': f'eGCR created: <strong>{egcr}</strong>. (ServiceNow creation failed: {str(e)})', 'is_html': True})
            else:
                responses.append({'message': f'eGCR created: <strong>{egcr}</strong>', 'is_html': True})

        elif action == 'quick_paging':
            incident = payload.get('incident') or 'UNKNOWN'
            group = payload.get('group') or '(none)'
            netpin = payload.get('netpin') or '(none)'
            individual = payload.get('individual') or '(none)'
            responses.append({'message': f'Paging scheduled for incident <strong>{incident}</strong>. Group: {group}, Netpin: {netpin}, Individual: {individual}', 'is_html': True})

        elif action == 'review_ticket':
            incident = payload.get('incident') or 'UNKNOWN'
            if SERVICE_NOW_INSTANCE and SERVICE_NOW_USER and SERVICE_NOW_PASS:
                try:
                    ticket = lookup_servicenow_ticket(incident)
                    responses.append({'message': f'Ticket details for <strong>{incident}</strong>: {ticket}', 'is_html': True})
                except Exception as e:
                    responses.append({'message': f'Error fetching ticket: {str(e)}'})
            else:
                incident_link = f'https://mysupportdesk.service-now.com/nav_to.do?uri=incident.do?sysparm_query=number={incident}'
                responses.append({'message': f' {incident} <a href="{incident_link}" target="_blank">View in ServiceNow</a>', 'is_html': True})

        elif action in ('prioritization', 'prioritisation'):
            incident = payload.get('incident') or 'UNKNOWN'
            try:
                impact = int(payload.get('impact') or 3)
                urgency = int(payload.get('urgency') or 3)
            except Exception:
                impact = 3
                urgency = 3
            priority = calculate_priority(impact, urgency)
            responses.append({'message': f'Incident <strong>{incident}</strong> prioritized as <strong>{priority}</strong>.', 'is_html': True})

        elif action == 'message':
            text = payload.get('text') or payload.get('user_text') or ''
            # Echo or integrate with NLP service here
            responses.append({'message': f'You said: {text}', 'is_html': False})

        else:
            responses.append({'message': 'Unknown action', 'is_html': False})

        # Save bot responses to history so frontend's restore works seamlessly
        for resp in responses:
            db.session.add(Message(user_id=user.id, sender='bot', message=resp['message']))
        db.session.commit()

        return jsonify({'ok': True, 'responses': responses})

    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

# -----------------------
# Utility functions
# -----------------------
def generate_egcr_number():
    return f'GCR{random.randint(10000, 99999)}'


def calculate_priority(impact, urgency):
    score = int(impact) + int(urgency)
    if score <= 2:
        return 'P1'
    elif score <= 3:
        return 'P2'
    elif score <= 4:
        return 'P3'
    else:
        return 'P4'


def create_servicenow_change(incident, egcr, requested_by):
    if not (SERVICE_NOW_INSTANCE and SERVICE_NOW_USER and SERVICE_NOW_PASS):
        raise RuntimeError('ServiceNow not configured')
    url = f'https://{SERVICE_NOW_INSTANCE}/api/now/table/change_request'
    auth = (SERVICE_NOW_USER, SERVICE_NOW_PASS)
    payload = {
        'short_description': f'Auto eGCR for incident {incident} ({egcr})',
        'description': f'Generated by Incident ChatBot. eGCR: {egcr}. Requested by {requested_by}',
        'u_egcr_id': egcr
    }
    headers = {'Content-Type': 'application/json', 'Accept': 'application/json'}
    r = requests.post(url, auth=auth, headers=headers, json=payload, timeout=10)
    r.raise_for_status()
    j = r.json()
    return f"created change sys_id={j.get('result', {}).get('sys_id', 'n/a')}"


def lookup_servicenow_ticket(ticket_number):
    if not (SERVICE_NOW_INSTANCE and SERVICE_NOW_USER and SERVICE_NOW_PASS):
        raise RuntimeError('ServiceNow not configured')
    url = f'https://{SERVICE_NOW_INSTANCE}/api/now/table/incident?sysparm_query=number={ticket_number}&sysparm_limit=1'
    r = requests.get(url, auth=(SERVICE_NOW_USER, SERVICE_NOW_PASS), timeout=10)
    r.raise_for_status()
    j = r.json()
    if not j.get('result'):
        return 'No ticket found'
    res = j['result'][0]
    return f"number={res.get('number')} state={res.get('state')} short_description={res.get('short_description')}"

# -----------------------
# Admin quick-create endpoint (use carefully)
# -----------------------
@app.route('/admin/create_user', methods=['POST'])
def admin_create_user():
    data = request.get_json() or {}
    username = data.get('username')
    password = data.get('password')
    role = data.get('role') or 'user'
    if not username or not password:
        return jsonify({'ok': False, 'error': 'username & password required'}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({'ok': False, 'error': 'user exists'}), 400
    u = User(username=username, password_hash=generate_password_hash(password), role=role)
    db.session.add(u)
    db.session.commit()
    return jsonify({'ok': True, 'user': u.to_dict()})

# -----------------------
# Run app
# -----------------------
if __name__ == '__main__':
    print('Starting Flask app...')
    app.run(debug=True)
