from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from markupsafe import escape
import re
import os
import requests
import json
import time


app = Flask(__name__)
app.secret_key = os.urandom(24)  #Sessionsecret


# Database config
basedir = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'users.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)


# OWASP ZAP API config (use your actual API key)
ZAP_API_URL = 'http://localhost:8080'
ZAP_API_KEY = 'qojdr8r5k4scfabmr2g51771uf'


# Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)


    def set_password(self, password):
        self.password_hash = generate_password_hash(password)


    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    scan_id = db.Column(db.String(50), nullable=True) # ZAP internal ID
    status = db.Column(db.String(50), default='pending') # pending, running, completed, error
    result = db.Column(db.Text, nullable=True) # JSON report or error message
    timestamp = db.Column(db.DateTime, default=db.func.now())
    user = db.relationship('User', backref=db.backref('scans', lazy=True))


# Helper function to check auth
def is_authenticated():
    return 'user_id' in session


# Routes
@app.route('/')
def home():
    if not is_authenticated():
        return redirect(url_for('signin'))


    user = User.query.get(session['user_id'])
    
    return render_template('index.html',
                           username=user.username,
                           initial=user.username[0].upper() if user and user.username else 'U')


@app.route('/signin', methods=['GET', 'POST'])
def signin():
    # ... (signin logic)
    if request.method == 'POST':
        username_or_email = request.form.get('username')
        password = request.form.get('password')
        
        user = User.query.filter((User.username == username_or_email) | (User.email == username_or_email)).first()
        
        if user and user.check_password(password):
            session['user_id'] = user.id
            flash('Login successful!', 'success')
            return redirect(url_for('home'))
        else:
            flash('Invalid username/email or password', 'error')
            
    return render_template('signin.html')


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    # ... (signup logic)
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')


        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash('Username or Email already registered.', 'error')
            return render_template('signup.html')
        
        if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
            flash('Invalid email format.', 'error')
            return render_template('signup.html')
            
        new_user = User(username=username, email=email)
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()
        
        flash('Registration successful! Please sign in.', 'success')
        return redirect(url_for('signin'))


    return render_template('signup.html')



@app.route('/logout')
def logout():
    session.pop('user_id', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('signin'))


@app.route('/scan', methods=['POST'])
def scan():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401

    url = request.json.get('url')
    if not url:
        return jsonify({'error': 'URL is required'}), 400

    try:
        # Step 1: First run spider scan to populate site tree
        spider_endpoint = f'{ZAP_API_URL}/json/spider/action/scan/'
        spider_params = {
            'url': url,
            'apikey': ZAP_API_KEY
        }
        
        spider_response = requests.get(spider_endpoint, params=spider_params)
        spider_response.raise_for_status()
        spider_data = spider_response.json()
        spider_scan_id = spider_data.get('scan')
        
        if not spider_scan_id:
            return jsonify({'error': 'Failed to start spider scan'}), 500
        
        # Step 2: Wait for spider to complete (basic delay - improve with polling)
        time.sleep(5)
        
        # Step 3: Now run active scan
        ascan_endpoint = f'{ZAP_API_URL}/json/ascan/action/scan/'
        ascan_params = {
            'url': url,
            'apikey': ZAP_API_KEY
        }
        
        ascan_response = requests.get(ascan_endpoint, params=ascan_params)
        ascan_response.raise_for_status()
        
        zap_data = ascan_response.json()
        zap_scan_id = zap_data.get('scan')
        
        if zap_scan_id and zap_scan_id != '0':
            new_scan = Scan(
                user_id=session['user_id'],
                url=url,
                scan_id=zap_scan_id,
                status='running'
            )
            db.session.add(new_scan)
            db.session.commit()
            return jsonify({'scan_id': zap_scan_id, 'status': 'running'}), 200
        else:
            error_message = f"ZAP failed to start scan (ID: {zap_scan_id}). Check ZAP console."
            return jsonify({'error': error_message}), 500
            
    except requests.exceptions.HTTPError as http_err:
        # Handle HTTP errors properly
        error_response = None
        if hasattr(http_err, 'response') and http_err.response is not None:
            error_response = http_err.response
            error_details = error_response.text
            status_code = error_response.status_code
        else:
            error_details = str(http_err)
            status_code = "unknown"
        
        print(f"ZAP HTTP Error: {error_details}")
        return jsonify({'error': f"ZAP failed (HTTP {status_code}): Check URL or ZAP configuration."}), 500
    
    except requests.exceptions.ConnectionError:
        return jsonify({'error': 'Failed to connect to ZAP API. Ensure ZAP is running on localhost:8080.'}), 503
    
    except Exception as e:
        print(f"Unexpected error: {e}")
        return jsonify({'error': 'An unexpected error occurred'}), 500


@app.route('/scan_history')
def scan_history():
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    
    scans = Scan.query.filter_by(user_id=session['user_id']).order_by(Scan.timestamp.desc()).all()
    
    scan_list = [{
        'id': scan.id,
        'url': scan.url,
        'scan_id': scan.scan_id,
        'status': scan.status
    } for scan in scans]
    
    return jsonify(scan_list)


@app.route('/scan_report/<int:scan_id>')
def scan_report(scan_id):
    if not is_authenticated():
        return jsonify({'error': 'Unauthorized'}), 401
    scan = Scan.query.get(scan_id)
    if not scan:
        return jsonify({'error': 'Scan not found'}), 404
    # For demo: Assume scan.result holds JSON report string
    # Optionally parse or transform before sending
    return jsonify({
        'id': scan.id,
        'url': scan.url,
        'scan_id': scan.scan_id,
        'status': scan.status,
        'result': scan.result or 'No detailed report available',
        'timestamp': scan.timestamp.strftime('%Y-%m-%d %H:%M:%S')
    })
    
@app.route('/poll_scan_status') # <-- NEW ROUTE DEFINITION
def poll_scan_status():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    # In a real scenario, this would poll ZAP for status of active scans.
    # We will simulate the status update here for demonstration.
    
    running_scans = Scan.query.filter((Scan.status == 'running') | (Scan.status == 'pending')).all()
    updated_scans_data = []
    
    # Simple simulation logic for demo purposes:
    # We will randomly 'complete' a few scans each time this endpoint is called.
    
    for scan in running_scans:
        # Generate a stable random-like behavior based on scan ID for demo
        is_completed = (scan.id % 2 == 0 and len(running_scans) > 1) or (scan.id % 3 == 0 and len(running_scans) > 2)
        
        if is_completed:
            scan.status = 'completed'
            # Simulated ZAP JSON report content
            scan.result = json.dumps({
                "alerts": [
                    {"alert": "Missing Anti-CSRF Token", "riskdesc": "High (Medium)", "solution": "Implement token protection.", "instances": [{"uri": f"{scan.url}/admin"}, {"uri": f"{scan.url}/login"}]},
                    {"alert": "X-Content-Type-Options Header Missing", "riskdesc": "Low (Informational)", "solution": "Add header 'X-Content-Type-Options: nosniff'.", "instances": [{"uri": f"{scan.url}/index"}, {"uri": f"{scan.url}/css"}]}
                ],
                "summary": "Simulated ZAP Report - High risk items found."
            })
            db.session.add(scan)
            updated_scans_data.append({'id': scan.id, 'status': 'completed'})
            
    db.session.commit()
    
    return jsonify({
        'updated_scans': updated_scans_data,
        'total_running': len(running_scans) - len(updated_scans_data)
    })
    
@app.route('/overview_stats')
def overview_stats():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    total_scans = Scan.query.count()
    active_vulns = Scan.query.filter(Scan.status=='running').count()
    # Mock some resolved issues for display purposes
    resolved_issues = Scan.query.filter(Scan.status=='completed').count()
    return jsonify({
        'total_scans': total_scans,
        'active_vulnerabilities': active_vulns,
        'resolved_issues': resolved_issues
    })



if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)
