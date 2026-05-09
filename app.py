import mysql.connector
from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import dns.resolver
from datetime import datetime
import random

app = Flask(__name__)
CORS(app)

# --- 1. DATABASE CONNECTION (XAMPP) ---
def get_db_connection():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",      
        database="spoofhunter_db"
    )

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS history 
                      (id INT AUTO_INCREMENT PRIMARY KEY, 
                       domain VARCHAR(255), risk VARCHAR(50), 
                       leaked INT, time VARCHAR(50))''')
    conn.commit()
    cursor.close()
    conn.close()

init_db()

@app.route('/')
def home():
    return render_template('index.html')

# --- 3. SCAN API ---
@app.route('/api/scan', methods=['GET'])
def scan():
    domain = request.args.get('domain')
    if not domain:
        return jsonify({"error": "No domain provided"}), 400

    try:
        # DNS Resolution Check
        dns.resolver.resolve(domain, 'A')
        res = {"spf": "NOT FOUND", "dmarc": "NOT FOUND", "is_hackable": True}
        
        # SPF Check Logic
        try:
            txt_records = dns.resolver.resolve(domain, 'TXT')
            for r in txt_records:
                if "v=spf1" in str(r).lower():
                    res["spf"] = "FOUND (PROTECTED)" if "-all" in str(r) else "FOUND (WEAK)"
        except: pass

        # DMARC Check Logic
        try:
            dm_rec = dns.resolver.resolve(f"_dmarc.{domain}", 'TXT')
            dmarc_txt = str(dm_rec[0]).lower()
            if "p=reject" in dmarc_txt or "p=quarantine" in dmarc_txt:
                res["dmarc"] = "FOUND (ENFORCED)"
                res["is_hackable"] = False
            else:
                res["dmarc"] = f"FOUND ({dmarc_txt})" # Actual policy store karse
        except: pass
        
        # --- THREAT INTELLIGENCE MAPPING LOGIC ---
        if not res["is_hackable"]:
            threat_status = "SECURE"
            threat_actor = "None Detected"
            intel_msg = "Infrastructure is well-protected with enforced policies."
            leaked_display_val = 0
            auction_detail = "No Active Threats"
            timer = "N/A"
        else:
            threat_status = "CRITICAL"
            auction_detail = "Data Auction Active"
            timer = f"{random.randint(12, 72)} Hours Left"
            
            # Smart Group Mapping based on DNS results
            if res["spf"] == "NOT FOUND" and res["dmarc"] == "NOT FOUND":
                threat_actor = "BlackCat (ALPHV)"
                intel_msg = "Critical entry points found. Domain has no email security records."
            elif "p=none" in res["dmarc"].lower() or "p=none" in res["dmarc"].lower():
                threat_actor = "LockBit 3.0"
                intel_msg = "Weak DMARC policy detected. This is a primary entry point for Phishing-led Ransomware."
            else:
                threat_actor = "REvil"
                intel_msg = "Partial security detected, but domain remains vulnerable to advanced spoofing."
            
            leaked_display_val = 1 

        risk_status = threat_status
        time_now = datetime.now().strftime("%H:%M:%S")

        # Database Logging
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("INSERT INTO history (domain, risk, leaked, time) VALUES (%s, %s, %s, %s)",
                    (domain, risk_status, int(leaked_display_val), time_now))
        conn.commit()
        cur.close()
        conn.close()

        # Fake Domains Generator
        parts = domain.split('.')
        name = parts[0]
        tld = parts[1] if len(parts) > 1 else "com"
        fake_sites = [f"{name.replace('o', '0')}.{tld}", f"login-{name}.{tld}", f"{name}-secure.{tld}"]
        
        return jsonify({
            "spf": res["spf"],
            "dmarc": res["dmarc"],
            "threat_status": threat_status,
            "threat_actor": threat_actor,
            "intel_msg": intel_msg, # Aa JS mate important che
            "auction_detail": auction_detail,
            "timer": timer,
            "fake_sites": fake_sites,
            "is_hackable": res["is_hackable"]
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 404

@app.route('/api/history/<scan>', methods=['GET'])
def get_history():
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT domain, risk, leaked, time FROM history ORDER BY id DESC LIMIT 5")
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return jsonify(rows)
    except:
        return jsonify([])
    
if __name__ == '__main__':
    app.run(port=5000, debug=True)