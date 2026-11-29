from flask import (
    Flask, render_template, request, jsonify,
    send_file, redirect, url_for, session
)
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from urllib.parse import urlparse
from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from io import BytesIO
from datetime import datetime
import sqlite3
import os
import re
import ipaddress
import html
import dns.resolver

from ip_intelligence import investigate_ip
from attachment_scanner import scan_attachments
from url_analyzer import analyze_urls


# =====================================================
# APPLICATION CONFIGURATION
# =====================================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "MAILTRACE_SECRET_KEY",
    "MAILTRACE-DEVELOPMENT-SECRET-CHANGE-BEFORE-DEPLOYMENT"
)

# Browser-session cookie, not a 24-hour persistent cookie.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,
    SESSION_PERMANENT=False,
    MAX_CONTENT_LENGTH=5 * 1024 * 1024
)

os.makedirs("uploads", exist_ok=True)
os.makedirs("reports", exist_ok=True)

DATABASE = "mailtrace.db"

SUSPICIOUS_WORDS = [
    "urgent", "verify your account", "account suspended",
    "password expired", "click here", "limited time",
    "bank details", "confirm your identity", "won a prize",
    "immediate action", "reset your password", "account blocked"
]


# =====================================================
# DATABASE
# =====================================================

def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():

    connection = get_db()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT,
            sender TEXT,
            subject TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            scan_date TEXT,
            warnings TEXT
        )
    """)

    columns = [
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(investigations)"
        ).fetchall()
    ]

    if "user_id" not in columns:
        connection.execute("""
            ALTER TABLE investigations
            ADD COLUMN user_id INTEGER
        """)

    connection.commit()
    connection.close()


initialize_database()


# =====================================================
# AUTHENTICATION
# =====================================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:

            if request.path.startswith("/api/"):
                return jsonify({
                    "error": "Please sign in to continue."
                }), 401

            return redirect(url_for("login_page"))

        return function(*args, **kwargs)

    return wrapper


@app.route("/")
def index():

    if "user_id" in session:
        return redirect(url_for("home"))

    return redirect(url_for("login_page"))


@app.route("/login")
def login_page():

    if "user_id" in session:
        return redirect(url_for("home"))

    return render_template("login.html")


@app.route("/signup")
def signup_page():

    if "user_id" in session:
        return redirect(url_for("home"))

    return render_template("signup.html")


@app.route("/api/signup", methods=["POST"])
def signup():

    data = request.get_json(silent=True) or {}

    name = str(data.get("name", "")).strip()
    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not name or not email or not password:
        return jsonify({
            "error": "All fields are required."
        }), 400

    if len(name) > 80:
        return jsonify({
            "error": "Name must be 80 characters or fewer."
        }), 400

    if len(email) > 254 or not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+", email
    ):
        return jsonify({
            "error": "Enter a valid email address."
        }), 400

    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        return jsonify({
            "error": "Password must contain 8 to 128 characters."
        }), 400

    password_hash = generate_password_hash(password)

    connection = get_db()

    try:

        cursor = connection.execute("""
            INSERT INTO users
            (name, email, password, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            name,
            email,
            password_hash,
            datetime.now().strftime("%d-%m-%Y %I:%M %p")
        ))

        connection.commit()

        session.clear()
        session.permanent = False

        session["user_id"] = cursor.lastrowid
        session["user_name"] = name
        session["user_email"] = email

        return jsonify({
            "success": True,
            "message": "Account created successfully."
        }), 201

    except sqlite3.IntegrityError:

        return jsonify({
            "error": "An account with this email already exists."
        }), 409

    finally:
        connection.close()


@app.route("/api/login", methods=["POST"])
def login():

    data = request.get_json(silent=True) or {}

    email = str(data.get("email", "")).strip().lower()
    password = data.get("password", "")

    if not email or not isinstance(password, str) or not password:
        return jsonify({
            "error": "Email and password are required."
        }), 400

    connection = get_db()

    try:

        user = connection.execute("""
            SELECT * FROM users
            WHERE email = ?
        """, (email,)).fetchone()

    finally:
        connection.close()

    if user is None or not check_password_hash(
        user["password"], password
    ):
        return jsonify({
            "error": "Invalid email or password."
        }), 401

    session.clear()
    session.permanent = False

    session["user_id"] = user["id"]
    session["user_name"] = user["name"]
    session["user_email"] = user["email"]

    return jsonify({
        "success": True,
        "message": "Login successful."
    })


@app.route("/logout", methods=["POST", "GET"])
def logout():

    session.clear()

    response = redirect(url_for("login_page"))

    response.delete_cookie(
        app.config.get("SESSION_COOKIE_NAME", "session"),
        path=app.config.get("SESSION_COOKIE_PATH", "/"),
        domain=app.config.get("SESSION_COOKIE_DOMAIN")
    )

    return response


@app.route("/api/me")
@login_required
def current_user():

    return jsonify({
        "success": True,
        "user": {
            "name": session.get("user_name"),
            "email": session.get("user_email")
        }
    })


# =====================================================
# EMAIL ANALYSIS
# =====================================================

def extract_email_body(message):

    body = ""

    if message.is_multipart():

        for part in message.walk():

            if part.get_content_type() == "text/plain":

                if part.get_filename():
                    continue

                try:
                    body += part.get_content()
                except Exception:
                    pass

    else:

        try:
            body = message.get_content()
        except Exception:
            pass

    return str(body)


def extract_urls(text):

    pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(pattern, text, re.IGNORECASE)

    return list(dict.fromkeys(
        url.rstrip(".,;:!?)\"]}") for url in urls
    ))


def extract_ips(text):

    candidates = re.findall(
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
        text
    )

    valid_ips = []

    for candidate in candidates:

        try:
            ipaddress.ip_address(candidate)

            if candidate not in valid_ips:
                valid_ips.append(candidate)

        except ValueError:
            pass

    return valid_ips


def get_risk_level(score):

    if score >= 60:
        return "High Risk"

    elif score >= 30:
        return "Medium Risk"

    return "Low Risk"


def analyze_email(message, body):

    warnings = []
    score = 0

    sender = parseaddr(message.get("From", ""))[1]
    reply_to = parseaddr(message.get("Reply-To", ""))[1]

    if sender and reply_to:

        if sender.split("@")[-1].lower() != reply_to.split("@")[-1].lower():

            score += 25

            warnings.append(
                "Reply-To domain differs from sender domain."
            )

    body_lower = body.lower()

    for word in SUSPICIOUS_WORDS:

        if word in body_lower:

            score += 8

            warnings.append(
                f"Suspicious wording detected: '{word}'."
            )

    urls = extract_urls(body)

    if urls:

        score += min(len(urls) * 10, 20)

        warnings.append(
            f"{len(urls)} URL(s) found in the email body."
        )

    for url in urls:

        parsed = urlparse(url)

        if parsed.scheme == "http":

            score += 10

            warnings.append(
                "An unencrypted HTTP link was found."
            )

        if parsed.hostname:

            try:
                ipaddress.ip_address(parsed.hostname)

                score += 20

                warnings.append(
                    "A URL uses an IP address instead of a domain name."
                )

            except ValueError:
                pass

    score = min(score, 100)

    if not warnings:
        warnings.append(
            "No basic phishing indicators were detected."
        )

    return {
        "risk_score": score,
        "risk_level": get_risk_level(score),
        "warnings": warnings,
        "urls": urls
    }


# =====================================================
# EXTENDED SECURITY ANALYSIS
# =====================================================

def combine_security_analysis(
    analysis,
    attachment_results,
    url_results
):

    warnings = list(analysis["warnings"])
    additional_score = 0

    highest_url_score = 0

    for result in url_results:

        highest_url_score = max(
            highest_url_score,
            result.get("risk_score", 0)
        )

        for finding in result.get("findings", []):

            warning = (
                f"URL finding ({result['domain']}): {finding}"
            )

            if warning not in warnings:
                warnings.append(warning)

    additional_score += min(highest_url_score // 2, 25)

    high_attachments = sum(
        1 for item in attachment_results
        if item["risk"] == "High"
    )

    medium_attachments = sum(
        1 for item in attachment_results
        if item["risk"] == "Medium"
    )

    additional_score += min(high_attachments * 25, 30)
    additional_score += min(medium_attachments * 10, 20)

    for attachment in attachment_results:

        for finding in attachment["findings"]:

            warning = (
                f"Attachment ({attachment['filename']}): {finding}"
            )

            if warning not in warnings:
                warnings.append(warning)

    final_score = min(
        analysis["risk_score"] + additional_score,
        100
    )

    if high_attachments > 0:
        final_score = max(final_score, 60)

    elif medium_attachments > 0:
        final_score = max(final_score, 30)

    final_score = min(final_score, 100)

    return {
        "risk_score": final_score,
        "risk_level": get_risk_level(final_score),
        "warnings": list(dict.fromkeys(warnings)),
        "urls": analysis["urls"]
    }


# =====================================================
# DOMAIN INTELLIGENCE
# =====================================================

def extract_domains(sender, urls):

    domains = set()

    if sender and "@" in sender:
        domains.add(sender.split("@")[-1].lower())

    for url in urls:

        hostname = urlparse(url).hostname

        if hostname:

            try:
                ipaddress.ip_address(hostname)

            except ValueError:
                domains.add(hostname.lower())

    return sorted(domains)


def get_domain_intelligence(domains):

    results = []

    resolver = dns.resolver.Resolver()
    resolver.timeout = 2
    resolver.lifetime = 3

    for domain in domains:

        info = {
            "domain": domain,
            "a_records": [],
            "mx_records": [],
            "spf_records": [],
            "dmarc_records": []
        }

        for record_type, name, key in [
            ("A", domain, "a_records"),
            ("MX", domain, "mx_records"),
            ("TXT", domain, "spf_records")
        ]:

            try:
                answers = resolver.resolve(name, record_type)

                for answer in answers:

                    value = str(answer).strip('"')

                    if (
                        record_type != "TXT"
                        or value.lower().startswith("v=spf1")
                    ):
                        info[key].append(value)

            except Exception:
                pass

        try:

            answers = resolver.resolve(
                "_dmarc." + domain,
                "TXT"
            )

            for answer in answers:

                value = str(answer).strip('"')

                if value.lower().startswith("v=dmarc1"):
                    info["dmarc_records"].append(value)

        except Exception:
            pass

        results.append(info)

    return results


# =====================================================
# SAVE INVESTIGATION
# =====================================================

def save_investigation(filename, sender, subject, analysis):

    connection = get_db()

    try:

        cursor = connection.execute("""
            INSERT INTO investigations
            (
                filename, sender, subject,
                risk_score, risk_level,
                scan_date, warnings, user_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            filename,
            sender,
            subject,
            analysis["risk_score"],
            analysis["risk_level"],
            datetime.now().strftime("%d-%m-%Y %I:%M %p"),
            " | ".join(analysis["warnings"]),
            session["user_id"]
        ))

        scan_id = cursor.lastrowid

        connection.commit()

        return scan_id

    finally:
        connection.close()


# =====================================================
# MAIN DASHBOARD
# =====================================================

@app.route("/dashboard")
@login_required
def home():

    return render_template("index.html")


# =====================================================
# APPLICATION STATUS
# =====================================================

@app.route("/api/status")
@login_required
def status():

    return jsonify({
        "project": "MAILTRACE",
        "status": "Online",
        "features": [
            "User Authentication",
            "Email Analysis",
            "Attachment Scanner",
            "URL Analyzer",
            "IP Intelligence",
            "DNS Intelligence",
            "PDF Reports",
            "Investigation History",
            "Risk Analytics"
        ]
    })


# =====================================================
# EMAIL UPLOAD AND ANALYSIS
# =====================================================

@app.route("/api/analyze", methods=["POST"])
@login_required
def analyze():

    if "email" not in request.files:
        return jsonify({
            "error": "No email file uploaded."
        }), 400

    file = request.files["email"]

    if not file.filename:
        return jsonify({
            "error": "Select an email file."
        }), 400

    if not file.filename.lower().endswith(".eml"):
        return jsonify({
            "error": "Only .eml files are supported."
        }), 400

    try:

        filename = secure_filename(file.filename)

        message = BytesParser(
            policy=policy.default
        ).parsebytes(file.read())

        body = extract_email_body(message)

        sender = parseaddr(
            message.get("From", "")
        )[1]

        receiver = parseaddr(
            message.get("To", "")
        )[1]

        reply_to = parseaddr(
            message.get("Reply-To", "")
        )[1]

        headers = {
            "From": message.get("From", "Not available"),
            "To": message.get("To", "Not available"),
            "Subject": message.get("Subject", "No subject"),
            "Date": message.get("Date", "Not available"),
            "Reply-To": message.get("Reply-To", "Not available"),
            "Return-Path": message.get("Return-Path", "Not available"),
            "Message-ID": message.get("Message-ID", "Not available")
        }

        analysis = analyze_email(message, body)

        attachment_results = scan_attachments(message)
        url_results = analyze_urls(body)

        analysis = combine_security_analysis(
            analysis,
            attachment_results,
            url_results
        )

        header_text = "\n".join(
            f"{key}: {value}"
            for key, value in message.items()
        )

        ip_details = []

        for ip_text in extract_ips(header_text):

            ip = ipaddress.ip_address(ip_text)

            ip_details.append({
                "address": ip_text,
                "type": (
                    "Public" if ip.is_global
                    else "Private or Reserved"
                )
            })

        ip_geolocation = [
            investigate_ip(ip["address"])
            for ip in ip_details
        ]

        domains = extract_domains(
            sender,
            analysis["urls"]
        )

        domain_intelligence = get_domain_intelligence(domains)

        received_headers = [
            str(x)
            for x in message.get_all("Received", [])
        ]

        authentication_results = [
            str(x)
            for x in message.get_all("Authentication-Results", [])
        ]

        scan_id = save_investigation(
            filename,
            sender,
            str(headers["Subject"]),
            analysis
        )

        return jsonify({

            "success": True,
            "scan_id": scan_id,
            "filename": filename,

            "email_details": {
                "sender": sender or "Not available",
                "receiver": receiver or "Not available",
                "reply_to": reply_to or "Not available",
                "subject": str(headers["Subject"]),
                "date": str(headers["Date"]),
                "message_id": str(headers["Message-ID"])
            },

            "headers": headers,
            "body": body[:5000],

            "received_headers": received_headers,
            "authentication_results": authentication_results,

            "ip_addresses": ip_details,
            "ip_geolocation": ip_geolocation,
            "domain_intelligence": domain_intelligence,

            "analysis": analysis,
            "attachment_analysis": attachment_results,
            "url_analysis": url_results,

            "note": (
                "Preliminary rule-based findings. "
                "Attachment extension checks do not prove malware. "
                "URLs are analyzed without visiting them. "
                "IP geolocation estimates network location, "
                "not the identity of the sender."
            )
        })

    except Exception:

        app.logger.exception("Email analysis failed")

        return jsonify({
            "error": "Email analysis failed. Check the server log."
        }), 500


# =====================================================
# RISK ANALYTICS
# =====================================================

@app.route("/analytics")
@login_required
def analytics():

    return render_template("analytics.html")


@app.route("/api/analytics")
@login_required
def analytics_data():

    connection = get_db()

    try:

        rows = connection.execute("""
            SELECT risk_score, risk_level, scan_date, warnings
            FROM investigations
            WHERE user_id = ?
            ORDER BY id DESC
        """, (session["user_id"],)).fetchall()

    finally:
        connection.close()

    records = [dict(row) for row in rows]

    total = len(records)

    high = sum(
        1 for x in records
        if x["risk_level"] == "High Risk"
    )

    medium = sum(
        1 for x in records
        if x["risk_level"] == "Medium Risk"
    )

    low = sum(
        1 for x in records
        if x["risk_level"] == "Low Risk"
    )

    average = round(
        sum(x["risk_score"] or 0 for x in records) / total, 2
    ) if total else 0

    return jsonify({
        "total": total,
        "high": high,
        "medium": medium,
        "low": low,
        "average_risk": average,
        "records": records
    })


# =====================================================
# INVESTIGATION HISTORY PAGE
# =====================================================

@app.route("/history")
@login_required
def history_page():

    return render_template("history.html")


# =====================================================
# INVESTIGATION HISTORY API
# =====================================================

@app.route("/api/history", methods=["GET"])
@login_required
def history():

    connection = get_db()

    try:

        rows = connection.execute("""
            SELECT *
            FROM investigations
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 50
        """, (session["user_id"],)).fetchall()

    finally:
        connection.close()

    return jsonify({
        "success": True,
        "history": [dict(row) for row in rows]
    })


@app.route("/api/history/<int:scan_id>", methods=["GET"])
@login_required
def history_details(scan_id):

    connection = get_db()

    try:

        row = connection.execute("""
            SELECT *
            FROM investigations
            WHERE id = ? AND user_id = ?
        """, (
            scan_id,
            session["user_id"]
        )).fetchone()

    finally:
        connection.close()

    if row is None:
        return jsonify({
            "error": "Investigation not found."
        }), 404

    return jsonify({
        "success": True,
        "investigation": dict(row)
    })


# =====================================================
# PDF FORENSIC REPORT
# =====================================================

@app.route("/api/report", methods=["POST"])
@login_required
def generate_report():

    data = request.get_json(silent=True) or {}

    if not data.get("email_details") or not data.get("analysis"):
        return jsonify({
            "error": "No investigation results provided."
        }), 400

    buffer = BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4
    )

    styles = getSampleStyleSheet()
    story = []

    def heading(title):

        story.append(
            Paragraph(
                html.escape(str(title)),
                styles["Heading2"]
            )
        )

        story.append(Spacer(1, 10))

    def item(label, value):

        story.append(
            Paragraph(
                f"<b>{html.escape(str(label))}:</b> "
                f"{html.escape(str(value))}",
                styles["BodyText"]
            )
        )

        story.append(Spacer(1, 7))

    story.append(
        Paragraph("MAILTRACE", styles["Title"])
    )

    story.append(
        Paragraph(
            "Email Threat Investigation Report",
            styles["Heading2"]
        )
    )

    story.append(Spacer(1, 20))

    heading("1. Email Information")

    for key, value in data["email_details"].items():
        item(key, value)

    heading("2. Risk Assessment")

    table = Table([
        [
            "Risk Score",
            str(data["analysis"].get("risk_score", 0)) + "/100"
        ],
        [
            "Risk Level",
            data["analysis"].get("risk_level", "Unknown")
        ]
    ])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#EAF2F8")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 10)
    ]))

    story.append(table)
    story.append(Spacer(1, 15))

    heading("3. Threat Indicators")

    for warning in data["analysis"].get("warnings", []):
        item("Finding", warning)

    heading("4. URL Security Analysis")

    url_results = data.get("url_analysis", [])

    if not url_results:
        item("URLs", "No URLs found")

    for result in url_results:

        item("URL", result.get("url", "Unknown"))
        item("Domain", result.get("domain", "Unknown"))
        item("Risk Score", result.get("risk_score", 0))
        item("Risk Level", result.get("risk", "Unknown"))

        for finding in result.get("findings", []):
            item("Finding", finding)

        story.append(Spacer(1, 8))

    heading("5. Attachment Security Analysis")

    attachments = data.get("attachment_analysis", [])

    if not attachments:
        item("Attachments", "No attachments found")

    for attachment in attachments:

        item("Filename", attachment.get("filename", "Unknown"))
        item("Extension", attachment.get("extension", "Unknown"))
        item("MIME Type", attachment.get("content_type", "Unknown"))

        item(
            "Size",
            f'{attachment.get("size_bytes", 0)} bytes'
        )

        item("Risk", attachment.get("risk", "Unknown"))

        for finding in attachment.get("findings", []):
            item("Finding", finding)

        story.append(Spacer(1, 8))

    heading("6. IP Geolocation Intelligence")

    for location in data.get("ip_geolocation", []):

        item("IP Address", location.get("ip", "Unknown"))
        item("Status", location.get("status", "Unknown"))
        item("Country", location.get("country", "Unknown"))
        item("City", location.get("city", "Unknown"))
        item("ISP", location.get("isp", "Unknown"))

        item(
            "Coordinates",
            f'{location.get("latitude")}, '
            f'{location.get("longitude")}'
        )

    heading("7. Domain Intelligence")

    for domain in data.get("domain_intelligence", []):

        item("Domain", domain["domain"])

        item(
            "A Records",
            ", ".join(domain["a_records"]) or "Not found"
        )

        item(
            "MX Records",
            ", ".join(domain["mx_records"]) or "Not found"
        )

        item(
            "SPF Records",
            ", ".join(domain["spf_records"]) or "Not found"
        )

        item(
            "DMARC Records",
            ", ".join(domain["dmarc_records"]) or "Not found"
        )

    heading("8. Email Authentication")

    for result in (
        data.get("authentication_results", [])
        or ["Not available"]
    ):
        item("Authentication", result)

    heading("9. Conclusion")

    item(
        "Assessment",
        data["analysis"].get("risk_level", "Unknown")
    )

    item("Disclaimer", data.get("note", ""))

    doc.build(story)

    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="MAILTRACE_Forensic_Report.pdf"
    )


# =====================================================
# ERROR HANDLING
# =====================================================

@app.errorhandler(413)
def file_too_large(error):

    return jsonify({
        "error": "Maximum file size is 5 MB."
    }), 413


# =====================================================
# RUN APPLICATION
# =====================================================

if __name__ == "__main__":

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )