# MAILTRACE
### Email Threat Detection & Digital Forensics Platform

MAILTRACE is a Python-based email security and digital forensics web application designed to investigate suspicious email messages and identify potential phishing indicators.

The platform analyzes `.eml` email files, examines email headers, extracts URLs and IP addresses, checks domain DNS records, calculates explainable risk scores, and generates downloadable PDF investigation reports.

## Features

- Upload and analyze `.eml` email files.
- Extract sender, recipient, subject, Reply-To, and email headers.
- Examine email authentication information present in headers.
- Identify suspicious keywords and phishing indicators.
- Detect Reply-To address mismatches.
- Extract URLs and analyze suspicious link patterns.
- Identify IP addresses from email headers.
- Classify IP addresses as public, private, or reserved.
- Perform geolocation lookups for eligible public IP addresses.
- Retrieve DNS intelligence, including A, MX, SPF, and DMARC records.
- Calculate explainable email risk scores.
- Classify investigations by risk level.
- Scan email attachments for potentially dangerous file types.
- Generate downloadable PDF forensic reports.
- Maintain investigation history using SQLite.
- Provide an investigation history dashboard.
- Display risk analytics through an analytics dashboard.
- Support user registration and login.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| HTML | Dashboard structure |
| CSS | Dashboard styling |
| JavaScript | Frontend functionality |
| SQLite | Database and investigation history |
| ReportLab | PDF report generation |
| dnspython | DNS record investigation |
| ipwho.is | Public IP geolocation |

## Project Structure

```text
MAILTRACE/
│
├── app.py
├── attachment_scanner.py
├── ip_intelligence.py
├── url_analyzer.py
├── requirements.txt
├── README.md
│
├── templates/
│   ├── index.html
│   ├── login.html
│   ├── signup.html
│   ├── history.html
│   └── analytics.html
│
├── samples/
│   ├── test_attachment.eml
│   ├── test_legitimate.eml
│   └── test_phishing.eml
│
├── uploads/
├── reports/
└── static/
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/keerthisree17/internship1_project.git
```

### 2. Navigate to the project directory

```bash
cd internship1_project
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Running the Application

Start the Flask application:

```bash
python app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

Register an account or log in to access the MAILTRACE dashboard.

## Working Methodology

1. **Email Upload:** The user uploads an email file in `.eml` format.
2. **Email Parsing:** The application extracts email content, sender details, and headers.
3. **Header Investigation:** Relevant header information, IP addresses, and authentication results are examined.
4. **URL Analysis:** Extracted URLs are checked for suspicious patterns.
5. **Attachment Analysis:** Attachments are examined for potentially dangerous file types and MIME mismatches.
6. **Domain Investigation:** DNS records are retrieved for domain intelligence.
7. **IP Investigation:** Eligible public IP addresses are submitted for geolocation lookup.
8. **Risk Assessment:** Explainable rules contribute to an overall email risk assessment.
9. **Report Generation:** A PDF investigation report is generated.
10. **History and Analytics:** Investigation records are stored and displayed in the dashboards.

## Important Notes

- MAILTRACE currently uses rule-based analysis. It does not use a trained machine learning model.
- IP geolocation provides approximate network information and does not establish the identity or physical location of an email sender.
- Email authentication information is examined from the supplied message headers and is not independently cryptographically verified.
- DNS record availability alone cannot establish whether a domain is malicious.
- Risk scores are indicators for investigation and should not be treated as definitive proof of phishing.
- Public IP geolocation and DNS investigation require an internet connection.

## Future Enhancements

- Integration with external threat intelligence databases.
- Advanced phishing detection using machine learning.
- Improved attachment inspection.
- Enhanced email authentication verification.
- Additional forensic visualization features.

## License

This project is developed for educational and internship purposes.
