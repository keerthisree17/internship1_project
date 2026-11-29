\# MAILTRACE

\### Email Threat Detection \& Digital Forensics Platform



MAILTRACE is a Python-based email security and digital forensics tool designed to analyze suspicious email messages and identify potential phishing indicators.



\## Features



\- Upload and analyze `.eml` email files.

\- Extract sender, recipient, subject and email headers.

\- Identify suspicious keywords and phishing indicators.

\- Detect Reply-To address mismatches.

\- Extract URLs and identify suspicious links.

\- Extract IP addresses from email headers.

\- Identify private, public and reserved IP addresses.

\- Perform IP geolocation for eligible public IPs.

\- Retrieve DNS intelligence including A, MX, SPF and DMARC records.

\- Calculate an explainable email risk score.

\- Classify emails by risk level.

\- Generate downloadable PDF investigation reports.

\- Maintain investigation history using SQLite.



\## Technologies Used



| Technology | Purpose |

|---|---|

| Python | Backend programming |

| Flask | Web application framework |

| HTML | Dashboard structure |

| CSS | Dashboard styling |

| JavaScript | Frontend functionality |

| SQLite | Investigation history |

| ReportLab | PDF report generation |

| dnspython | DNS record investigation |

| ipwho.is | Public IP geolocation |



\## Installation



1\. Install Python.

2\. Open the project directory.

3\. Create and activate a virtual environment.

4\. Install dependencies.



```bash

python -m pip install flask reportlab dnspython

