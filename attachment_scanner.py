import os
import mimetypes


DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".scr",
    ".js", ".jse", ".vbs", ".vbe", ".wsf",
    ".ps1", ".msi", ".hta", ".jar", ".dll",
    ".reg", ".lnk", ".iso", ".img"
}

MACRO_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".dotm",
    ".xltm", ".potm"
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz"
}


def scan_attachments(email_message):
    results = []

    for part in email_message.walk():

        if part.is_multipart():
            continue

        filename = part.get_filename()

        if not filename:
            continue

        filename = os.path.basename(filename)
        extension = os.path.splitext(filename)[1].lower()

        content_type = part.get_content_type()
        payload = part.get_payload(decode=True) or b""

        findings = []
        risk = "Low"

        if extension in DANGEROUS_EXTENSIONS:
            findings.append("Potentially dangerous file extension")
            risk = "High"

        elif extension in MACRO_EXTENSIONS:
            findings.append("Office document may contain macros")
            risk = "High"

        elif extension in ARCHIVE_EXTENSIONS:
            findings.append("Archive may contain compressed files")
            risk = "Medium"

        guessed_type, _ = mimetypes.guess_type(filename)

        if guessed_type and content_type != guessed_type:
            findings.append("MIME type differs from filename extension")

            if risk == "Low":
                risk = "Medium"

        if not payload:
            findings.append("Attachment is empty")

            if risk == "Low":
                risk = "Medium"

        results.append({
            "filename": filename,
            "extension": extension or "Unknown",
            "content_type": content_type,
            "size_bytes": len(payload),
            "risk": risk,
            "findings": findings,
            "status": "Suspicious" if risk != "Low" else "No obvious warning"
        })

    return results