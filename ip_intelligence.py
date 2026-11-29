import ipaddress
import json
import urllib.request
import urllib.error


def investigate_ip(ip_address):
    try:
        ip = ipaddress.ip_address(ip_address)

        if not ip.is_global:
            return {
                "ip": ip_address,
                "status": "Private or Reserved IP",
                "country": "Not applicable",
                "city": "Not applicable",
                "isp": "Not applicable",
                "latitude": None,
                "longitude": None
            }

        url = f"https://ipwho.is/{ip_address}"

        request = urllib.request.Request(
            url,
            headers={"User-Agent": "MAILTRACE/1.0"}
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            data = json.loads(response.read().decode())

        if not data.get("success"):
            return {
                "ip": ip_address,
                "status": "Geolocation unavailable",
                "country": "Unknown",
                "city": "Unknown",
                "isp": "Unknown",
                "latitude": None,
                "longitude": None
            }

        return {
            "ip": ip_address,
            "status": "Lookup successful",
            "country": data.get("country", "Unknown"),
            "city": data.get("city", "Unknown"),
            "isp": data.get("connection", {}).get("isp", "Unknown"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude")
        }

    except Exception:
        return {
            "ip": ip_address,
            "status": "Lookup failed",
            "country": "Unknown",
            "city": "Unknown",
            "isp": "Unknown",
            "latitude": None,
            "longitude": None
        }