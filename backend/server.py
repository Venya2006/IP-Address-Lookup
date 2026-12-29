import ipaddress
import os
import socket
from flask import Flask, abort, jsonify, request

import feeds
import sources
import store
from verdict import decide

# Every online service we ask about an address (the names are defined in sources.py).
ALL_SOURCES = ["geo", "abuseipdb", "virustotal", "internetdb", "rdap", "dns"]

# The kinds of note the team can save about an address.
NOTE_MARKS = ("note", "safe", "malicious")

app = Flask(__name__)
# Refuse request bodies larger than 2 MB.
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


# Render sets RENDER_EXTERNAL_HOSTNAME by itself to this service's public host name.
ALLOWED_HOSTS = {"127.0.0.1", "localhost", os.getenv("RENDER_EXTERNAL_HOSTNAME")}

# The one website allowed to call this API from a browser. On Render, set FRONTEND_URL.
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:5173").rstrip("/")


@app.before_request
def allow_known_hosts_only():
    """Blocks requests sent under an unexpected host name (DNS tricks)."""
    host_name = request.host.rsplit(":", 1)[0]  # drop the port number
    if host_name not in ALLOWED_HOSTS:
        abort(403)


@app.after_request
def allow_frontend(response):
    """Lets the browser accept replies when the frontend is on a different address (CORS)."""
    if request.headers.get("Origin") == FRONTEND_URL:
        response.headers["Access-Control-Allow-Origin"] = FRONTEND_URL
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE"
        response.vary.add("Origin")
    return response


def read_json_body():
    """The JSON object sent by the caller, or an empty one if it is missing or invalid."""
    payload = request.get_json(silent=True)  # requires a JSON content type
    return payload if isinstance(payload, dict) else {}


def parse_ip(raw_value):
    """Returns the address in its standard form. Stops with error 400 if it is not an IP."""
    ip_text = str(raw_value or "").strip()
    # "%" adds a network card name to an IPv6 address, which we do not accept.
    if "%" in ip_text:
        abort(400)
    try:
        return str(ipaddress.ip_address(ip_text))
    except ValueError:
        abort(400)

def resolve_target(raw_value):
    """Accepts an IP or a domain name. Returns (ip, domain); domain is None for an IP."""
    text = str(raw_value or "").strip().rstrip(".").lower()
    try:
        ipaddress.ip_address(text)
        return parse_ip(text), None
    except ValueError:
        pass
    # A domain needs a dot and an ending that is not all digits.
    if "." not in text or text.rsplit(".", 1)[1].isdigit():
        abort(400)
    try:
        answers = socket.getaddrinfo(text, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        abort(400)
    # Public addresses only, so a domain cannot be used to probe the server's own network.
    addresses = [ipaddress.ip_address(answer[4][0]) for answer in answers]
    public = sorted((a for a in addresses if a.is_global), key=lambda a: a.version)  # IPv4 first
    if not public:
        abort(400)
    return str(public[0]), text

def describe_address(ip):
    """What kind of address this is. Worked out locally, nothing is sent anywhere."""
    address = ipaddress.ip_address(ip)
    return {
        "ipAddress": ip,
        "ipVersion": address.version,
        "is_global": address.is_global and not address.is_multicast,
        "is_private": address.is_private,
        "is_loopback": address.is_loopback,
        "is_multicast": address.is_multicast,
        "is_reserved": address.is_reserved,
    }


def find_network_range(source_results):
    virustotal_network = (source_results.get("virustotal") or {}).get("network")
    if virustotal_network:
        return virustotal_network

    # RDAP gives only the first and last address, so convert them to CIDR blocks.
    registration = source_results.get("rdap") or {}
    try:
        first_address = ipaddress.ip_address(registration["start"])
        last_address = ipaddress.ip_address(registration["end"])
        blocks = list(ipaddress.summarize_address_range(first_address, last_address))
        return ", ".join(str(block) for block in blocks[:4])  # show at most 4
    except (KeyError, TypeError, ValueError):
        return None


# Non-public ranges and what each one is for. Smaller ranges come first.
LOCAL_RANGES = [(ipaddress.ip_network(block), use) for block, use in (
    ("10.0.0.0/8", "Private network"), ("172.16.0.0/12", "Private network"),
    ("192.168.0.0/16", "Private network (home or office)"), ("127.0.0.0/8", "This device (loopback)"),
    ("169.254.0.0/16", "Link-local (no DHCP address received)"), ("100.64.0.0/10", "Carrier-grade NAT"),
    ("192.0.2.0/24", "Documentation examples"), ("198.51.100.0/24", "Documentation examples"),
    ("203.0.113.0/24", "Documentation examples"), ("224.0.0.0/4", "Multicast"), ("240.0.0.0/4", "Reserved"),
    ("::1/128", "This device (loopback)"), ("fe80::/10", "Link-local"), ("fc00::/7", "Private network"),
    ("ff00::/8", "Multicast"), ("2001:db8::/32", "Documentation examples"),
)]


def describe_local(ip):
    """The range and purpose of a non-public address."""
    address = ipaddress.ip_address(ip)
    for network, use in LOCAL_RANGES:
        if address in network:
            return {"range": str(network), "use": use}
    return {"range": None, "use": "Not publicly routable"}


def build_report(ip, source_names):
    """Collects everything we know about one address, then adds the verdict."""
    report = describe_address(ip)
    report.update(
        sources={},
        warnings=[], 
        lists={"hits": {}, "unavailable": [], "stale": []}, 
        notes=store.get_notes(ip),
    )
    # Private and local addresses are never sent to the online services.
    if report["is_global"]:
        report["lists"] = feeds.check(ip)
        report["sources"], report["warnings"] = sources.lookup_many(list(source_names), ip)
    else:
        # Only the host name, asked through this computer's own DNS resolver.
        data, warning = sources.lookup("dns", ip)
        report["sources"] = {"dns": data} if data else {}
        report["warnings"] = [warning] if warning else []
    report["local"] = None if report["is_global"] else describe_local(ip)
    report["cidr"] = report["local"]["range"] if report["local"] else find_network_range(report["sources"])
    report.update(decide(report))  # adds verdict, reasons, cautions and risk
    return report


@app.post("/api/analyze-ip")
def analyze_ip():
    ip, domain = resolve_target(read_json_body().get("ip"))
    report = build_report(ip, ALL_SOURCES)
    report["domain"] = domain
    return jsonify(report)


@app.post("/api/notes")
def add_note():
    payload = read_json_body()
    ip, _ = resolve_target(payload.get("ip"))
    note_text = str(payload.get("text", "")).strip()[:500] 
    mark = payload.get("mark", "note")
    if not note_text or mark not in NOTE_MARKS:
        return jsonify({"error": "Write a reason for the note."}), 400
    store.add_note(ip, mark, note_text)
    return jsonify({"ok": True})


@app.delete("/api/notes/<int:note_id>")
def remove_note(note_id):
    store.delete_note(note_id)
    return jsonify({"ok": True})


@app.get("/api/health")
def health():
    """Lets you see that the server is running and which API keys are set."""
    return jsonify({
        "ok": True,
        "abuseipdb": bool(sources.get_api_key("ABUSEIPDB_API_KEY")),
        "virustotal": bool(sources.get_api_key("VIRUSTOTAL_API_KEY")),
    })


@app.errorhandler(400)
def bad_request(_error):
    return jsonify({"error": "Please enter a valid IP address or domain name."}), 400


if __name__ == "__main__":
    # 127.0.0.1 means only this computer can connect.
    app.run(host="127.0.0.1", port=5000, debug=os.getenv("FLASK_DEBUG") == "1", threaded=True)