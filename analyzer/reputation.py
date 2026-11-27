"""Look up links, attachment hashes and the sending IP on VirusTotal and AbuseIPDB.

Lookups only: no file is uploaded and no link is submitted or visited.
If a key is missing or a service fails, that lookup is skipped and reported.
"""

import base64
import ipaddress
import json
import os
import re
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

from analyzer.sender_checks import domain_of, registrable_domain

load_dotenv()

VT_API = "https://www.virustotal.com/api/v3"
ABUSE_API = "https://api.abuseipdb.com/api/v2/check"
TIMEOUT = 10        # seconds to wait for a reply
VT_WAIT = 15        # free VirusTotal API allows 4 requests per minute
MAX_URLS = 3        # links looked up per email, to save the daily quota
MAX_FILES = 3       # attachments looked up per email
ABUSE_THRESHOLD = 25  # AbuseIPDB confidence score (%) treated as a finding
CACHE_FILE = Path(__file__).resolve().parent.parent / ".cache" / "reputation.json"
CACHE_HOURS = 24

# Gmail's SPF note says which IP sent the email, e.g.
# "domain of x@glassdoor.com designates 50.31.63.61 as permitted sender"
SPF_IP_RE = re.compile(r"designates? ([0-9a-fA-F:.]+) as permitted sender", re.IGNORECASE)


# ---------- cache ----------

def _load_cache():
    try:
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_cache(cache):
    try:
        CACHE_FILE.parent.mkdir(exist_ok=True)
        CACHE_FILE.write_text(json.dumps(cache), encoding="utf-8")
    except OSError:
        pass  # A cache that can't be saved is not worth stopping for.


def _from_cache(cache, key):
    entry = cache.get(key)
    if entry and time.time() - entry["saved"] < CACHE_HOURS * 3600:
        return dict(entry["result"])
    return None


# ---------- lookups ----------

class _Lookups:
    """Keeps track of rate limits and failures across every email in one run."""

    def __init__(self):
        self.vt_key = os.getenv("VIRUSTOTAL_API_KEY")
        self.abuse_key = os.getenv("ABUSEIPDB_API_KEY")
        self.cache = _load_cache()
        self.last_vt_call = 0.0
        # Once a service fails in a way that won't fix itself, stop calling it.
        self.vt_stopped = None if self.vt_key else "no VirusTotal API key in .env"
        self.abuse_stopped = None if self.abuse_key else "no AbuseIPDB API key in .env"

    def _remember(self, key, result):
        if result["status"] in ("found", "not_found"):
            self.cache[key] = {"saved": time.time(), "result": result}
            _save_cache(self.cache)

    def virustotal(self, kind, value):
        """Look up a URL (kind='url') or a SHA-256 hash (kind='file')."""
        key = f"vt:{kind}:{value}"
        cached = _from_cache(self.cache, key)
        if cached:
            return cached
        if self.vt_stopped:
            return {"status": "skipped", "reason": self.vt_stopped}

        if kind == "url":
            url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
            path = f"urls/{url_id}"
        else:
            path = f"files/{value}"

        wait = VT_WAIT - (time.time() - self.last_vt_call)
        if wait > 0:
            time.sleep(wait)

        try:
            response = requests.get(f"{VT_API}/{path}",
                                    headers={"x-apikey": self.vt_key}, timeout=TIMEOUT)
        except requests.Timeout:
            return {"status": "skipped", "reason": "VirusTotal did not reply in time"}
        except requests.RequestException:
            self.vt_stopped = "could not reach VirusTotal (no internet connection?)"
            return {"status": "skipped", "reason": self.vt_stopped}
        finally:
            self.last_vt_call = time.time()

        if response.status_code == 200:
            try:
                stats = response.json()["data"]["attributes"].get("last_analysis_stats", {})
            except (ValueError, KeyError):
                return {"status": "skipped", "reason": "VirusTotal sent an unexpected reply"}
            result = {"status": "found",
                      "malicious": stats.get("malicious", 0),
                      "suspicious": stats.get("suspicious", 0)}
        elif response.status_code == 404:
            result = {"status": "not_found"}
        elif response.status_code == 401:
            self.vt_stopped = "VirusTotal rejected the API key"
            return {"status": "skipped", "reason": self.vt_stopped}
        elif response.status_code == 429:
            self.vt_stopped = "VirusTotal free quota used up (4 per minute, 500 per day)"
            return {"status": "skipped", "reason": self.vt_stopped}
        else:
            return {"status": "skipped", "reason": f"VirusTotal error {response.status_code}"}

        self._remember(key, result)
        return result

    def abuseipdb(self, ip):
        key = f"abuse:{ip}"
        cached = _from_cache(self.cache, key)
        if cached:
            return cached
        if self.abuse_stopped:
            return {"status": "skipped", "reason": self.abuse_stopped}

        try:
            response = requests.get(
                ABUSE_API,
                headers={"Key": self.abuse_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=TIMEOUT,
            )
        except requests.Timeout:
            return {"status": "skipped", "reason": "AbuseIPDB did not reply in time"}
        except requests.RequestException:
            self.abuse_stopped = "could not reach AbuseIPDB (no internet connection?)"
            return {"status": "skipped", "reason": self.abuse_stopped}

        if response.status_code == 200:
            try:
                data = response.json()["data"]
            except (ValueError, KeyError):
                return {"status": "skipped", "reason": "AbuseIPDB sent an unexpected reply"}
            result = {"status": "found",
                      "score": data.get("abuseConfidenceScore", 0),
                      "reports": data.get("totalReports", 0),
                      "isp": data.get("isp"),
                      "country": data.get("countryCode")}
        elif response.status_code in (401, 403):
            self.abuse_stopped = "AbuseIPDB rejected the API key"
            return {"status": "skipped", "reason": self.abuse_stopped}
        elif response.status_code == 429:
            self.abuse_stopped = "AbuseIPDB daily quota used up"
            return {"status": "skipped", "reason": self.abuse_stopped}
        else:
            return {"status": "skipped", "reason": f"AbuseIPDB error {response.status_code}"}

        self._remember(key, result)
        return result


_lookups = None


def _get_lookups():
    global _lookups
    if _lookups is None:
        _lookups = _Lookups()
    return _lookups


# ---------- helpers ----------

def sending_ip(auth_header):
    """Return the public IP that sent the email, read from Gmail's SPF note."""
    if not auth_header:
        return None
    match = SPF_IP_RE.search(" ".join(auth_header.split()))
    if not match:
        return None
    try:
        ip = ipaddress.ip_address(match.group(1))
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def _prioritise_urls(links, from_header):
    """Unique URLs, with links outside the sender's own domain first."""
    sender_org = registrable_domain(domain_of(from_header) or "x.invalid")
    urls = list(dict.fromkeys(link["url"] for link in links))

    def is_external(url):
        host = domain_of("x@" + (requests.utils.urlparse(url).hostname or ""))
        return host is not None and registrable_domain(host) != sender_org

    return sorted(urls, key=lambda url: not is_external(url))


# ---------- main check ----------

def check_reputation(parsed):
    """Look up the email's links, attachments and sending IP."""
    lookups = _get_lookups()
    findings, notes = [], []

    urls = _prioritise_urls(parsed["links"], parsed.get("from"))
    url_results = []
    for url in urls[:MAX_URLS]:
        result = {"url": url, **lookups.virustotal("url", url)}
        url_results.append(result)
        if result["status"] == "found" and result["malicious"]:
            findings.append({"code": "vt_link_malicious",
                             "text": f"Link {url[:70]} flagged by {result['malicious']} VirusTotal vendor(s)"})
        elif result["status"] == "found" and result["suspicious"]:
            findings.append({"code": "vt_link_suspicious",
                             "text": f"Link {url[:70]} marked suspicious by {result['suspicious']} VirusTotal vendor(s)"})
    if len(urls) > MAX_URLS:
        notes.append(f"Looked up {MAX_URLS} of {len(urls)} links to stay within the free API limit")

    file_results = []
    for att in parsed["attachments"][:MAX_FILES]:
        result = {"filename": att["filename"], **lookups.virustotal("file", att["sha256"])}
        file_results.append(result)
        if result["status"] == "found" and result["malicious"]:
            findings.append({"code": "vt_attachment_malicious",
                             "text": f"Attachment {att['filename']} flagged by {result['malicious']} VirusTotal vendor(s)"})
        elif result["status"] == "not_found":
            notes.append(f"Attachment {att['filename']} has never been seen by VirusTotal")
    if len(parsed["attachments"]) > MAX_FILES:
        notes.append(f"Looked up {MAX_FILES} of {len(parsed['attachments'])} attachments")

    ip = sending_ip(parsed.get("auth_results"))
    ip_result = None
    if ip:
        ip_result = {"ip": ip, **lookups.abuseipdb(ip)}
        if ip_result["status"] == "found" and ip_result["score"] >= ABUSE_THRESHOLD:
            findings.append({
                "code": "abuse_ip_high",
                "text": f"Sending IP {ip} has an AbuseIPDB score of {ip_result['score']}% "
                        f"({ip_result['reports']} reports)",
            })
    else:
        notes.append("No public sending IP found in the trusted Authentication-Results header")

    for result in url_results + file_results + ([ip_result] if ip_result else []):
        if result["status"] == "skipped" and f"Skipped: {result['reason']}" not in notes:
            notes.append(f"Skipped: {result['reason']}")

    return {"urls": url_results, "files": file_results, "ip": ip_result,
            "findings": findings, "notes": notes}