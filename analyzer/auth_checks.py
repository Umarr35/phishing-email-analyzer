"""Read SPF, DKIM and DMARC results from a trusted Authentication-Results header."""

import re

# One clause looks like: "dkim=pass header.i=@glassdoor.com header.s=s1"
# compauth is Microsoft's own overall verdict on whether the sender is genuine.
RESULT_RE = re.compile(r"^\s*(spf|dkim|dmarc|compauth)\s*=\s*([a-z]+)", re.IGNORECASE)
COMMENT_RE = re.compile(r"\([^)]*\)")
PROPERTY_RE = re.compile(r"([a-z]+\.[a-z-]+)=(\S+)", re.IGNORECASE)
POLICY_RE = re.compile(r"\bp=([a-z]+)", re.IGNORECASE)


def _domain(value):
    """Turn '@glassdoor.com' or 'user@glassdoor.com' into 'glassdoor.com'."""
    return value.strip('"').split("@")[-1].lower() if value else None


def parse_auth_results(header):
    """Return a dictionary of SPF, DKIM and DMARC results.

    `header` is the string from parser.get_trusted_auth_results, or None.
    Any method not mentioned in the header is reported as "missing".
    """
    auth = {
        "present": bool(header),
        "spf": "missing",
        "spf_domain": None,
        "dkim": "missing",
        "dkim_signatures": [],
        "dmarc": "missing",
        "dmarc_policy": None,
        "dmarc_from": None,
        "compauth": None,  # Microsoft only
    }
    if not header:
        return auth

    # Long headers are split over several lines; join them into one line.
    text = " ".join(header.split())

    # Gmail starts with its server name (mx.google.com); Microsoft starts straight
    # with "spf=...". The server name never matches RESULT_RE, so check every clause.
    for clause in text.split(";"):
        match = RESULT_RE.match(clause)
        if not match:
            continue
        method = match.group(1).lower()
        value = match.group(2).lower()

        comments = " ".join(COMMENT_RE.findall(clause))
        props = {k.lower(): v for k, v in PROPERTY_RE.findall(COMMENT_RE.sub("", clause))}

        if method == "spf":
            auth["spf"] = value
            auth["spf_domain"] = _domain(props.get("smtp.mailfrom"))

        elif method == "dkim":
            domain = _domain(props.get("header.i") or props.get("header.d"))
            auth["dkim_signatures"].append({"domain": domain, "result": value})

        elif method == "dmarc":
            auth["dmarc"] = value
            auth["dmarc_from"] = _domain(props.get("header.from"))
            policy = POLICY_RE.search(comments)
            auth["dmarc_policy"] = policy.group(1).upper() if policy else None

        elif method == "compauth":
            auth["compauth"] = value

    # An email can carry several DKIM signatures. It passes if any one passes.
    results = [sig["result"] for sig in auth["dkim_signatures"]]
    if "pass" in results:
        auth["dkim"] = "pass"
    elif results:
        auth["dkim"] = results[0]

    return auth


def auth_findings(auth):
    """Return findings about anything that did not pass.

    Each finding has a short code (used by scoring.py to give points)
    and a plain-English text (shown to the analyst).
    """
    findings = []

    if not auth["present"]:
        findings.append({"code": "no_auth_header",
                         "text": "No trusted Authentication-Results header, so authentication is unknown"})
        return findings

    if auth["dmarc"] == "fail":
        findings.append({"code": "dmarc_fail",
                         "text": f"DMARC failed for {auth['dmarc_from'] or 'the From domain'}"})
    # "bestguesspass" is Microsoft's way of saying the domain has no DMARC record.
    elif auth["dmarc"] in ("none", "missing", "bestguesspass"):
        findings.append({"code": "no_dmarc",
                         "text": "No DMARC result, so the From domain may not be protected against spoofing"})

    if auth["spf"] in ("fail", "softfail"):
        findings.append({"code": f"spf_{auth['spf']}",  # spf_fail or spf_softfail
                         "text": f"SPF {auth['spf']} for {auth['spf_domain'] or 'the sending domain'}"})
    elif auth["spf"] in ("none", "missing"):
        findings.append({"code": "no_spf", "text": "No SPF result"})

    if auth["dkim"] == "fail":
        findings.append({"code": "dkim_fail",
                         "text": "DKIM signature failed, so the message may have been altered"})
    elif auth["dkim"] in ("none", "missing"):
        findings.append({"code": "no_dkim", "text": "Email is not DKIM-signed"})

    if auth["compauth"] == "fail":
        findings.append({"code": "compauth_fail",
                         "text": "Microsoft could not confirm the sender is allowed to use the From domain (compauth=fail)"})

    return findings