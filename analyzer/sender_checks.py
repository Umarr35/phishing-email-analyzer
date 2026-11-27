"""Compare sender addresses and spot lookalike domains."""

import re
from email.utils import parseaddr

# Brands phishers often imitate. Add any domain you want to protect.
PROTECTED_DOMAINS = [
    "paypal.com", "microsoft.com", "office.com", "outlook.com",
    "google.com", "gmail.com", "apple.com", "amazon.com",
    "netflix.com", "linkedin.com", "facebook.com", "instagram.com",
    "dhl.com", "fedex.com", "adib.ae", "emiratesnbd.com",
]

# Characters attackers swap in to fool the eye.
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s")]

# Endings like .co.uk or .edu.au, where the organisation name is one label further left.
SECOND_LEVEL = {"co", "com", "ac", "gov", "org", "net", "edu"}


def domain_of(header_value):
    """Return the domain from an address header, or None if there isn't one."""
    _, address = parseaddr(header_value or "")
    if "@" not in address:
        return None
    return address.rsplit("@", 1)[1].strip().lower()


def registrable_domain(domain):
    """Reduce 'mail9.glassdoor.com' to 'glassdoor.com', the organisation's domain.

    This is a simple rule, not a full public-suffix list, so a few
    unusual country domains may be grouped imperfectly.
    """
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _edit_distance(a, b):
    """Number of single-letter changes needed to turn a into b."""
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(
                previous[j] + 1,                      # delete a letter
                current[j - 1] + 1,                   # insert a letter
                previous[j - 1] + (char_a != char_b)  # swap a letter
            ))
        previous = current
    return previous[-1]


def check_lookalike(domain):
    """Return (brand_domain, reason) if domain imitates a protected brand, else None."""
    if not domain:
        return None
    domain = domain.lower()

    if domain.startswith("xn--") or ".xn--" in domain:
        return ("a known brand", "uses punycode (xn--), which can hide lookalike letters")

    registrable = registrable_domain(domain)
    if registrable in PROTECTED_DOMAINS:
        return None  # It really is the brand, e.g. email.paypal.com

    name = registrable.split(".")[0]
    normalised = name
    for fake, real in HOMOGLYPHS:
        normalised = normalised.replace(fake, real)
    swapped = normalised != name

    for brand_domain in PROTECTED_DOMAINS:
        brand = brand_domain.split(".")[0]
        if len(brand) < 4:
            continue

        if normalised == brand:
            reason = ("swaps letters for lookalike characters" if swapped
                      else "uses the brand name on a different domain ending")
            return brand_domain, reason

        if brand in re.split(r"[-_]", normalised):
            reason = f"adds extra words to '{brand}'"
            if swapped:
                reason += " and swaps letters for lookalike characters"
            return brand_domain, reason

        allowed = 1 if len(brand) <= 6 else 2
        if _edit_distance(normalised, brand) <= allowed:
            return brand_domain, "is only one or two letters away from the real name"

    return None


def check_sender(parsed):
    """Compare From, Reply-To and Return-Path, and look for lookalike domains.

    `parsed` is the dictionary returned by parser.parse_email.
    """
    from_domain = domain_of(parsed.get("from"))
    reply_domain = domain_of(parsed.get("reply_to"))
    return_domain = domain_of(parsed.get("return_path"))
    findings = []

    if from_domain is None:
        findings.append({"code": "from_missing", "text": "From address is missing or malformed"})
    else:
        from_org = registrable_domain(from_domain)

        if reply_domain and registrable_domain(reply_domain) != from_org:
            findings.append({
                "code": "reply_to_mismatch",
                "text": f"Reply-To domain ({reply_domain}) does not match the From domain ({from_domain})",
            })

        if return_domain and registrable_domain(return_domain) != from_org:
            findings.append({
                "code": "return_path_mismatch",
                "text": f"Return-Path domain ({return_domain}) differs from the From domain "
                        f"({from_domain}); common with email services, so a weak signal on its own",
            })

    checked = set()
    for label, domain in (("From", from_domain), ("Reply-To", reply_domain),
                          ("Return-Path", return_domain)):
        if not domain or domain in checked:
            continue
        checked.add(domain)
        hit = check_lookalike(domain)
        if hit:
            findings.append({"code": "sender_lookalike",
                             "text": f"{label} domain {domain} resembles {hit[0]}: it {hit[1]}"})

    return {
        "from_domain": from_domain,
        "reply_to_domain": reply_domain,
        "return_path_domain": return_domain,
        "findings": findings,
    }