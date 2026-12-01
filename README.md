# Phishing Email Analyser

A Python command-line tool that triages a suspicious email (`.eml` file) the way a SOC analyst would. It checks the sender's authentication, the sender's identity, the links, the attachments and threat-intelligence reputation, then gives a **LOW / MEDIUM / HIGH risk verdict with a written reason for every point**.

It never visits a link and never opens an attachment. Attachments are only hashed.

## Demo Video



https://github.com/user-attachments/assets/251b4e8c-3a6f-4d56-9295-e32fec62535c



![Terminal output for a fake PayPal phishing email](docs/terminal-output.png)

## Why I built it

Email filters miss some phishing, and analysts still have to investigate every message users report. Most of the first checks are the same each time: read the headers, compare the sender details, look at the links, check the attachment hash. This tool automates those first checks and shows the evidence behind its score, so the analyst can make the final decision faster.

## What it checks

| Area | Checks | Example points |
|---|---|---|
| **Authentication** | SPF, DKIM and DMARC results from a trusted `Authentication-Results` header (Gmail or Microsoft 365), plus Microsoft's `compauth` verdict | DMARC fail +25, SPF fail +15, compauth fail +15 |
| **Sender** | Reply-To and Return-Path vs From, lookalike domains (`paypa1.com`), brand names in the display name sent from unrelated domains, malformed From addresses | Lookalike domain +30, display-name impersonation +25, Reply-To mismatch +20 |
| **Links** | Visible text vs real destination, raw IP links, URL shorteners, the `@` trick, lookalike link domains | Lookalike link +25, text/destination mismatch +15 |
| **Attachments** | File types that run code (`.exe`, `.js`, `.scr`...) and double extensions like `invoice.pdf.exe`, read from the name only | Risky attachment +30 |
| **Wording** | Urgent subjects and pressure phrases ("verify your account within 24 hours") | +5 each (weak signals) |
| **Reputation** | VirusTotal for link URLs and attachment SHA-256 hashes, AbuseIPDB for the sending IP | Malicious attachment +40, malicious link +30 |

Each type of finding counts once, and the total is capped at 100. **0–24 is LOW, 25–59 is MEDIUM, 60+ is HIGH.** All points live in one table in [`analyzer/scoring.py`](analyzer/scoring.py), so tuning never touches the detection code.

## How it works

```mermaid
flowchart LR
    A[Suspicious email<br/>.eml file] --> B[Parser<br/>headers, body, links,<br/>attachment hashes]
    B --> C1[Authentication<br/>SPF, DKIM, DMARC]
    B --> C2[Sender<br/>mismatches, lookalikes,<br/>display name]
    B --> C3[Links and content<br/>deceptive links, wording,<br/>risky attachments]
    B --> C4[Reputation<br/>VirusTotal, AbuseIPDB]
    C1 --> D[Risk score<br/>points + reason<br/>for each finding]
    C2 --> D
    C3 --> D
    C4 --> D
    D --> E[Verdict and report<br/>terminal + HTML]
    E --> F[Analyst decides<br/>escalate, block or close]
```

The local checks work without internet access. If a reputation lookup fails (bad key, rate limit, timeout, no connection), the tool still gives a verdict and says exactly which lookups were skipped. A skipped lookup adds no points, but it is always shown.

The HTML report shows the same findings in four parts: verdict and score, email details, evidence, and links and attachments.

![HTML report for the same email](docs/html-report.png)

## Results

I tested the tool on **45 emails**: **30 real phishing emails** from the [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) dataset and **15 legitimate emails** from my own inbox (security alerts, password resets, bank statements, receipts and newsletters). An email counts as "flagged" when it scores MEDIUM or HIGH.

I measured a baseline, then made one change at a time and measured again:

| Run | Phishing caught | False positives | Overall correct |
|---|---|---|---|
| Baseline | 18/30 (60%) | 1/15 (7%) | 32/45 (71%) |
| + Read Microsoft 365 authentication headers | 20/30 (67%) | 1/15 (7%) | 34/45 (76%) |
| + Detect brand names in the display name | 25/30 (83%) | 1/15 (7%) | 39/45 (87%) |
| + Own check for malformed From addresses, lower lookalike points when DMARC passed for that brand | **25/30 (83%)** | **0/15 (0%)** | **40/45 (89%)** |

HIGH verdicts on phishing went from 1 to 13 over the same runs.

What I learned from the results:

- **Threat intelligence matters.** Without VirusTotal and AbuseIPDB, the baseline caught only 37% of the phishing emails.
- **Authentication is not honesty.** 7 of the 30 phishing emails passed SPF, DKIM and DMARC, because attackers set up their own domains properly. That is why the sender and display-name checks matter.
- **Results must not depend on the Python version.** Older Python versions accept some broken addresses (`reward@fakepromos123,com`) that newer versions reject, so the tool now checks From addresses with its own rules.
- **The only false positive was a real bank email** that linked to a second, similar-looking domain. It now gets a few points instead of 25, and the reason says the email passed DMARC for that bank.

### Limitations

- **Small test set.** 45 emails is enough to find problems, not to prove accuracy. 7 of the 15 legitimate emails are from Google, so the false-positive rate needs a wider mix of senders.
- **Tuned on the same emails it was tested on.** The final numbers are therefore optimistic. A fair next step is a fresh hold-out set that the tool has never seen.
- **5 phishing emails are still missed.** They use plain addresses (for example a Gmail account) or random domains with no brand name, and their links were not known to VirusTotal.
- **Free API limits.** The tool looks up at most 3 links and 3 attachments per email, and waits between VirusTotal lookups. Results are cached for 24 hours.
- **The sending IP is only read from Gmail's header.** For emails received by Microsoft 365, the AbuseIPDB lookup is skipped.
- **The brand and lookalike lists are hand-made.** A real deployment would use a larger, maintained list.

## Quick start

Requires Python 3.10 or newer, and free API keys from [VirusTotal](https://www.virustotal.com) and [AbuseIPDB](https://www.abuseipdb.com) (optional: the tool works offline without them).

```bash
git clone https://github.com/Umarr35/phishing-email-analyzer.git
cd phishing-email-analyzer
python -m venv venv
venv\Scripts\activate            # Windows (macOS/Linux: source venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env           # macOS/Linux: cp .env.example .env
```

Put your two API keys in `.env`. That file is git-ignored, so keys never reach GitHub.

```bash
# Analyse one email (try the safe sample)
python analyze.py samples/fake_paypal_phishing.eml

# Also save an HTML report
python analyze.py samples/fake_paypal_phishing.eml --report report.html

# Analyse every .eml in a folder, without API lookups
python analyze.py path/to/folder --offline

# Run the unit tests
python -m unittest discover tests -v

# Measure accuracy on your own labelled set (folders: phishing/ and legit/)
python evaluate.py path/to/test-set --label my-run
```

To get an `.eml` file from Gmail, open the email, click the three dots, then **Download message**.

## Safety by design

- **Attachments are never opened or run.** Their bytes are read into memory and hashed, and only the hash goes to VirusTotal. Files are never uploaded.
- **Links are never visited.** They are compared as text, and only their URL is looked up on VirusTotal.
- **Forged headers are ignored.** Only the `Authentication-Results` header written by the receiving provider (Gmail or Microsoft 365) is trusted. Headers an attacker adds always end up lower down and are ignored.
- **The HTML report is safe to open.** All email text is escaped, links are shown as plain text (never clickable), and a Content-Security-Policy blocks scripts.
- **Attacker text can't mess with the terminal.** Control characters are stripped before anything from the email is printed.
- **Secrets stay local.** API keys live in a git-ignored `.env` file, and real emails are never stored in this repository.

## Project structure

```
phishing-email-analyzer/
├── analyze.py              # Command-line entry point
├── evaluate.py             # Measures accuracy on a labelled test set
├── analyzer/
│   ├── parser.py           # Headers, body, links, attachment hashes
│   ├── auth_checks.py      # SPF, DKIM, DMARC (Gmail and Microsoft 365)
│   ├── sender_checks.py    # Mismatches, lookalikes, display name, malformed From
│   ├── content_checks.py   # Deceptive links, wording, risky attachments
│   ├── reputation.py       # VirusTotal and AbuseIPDB lookups with caching
│   ├── scoring.py          # Points table, score and verdict
│   └── report.py           # Terminal and HTML output
├── tests/                  # 39 unit tests, no internet or API keys needed
├── samples/                # One made-up phishing email for demos
├── docs/                   # Screenshots
├── .env.example            # API key names, never real keys
└── requirements.txt
```

## Credits

- Phishing test emails: **[Phishing Pot](https://github.com/rf-peixoto/phishing_pot)** by rf-peixoto, licensed under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). 30 samples were used for evaluation (commit `78be141`). They are not included in this repository.
- Threat intelligence: [VirusTotal](https://www.virustotal.com) and [AbuseIPDB](https://www.abuseipdb.com) public APIs.

## Disclaimer

This tool supports an analyst's review. It does not prove that an email is safe or malicious. Handle real phishing samples with care: never open their attachments or click their links.

---

Built by **Muhammad Umar Rizwan**, BSc Cyber Security student at Curtin University Dubai.
