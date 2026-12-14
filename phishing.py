import re
import sec_utils
import csv
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser


def load_email(path):
    with open(path, "rb") as handle:
        return BytesParser(policy=policy.default).parse(handle)


def auth_results(msg):
    result = {
        "spf": "none",
        "dkim": "none",
        "dmarc": "none",
    }

    headers = msg.get_all("Authentication-Results", [])
    for header in headers:
        text = str(header).lower()

        for key in result:
            marker = key + "="
            if marker in text:
                value = text.split(marker, 1)[1].split()[0]
                result[key] = value.strip(";,")
    
    return result

def sender_domains(msg):
    result = {
        "from": None,
        "return_path": None,
        "reply_to": None,
    }

    headers = {
        "from": msg.get("From"),
        "return_path": msg.get("Return-Path"),
        "reply_to": msg.get("Reply-To"),
    }

    for key, header in headers.items():
        if header:
            address = parseaddr(header)[1]
            if "@" in address:
                result[key] = address.rsplit("@", 1)[1].lower()

    return result

def body_texts(msg):
    results = []

    for part in msg.walk():
        content_type = part.get_content_type()

        if content_type not in ("text/plain", "text/html"):
            continue

        if part.get_content_disposition() == "attachment":
            continue

        text = part.get_content()
        results.append((content_type, text))

    return results

def extract_urls(msg):
    urls = set()
    pattern = r"https?://[^\s\"'<>]+"

    for content_type, text in body_texts(msg):
        for url in re.findall(pattern, text):
            url = url.rstrip(".,)")
            urls.add(url)

    return sorted(urls)

class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current_href = None
        self.current_text = ""

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            attrs = dict(attrs)
            self.current_href = attrs.get("href")
            self.current_text = ""

    def handle_data(self, data):
        if self.current_href is not None:
            self.current_text += data

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.current_href is not None:
            self.links.append((self.current_text.strip(), self.current_href))
            self.current_href = None
            self.current_text = ""


def link_mismatches(msg):
    mismatches = []

    for content_type, text in body_texts(msg):
        if content_type != "text/html":
            continue

        parser = LinkParser()
        parser.feed(text)

        for visible_text, href in parser.links:
            if not visible_text.lower().startswith("http"):
                continue

            text_domain = sec_utils.url_domain(visible_text)
            href_domain = sec_utils.url_domain(href)

            if text_domain and href_domain and text_domain != href_domain:
                mismatches.append((visible_text, href))

    return mismatches

def attachments(msg):
    results = []

    for part in msg.walk():
        filename = part.get_filename()

        if not filename:
            continue

        data = part.get_payload(decode=True)

        if data is None:
            data = b""

        results.append({
            "filename": filename,
            "size": len(data),
            "sha256": sec_utils.sha256_hex(data),
        })

    return results

def originating_ip(msg):
    import re

    received = msg.get_all("Received", [])

    if not received:
        return None

    header = str(received[-1])

    match = re.search(r"\[([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\]", header)

    if match:
        return match.group(1)

    return None

TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"


def is_lookalike(domain):
    if not domain:
        return False

    parts = domain.lower().split(".")

    if len(parts) < 2:
        return False

    registered = ".".join(parts[-2:])

    if registered == TRUSTED:
        return False

    first_label = parts[-2]

    for part in first_label.split("-"):
        if sec_utils.levenshtein(part, BRAND) <= 2:
            return True

    return False

def score_email(msg):
    score = 0
    reasons = []

    auth = auth_results(msg)
    domains = sender_domains(msg)

    # SPF/DKIM/DMARC checks
    if auth["spf"] == "fail":
        score += 4
        reasons.append("SPF fail")

    if auth["dkim"] == "none":
        score += 2
        reasons.append("DKIM missing")

    if auth["dmarc"] == "fail":
        score += 4
        reasons.append("DMARC fail")

    # Look-alike sender domains
    for name in ("from", "return_path", "reply_to"):
        if is_lookalike(domains[name]):
            score += 3
            reasons.append(f"Look-alike {name} domain")

    # Link mismatch
    mismatches = link_mismatches(msg)
    if mismatches:
        score += 3
        reasons.append("Link domain mismatch")

    # Suspicious attachment
    if attachments(msg):
        score += 4
        reasons.append("Attachment present")

    return score, reasons

def verdict(score):
    if score >= 6:
        return "phishing"
    elif score >= 3:
        return "suspicious"
    else:
        return "clean"

def analyse(path):
    msg = load_email(path)

    score, reasons = score_email(msg)
    domains = sender_domains(msg)

    return {
        "file": path,
        "from": parseaddr(msg.get("From", ""))[1],
        "subject": msg.get("Subject", ""),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict(score),
        "reasons": reasons,
    }

def iocs(path):
    msg = load_email(path)
    rows = []

    # 1. Originating IP
    ip = originating_ip(msg)
    if ip:
        rows.append(("ip", sec_utils.defang(ip), path.split("\\")[-1]))

    # 2. Sender and link domains
    domains = set()

    sender = sender_domains(msg)

    for value in sender.values():
        if value:
            domains.add(value)

    for url in extract_urls(msg):
        domain = sec_utils.url_domain(url)
        if domain:
            domains.add(domain)

    for text, href in link_mismatches(msg):
        for value in (text, href):
            domain = sec_utils.url_domain(value)
            if domain:
                domains.add(domain)

    for domain in sorted(domains):
        registered = ".".join(domain.lower().split(".")[-2:])

        if registered != TRUSTED:
            rows.append(("domain", sec_utils.defang(domain), path.split("\\")[-1]))

    # 3. URLs
    for url in extract_urls(msg):
        domain = sec_utils.url_domain(url)

        if domain:
            registered = ".".join(domain.lower().split(".")[-2:])

            if registered != TRUSTED:
                rows.append(("url", sec_utils.defang(url), path.split("\\")[-1]))

    # 4. Attachment hashes
    for attachment in attachments(msg):
        rows.append(
            (
                "sha256",
                attachment["sha256"],
                path.split("\\")[-1],
            )
        )

    return rows

def write_iocs(rows, path="out/iocs.csv"):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["type", "value", "source"])

        for row in rows:
            writer.writerow(row)

import sys
import os


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]

    email_dir = "data/emails"
    rows = []

    for filename in sorted(os.listdir(email_dir)):
        if not filename.lower().endswith(".eml"):
            continue

        path = os.path.join(email_dir, filename)
        result = analyse(path)

        auth = result["auth"]

        print(
            f"{filename}: score {result['score']} -> {result['verdict']} "
            f"(spf={auth['spf']} dkim={auth['dkim']} dmarc={auth['dmarc']})"
        )

        if result["verdict"] == "phishing":
            rows.extend(iocs(path))

    write_iocs(rows)

    print(f"IOCs: {len(rows)} saved to out/iocs.csv")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())