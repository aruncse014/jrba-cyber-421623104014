from datetime import timedelta
from urllib.parse import unquote
import csv
import sys
from datetime import datetime

import triage


# AI-assisted (ChatGPT), checked by me.

RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}

WEB_PATTERNS = [
    "../",
    "/etc/passwd",
    "' or '1'='1",
    "union select",
    "<script",
    "/.env",
    "/.git/",
    "/wp-admin",
    "/wp-login",
    "/backup/",
]

# AI-assisted (ChatGPT), checked by me.
def max_in_window(times, minutes):
    if not times:
        return 0

    times = sorted(times)
    best = 0
    left = 0
    window = timedelta(minutes=minutes)

    for right in range(len(times)):
        while times[right] - times[left] > window:
            left += 1

        count = right - left + 1

        if count > best:
            best = count

    return best

# AI-assisted (ChatGPT), checked by me.
def detect_bruteforce(events, threshold=10, minutes=5):
    by_ip = {}

    for event in events:
        if event.get("event") != "failed":
            continue

        ip = event.get("ip")
        if not ip:
            continue

        by_ip.setdefault(ip, []).append(event["ts"])

    alerts = []

    for ip in sorted(by_ip):
        times = by_ip[ip]

        if max_in_window(times, minutes) >= threshold:
            technique, severity = RULES["SSH_BRUTE_FORCE"]

            alerts.append({
                "rule": "SSH_BRUTE_FORCE",
                "technique": technique,
                "severity": severity,
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(times),
            })

    return alerts

# AI-assisted (ChatGPT), checked by me.
def detect_password_spray(events, min_users=10, minutes=60):
    by_ip = {}

    for event in events:
        if event.get("event") != "failed":
            continue

        ip = event.get("ip")
        user = event.get("user")

        if not ip or not user:
            continue

        by_ip.setdefault(ip, []).append((event["ts"], user))

    alerts = []

    for ip in sorted(by_ip):
        attempts = sorted(by_ip[ip])

        for start in range(len(attempts)):
            start_time = attempts[start][0]
            users = set()

            end = start

            while end < len(attempts):
                if attempts[end][0] - start_time > timedelta(minutes=minutes):
                    break

                users.add(attempts[end][1])
                end += 1

            if len(users) >= min_users:
                technique, severity = RULES["SSH_PASSWORD_SPRAY"]

                alerts.append({
                    "rule": "SSH_PASSWORD_SPRAY",
                    "technique": technique,
                    "severity": severity,
                    "ip": ip,
                    "user": None,
                    "first": attempts[start][0],
                    "last": attempts[end - 1][0],
                    "count": len(users),
                })

                break

    return alerts
# AI-assisted (ChatGPT), checked by me.
def detect_compromised(events):
    compromised = triage.compromised_logins(events)

    technique, severity = RULES["LOGIN_AFTER_BRUTE_FORCE"]

    alerts = []

    for item in compromised:
        alerts.append({
            "rule": "LOGIN_AFTER_BRUTE_FORCE",
            "technique": technique,
            "severity": severity,
            "ip": item["ip"],
            "user": item["user"],
            "first": item["ts"],
            "last": item["ts"],
            "count": 1,
        })

    return alerts

# AI-assisted (ChatGPT), checked by me.
def detect_new_account(events):
    technique, severity = RULES["NEW_LOCAL_ACCOUNT"]

    alerts = []

    for event in events:
        if event.get("event") != "new_user":
            continue

        alerts.append({
            "rule": "NEW_LOCAL_ACCOUNT",
            "technique": technique,
            "severity": severity,
            "ip": event.get("ip"),
            "user": event.get("user"),
            "first": event["ts"],
            "last": event["ts"],
            "count": 1,
        })

    return alerts

# AI-assisted (ChatGPT), checked by me.
def detect_web_credential_stuffing(requests, threshold=10, minutes=10):
    by_ip = {}

    for request in requests:
        if (
            request.get("method") != "POST"
            or request.get("path") != "/api/login"
            or request.get("status") != 401
        ):
            continue

        ip = request.get("ip")

        if not ip:
            continue

        by_ip.setdefault(ip, []).append(request["ts"])

    alerts = []

    for ip in sorted(by_ip):
        times = by_ip[ip]

        if max_in_window(times, minutes) >= threshold:
            technique, severity = RULES["WEB_CREDENTIAL_STUFFING"]

            alerts.append({
                "rule": "WEB_CREDENTIAL_STUFFING",
                "technique": technique,
                "severity": severity,
                "ip": ip,
                "user": None,
                "first": min(times),
                "last": max(times),
                "count": len(times),
            })

    return alerts

# AI-assisted (ChatGPT), checked by me.
def is_attack_path(path):
    decoded = unquote(path).lower()

    for pattern in WEB_PATTERNS:
        if pattern in decoded:
            return True

    return False


# AI-assisted (ChatGPT), checked by me.
def detect_web_attacks(requests):
    matching = []

    for request in requests:
        path = request.get("path", "")

        if is_attack_path(path):
            matching.append(request)

    if not matching:
        return []

    technique, severity = RULES["WEB_ATTACK_PATTERN"]

    times = [request["ts"] for request in matching]

    # Group matching requests by IP.
    by_ip = {}

    for request in matching:
        ip = request.get("ip")

        if ip:
            by_ip.setdefault(ip, []).append(request)

    alerts = []

    for ip in sorted(by_ip):
        ip_requests = by_ip[ip]
        ip_times = [request["ts"] for request in ip_requests]

        alerts.append({
            "rule": "WEB_ATTACK_PATTERN",
            "technique": technique,
            "severity": severity,
            "ip": ip,
            "user": None,
            "first": min(ip_times),
            "last": max(ip_times),
            "count": len(ip_requests),
        })

    return alerts

# AI-assisted (ChatGPT), checked by me.
def run_all(auth, web):
    alerts = []

    alerts.extend(detect_bruteforce(auth))
    alerts.extend(detect_password_spray(auth))
    alerts.extend(detect_compromised(auth))
    alerts.extend(detect_new_account(auth))
    alerts.extend(detect_web_credential_stuffing(web))
    alerts.extend(detect_web_attacks(web))

    alerts.sort(key=lambda alert: (alert["first"], alert["rule"], alert["ip"] or ""))

    return alerts

# AI-assisted (ChatGPT), checked by me.
def evaluate(expected, actual):
    expected = set(expected)
    actual = set(actual)

    tp = len(expected & actual)
    fp = len(actual - expected)
    fn = len(expected - actual)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
    }

# AI-assisted (ChatGPT), checked by me.
def threshold_table(events, thresholds=(3, 5, 10, 20), minutes=5):
    truth = {
        "10.20.0.31",
        "198.51.100.9",
        "203.0.113.45",
    }

    rows = []

    for threshold in thresholds:
        alerts = detect_bruteforce(
            events,
            threshold=threshold,
            minutes=minutes,
        )

        actual = {alert["ip"] for alert in alerts}

        result = evaluate(truth, actual)

        rows.append({
            "threshold": threshold,
            **result,
        })

    return rows

# AI-assisted (ChatGPT), checked by me.
def stuffing_successes(requests, threshold=10, minutes=10):
    failed_by_ip = {}
    successful_ips = set()

    for request in requests:
        if (
            request.get("method") == "POST"
            and request.get("path") == "/api/login"
        ):
            ip = request.get("ip")

            if not ip:
                continue

            if request.get("status") == 401:
                failed_by_ip.setdefault(ip, []).append(request["ts"])

            elif request.get("status") == 200:
                successful_ips.add(ip)

    stuffing_ips = set()

    for ip, times in failed_by_ip.items():
        if max_in_window(times, minutes) >= threshold:
            stuffing_ips.add(ip)

    return sorted(stuffing_ips & successful_ips)

# AI-assisted (ChatGPT), checked by me.
def write_alerts(alerts, path="out/alerts.csv"):
    fieldnames = [
        "rule",
        "technique",
        "severity",
        "ip",
        "user",
        "first",
        "last",
        "count",
    ]

    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()

        for alert in alerts:
            row = alert.copy()

            row["first"] = str(row["first"])
            row["last"] = str(row["last"])

            writer.writerow(row)

    return path

# AI-assisted (ChatGPT), checked by me.
def main(argv=None):
    auth_events = triage.load_auth()
    web_requests = triage.load_access()

    alerts = run_all(auth_events, web_requests)

    print(f"Alerts: {len(alerts)}")

    counts = {}

    for alert in alerts:
        rule = alert["rule"]
        counts[rule] = counts.get(rule, 0) + 1

    for rule in RULES:
        print(f"  {rule}: {counts.get(rule, 0)}")

    rows = threshold_table(auth_events)

    print("Brute-force threshold table:")
    for row in rows:
        print(
            f"  {row['threshold']}: "
            f"TP={row['tp']} "
            f"FP={row['fp']} "
            f"FN={row['fn']} "
            f"precision={row['precision']:.2f} "
            f"recall={row['recall']:.2f}"
        )

    successes = stuffing_successes(web_requests)

    print(f"Credential stuffing successes: {successes}")

    path = write_alerts(alerts)

    print(f"Saved {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())