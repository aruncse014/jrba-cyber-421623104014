import re
import sys
import csv
import ipaddress
from datetime import datetime

import sec_utils
# AI Assistance(Chatgpt), checked by me
def parse_auth_line(line):
    header_re = re.compile(
        r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) "
        r"(\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$"
    )

    match = header_re.match(line.strip())
    if not match:
        return None

    ts_text, host, process, pid, message = match.groups()

    result = {
        "ts": sec_utils.parse_syslog_ts(ts_text, datetime.now().year),
        "host": host,
        "process": process,
        "event": None,
        "user": None,
        "ip": None,
        "port": None,
        "method": None,
        "invalid_user": False,
        "command": None,
    }

    # Failed SSH login
    m = re.search(
        r"Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+) port (\d+)",
        message,
    )
    if m:
        result["event"] = "failed"
        result["user"] = m.group(1)
        result["ip"] = m.group(2)
        result["port"] = int(m.group(3))
        result["invalid_user"] = "invalid user" in message
        return result

    # Successful SSH login
    m = re.search(
        r"Accepted (password|publickey) for (\S+) from ([0-9a-fA-F:.]+) port (\d+)",
        message,
    )
    if m:
        result["event"] = "accepted"
        result["method"] = m.group(1)
        result["user"] = m.group(2)
        result["ip"] = m.group(3)
        result["port"] = int(m.group(4))
        return result

    # sudo command
    m = re.search(r"COMMAND=(.*)", message)
    if m:
        result["event"] = "sudo"
        result["command"] = m.group(1)
        return result

    # New local user
    m = re.search(r"new user:\s+name=([^,]+)", message)
    if m:
        result["event"] = "new_user"
        result["user"] = m.group(1)
        return result

    return None

def load_auth(path="data/auth.log"):
    records = []

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            record = parse_auth_line(line)
            if record is not None:
                records.append(record)

    return records
# AI Assistance(Chatgpt), checked by me
def auth_summary(records):
    failed = 0
    accepted = 0
    invalid_user = 0
    failed_ips = {}

    for record in records:
        if record["event"] == "failed":
            failed += 1

            if record["invalid_user"]:
                invalid_user += 1

            ip = record["ip"]
            if ip:
                failed_ips[ip] = failed_ips.get(ip, 0) + 1

        elif record["event"] == "accepted":
            accepted += 1

    top_failed_ips = sorted(
        failed_ips.items(),
        key=lambda item: (-item[1], item[0])
    )[:5]

    return {
        "failed": failed,
        "accepted": accepted,
        "invalid_user": invalid_user,
        "failed_ips": len(failed_ips),
        "top_failed_ips": top_failed_ips,
    }

# AI Assistance(Chatgpt), checked by me
def compromised_logins(records, min_failures=5):
    failures = {}
    compromised = []

    records = sorted(records, key=lambda r: r["ts"])

    for record in records:
        ip = record["ip"]

        if ip is None:
            continue

        if ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"):
            continue

        if record["event"] == "failed":
            failures[ip] = failures.get(ip, 0) + 1

        elif record["event"] == "accepted":
            failures_before = failures.get(ip, 0)

            if failures_before >= min_failures:
                compromised.append({
                    "ts": record["ts"],
                    "ip": ip,
                    "user": record["user"],
                    "failures_before": failures_before,
                })

    return compromised
# AI Assistance(Chatgpt), checked by me
def parse_access_line(line):
    pattern = re.compile(
        r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" '
        r'(\d{3}) (\d+|-) "([^"]*)" "([^"]*)"$'
    )

    match = pattern.match(line.strip())

    if not match:
        return None

    ip, ts_text, method, path, status, size, referrer, agent = match.groups()

    try:
        ts = datetime.strptime(
            ts_text.split()[0],
            "%d/%b/%Y:%H:%M:%S"
        )
    except ValueError:
        return None

    return {
        "ts": ts,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status),
        "size": 0 if size == "-" else int(size),
        "referrer": referrer,
        "agent": agent,
    }

def load_access(path="data/access.log"):
    records = []

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            record = parse_access_line(line)
            if record is not None:
                records.append(record)

    return records
# AI Assistance(Chatgpt), checked by me
def web_summary(requests):
    status_counts = {}
    ip_counts_404 = {}

    for request in requests:
        status = request["status"]
        status_counts[status] = status_counts.get(status, 0) + 1

        if status == 404:
            ip = request["ip"]
            ip_counts_404[ip] = ip_counts_404.get(ip, 0) + 1

    client_errors = sum(
        count for status, count in status_counts.items()
        if 400 <= status <= 499
    )

    server_errors = sum(
        count for status, count in status_counts.items()
        if status >= 500
    )

    top_404_ips = sorted(
        ip_counts_404.items(),
        key=lambda item: (-item[1], item[0])
    )[:3]

    return {
        "requests": len(requests),
        "unique_ips": len({request["ip"] for request in requests}),
        "status_counts": dict(sorted(status_counts.items())),
        "client_errors": client_errors,
        "server_errors": server_errors,
        "top_404_ips": top_404_ips,
    }
# AI Assistance(Chatgpt), checked by me
def incident_timeline(auth_events, web_requests, ips):
    rows = []

    # Add relevant authentication events
    for event in auth_events:
        if event["event"] in ("sudo", "new_user") or event["ip"] in ips:
            rows.append({
                "time": event["ts"],
                "source": "auth",
                "ip": event["ip"] if event["ip"] else "-",
                "activity": event["event"],
                "detail": (
                    event["command"]
                    if event["event"] == "sudo"
                    else event["user"]
                ),
            })

    # Add relevant web requests
    for request in web_requests:
        if request["ip"] in ips:
            rows.append({
                "time": request["ts"],
                "source": "web",
                "ip": request["ip"],
                "activity": f'{request["method"]} {request["status"]}',
                "detail": request["path"],
            })

    # Sort by time; auth comes before web at the same time
    rows.sort(
        key=lambda row: (
            row["time"],
            0 if row["source"] == "auth" else 1
        )
    )

    # Merge consecutive rows with same source, IP and activity
    merged = []

    for row in rows:
        if (
            merged
            and merged[-1]["source"] == row["source"]
            and merged[-1]["ip"] == row["ip"]
            and merged[-1]["activity"] == row["activity"]
        ):
            merged[-1]["last"] = row["time"]
            merged[-1]["count"] += 1
        else:
            merged.append({
                "first": row["time"],
                "last": row["time"],
                "source": row["source"],
                "ip": row["ip"],
                "activity": row["activity"],
                "count": 1,
                "detail": row["detail"],
            })

    return merged
# AI Assistance(Chatgpt), checked by me
def write_timeline(rows, path="out/timeline.csv"):
    import os

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "first",
                "last",
                "source",
                "ip",
                "activity",
                "count",
                "detail",
            ],
        )

        writer.writeheader()

        for row in rows:
            writer.writerow({
                "first": row["first"].strftime("%Y-%m-%d %H:%M:%S"),
                "last": row["last"].strftime("%Y-%m-%d %H:%M:%S"),
                "source": row["source"],
                "ip": row["ip"],
                "activity": row["activity"],
                "count": row["count"],
                "detail": row["detail"],
            })

    return path
# AI Assistance(Chatgpt), checked by me
def main(argv=None):
    auth_events = load_auth()
    web_requests = load_access()

    auth = auth_summary(auth_events)
    web = web_summary(web_requests)

    print(f"Auth events: {len(auth_events)}")
    print(f"Failed: {auth['failed']}")
    print(f"Accepted: {auth['accepted']}")
    print(f"Invalid-user tries: {auth['invalid_user']}")

    print("Top failed IPs:")
    for ip, count in auth["top_failed_ips"]:
        print(f"  {ip}: {count}")

    compromised = compromised_logins(auth_events)

    for item in compromised:
        print(
            f"Compromised: {item['user']} from {item['ip']} "
            f"at {item['ts']} after {item['failures_before']} failures"
        )

    print(f"Web requests: {web['requests']}")
    print(f"Unique IPs: {web['unique_ips']}")
    print(f"4xx: {web['client_errors']}")
    print(f"5xx: {web['server_errors']}")
    print(f"Top 404 IPs: {web['top_404_ips']}")

    ips = ["203.0.113.45", "203.0.113.77"]

    rows = incident_timeline(
        auth_events,
        web_requests,
        ips,
    )

    path = write_timeline(rows)

    print(f"Timeline rows: {len(rows)}")
    print(f"Timeline saved: {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())