# Incident Report

## Summary

I analysed the authentication and web logs from the `pharm-web01` server and found suspicious activity between 17 and 18 November 2026. The main incident involved `203.0.113.45`, which made 41 failed SSH login attempts and then successfully logged in as `backup`. A new `support` account was created, its password was changed, and the web configuration was archived. Earlier, `203.0.113.77` also scanned the website using several suspicious paths.

## Timeline

| Time                         | Source | IP           | Activity | Count | Detail                                        |
| ---------------------------- | ------ | ------------ | -------- | ----: | --------------------------------------------- |
| 2026-11-17 22:14:02–22:14:54 | web    | 203.0.113.77 | GET 404  |    14 | `/.env`                                       |
| 2026-11-17 22:14:58–22:15:06 | web    | 203.0.113.77 | GET 500  |     3 | `/product?id=1%27%20OR%20%271%27=%271`        |
| 2026-11-17 22:15:10–22:15:14 | web    | 203.0.113.77 | GET 400  |     2 | `/static/../../../../etc/passwd`              |
| 2026-11-17 22:15:18–22:19:31 | web    | 203.0.113.77 | GET 200  |     3 | `/search?q=%3Cscript%3Ealert(1)%3C/script%3E` |
| 2026-11-18 02:10:03–02:17:23 | auth   | 203.0.113.45 | failed   |    41 | root                                          |
| 2026-11-18 02:19:07          | auth   | 203.0.113.45 | accepted |     1 | backup                                        |
| 2026-11-18 02:21:40          | auth   | -            | sudo     |     1 | `/usr/sbin/useradd -m -s /bin/bash support`   |
| 2026-11-18 02:21:40          | auth   | -            | new_user |     1 | support                                       |
| 2026-11-18 02:22:05–02:24:10 | auth   | -            | sudo     |     2 | `/usr/bin/passwd support`                     |
| 2026-11-18 02:47:30          | auth   | 203.0.113.45 | accepted |     1 | support                                       |
| 2026-11-18 10:05:12          | auth   | -            | sudo     |     1 | `/usr/bin/systemctl restart nginx`            |

The last row is not part of the attack because it was a normal nginx restart performed by the legitimate `arulselvam` account during regular server activity.

## Impact

The attacker gained SSH access through the `backup` account after repeated failures. They created the `support` account, changed its password, and used sudo to archive `/var/www/shop/config`. This could have exposed application configuration and sensitive information. The web scan also shows attempts to find environment files and test common web attack paths.

## Containment

In the first hour, disable the affected accounts, change their passwords and SSH keys, and block the suspicious external IPs. Preserve the authentication and web logs before making major changes. Check and terminate any active suspicious sessions.

## Eradication and recovery

Remove the unauthorized `support` account after collecting evidence. Check for changed files, SSH keys, scheduled tasks and other persistence. Rotate exposed application secrets and credentials. Inspect the archived configuration and restore the server from a trusted backup if required.

## Lessons learned

Failed logins should be investigated together with what happens after them. A successful login after many failures is much more serious than failed attempts alone. Monitoring should also correlate new accounts, sudo commands and suspicious web requests.
