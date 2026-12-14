# Bug Fixes

## Bug 1 — Padded syslog day parsing

**Problem:**  
Syslog timestamps with a padded day such as `Nov  8 02:10:03` were not parsed correctly because the parser expected exactly one space between fields.

**Fix:**  
Changed the timestamp parsing to use whitespace splitting so both normal and padded days are accepted.

**Test:**  
Verified `Nov 18 02:10:03` and `Nov  8 02:10:03`.

**Commit:** `33d6920`

---

## Bug 2 — Private IP validation

**Problem:**  
The private IP check incorrectly classified some addresses because it only checked whether the address started with certain digits.

**Fix:**  
Implemented validation for the correct RFC 1918 private ranges:

- `10.0.0.0/8`
- `172.16.0.0/12`
- `192.168.0.0/16`

**Test:**  
Verified private addresses and confirmed that `100.64.0.1` and `203.0.113.45` are not classified as private.

**Commit:** `cddf695`

---

## Bug 3 — URL and IP defanging

**Problem:**  
The defang function changed only the first dot in a value.

**Fix:**  
Changed the function to replace all dots with `[.]` and correctly convert `http://` and `https://` to `hxxp://` and `hxxps://`.

**Test:**  
Verified URLs, hostnames and IP addresses.

**Commit:** `7962b57`

---

## Bug 4 — Shannon entropy calculation

**Problem:**  
Shannon entropy was calculated using `log10` instead of the required base-2 logarithm.

**Fix:**  
Changed the calculation to use `math.log2`.

**Test:**  
Verified empty strings, repeated characters, two equally likely symbols and four equally likely symbols.

**Commit:** `dee161d`

---

## Bug 5 — CVSS v3.1 roundup

**Problem:**  
The CVSS roundup function used normal Python rounding instead of rounding upward to one decimal place.

**Fix:**  
Implemented CVSS v3.1 roundup using the smallest one-decimal value greater than or equal to the calculated score.

**Test:**  
Verified values such as `4.02 -> 4.1` and `7.51 -> 7.6`.

**Commit:** `df73233`

---

## Bug 6 — CVSS severity boundaries

**Problem:**  
The CVSS severity function used incorrect boundary conditions for severity categories.

**Fix:**  
Implemented the correct CVSS v3.1 severity ranges:

- `0.0` = None
- `0.1–3.9` = Low
- `4.0–6.9` = Medium
- `7.0–8.9` = High
- `9.0–10.0` = Critical

**Test:**  
Verified the important boundary values from `0.0` through `10.0`.

**Commit:** `ad94f9f`

---

## Test Coverage

A dedicated `test_sec_utils.py` file contains 22 automated tests covering all six bug fixes.

All tests currently pass:

`22 passed`
