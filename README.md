# recon.py - Modular OSINT Recon Tool

A lightweight, modular OSINT tool built for Termux on Android.
No exotic dependencies. Just Python, requests, and colorama.

---

## Installation (Termux)

```bash
# Update packages
pkg update && pkg upgrade

# Install Python
pkg install python

# Install dependencies
pip install requests colorama

# Clone or copy the tool
mkdir ~/recon-tool && cd ~/recon-tool
# (paste or copy recon.py and config.json here)

# Make it executable (optional)
chmod +x recon.py
```

---

## Configuration

Edit `config.json` to store your API keys so you don't have to pass them every time:

```json
{
  "hibp_key":  "your_haveibeenpwned_key",
  "phone_key": "your_abstractapi_key"
}
```

Get your keys here:
- HIBP (email breach): https://haveibeenpwned.com/API/Key ($3.50/month)
- AbstractAPI (phone): https://www.abstractapi.com/phone-validation-api (free tier available)

---

## Usage

### General syntax

```bash
python recon.py <module> <target> [options]
```

### Module 1: Username Enumeration

Check a username across 25+ platforms in real time.

```bash
python recon.py username johndoe
python recon.py username johndoe --output results.txt
```

**Example output:**

```
  [+] GitHub               FOUND    https://github.com/johndoe
  [-] Reddit               Not found
  [+] Dev.to               FOUND    https://dev.to/johndoe
  [?] Instagram            ERROR: Timeout
  ...

  Summary for 'johndoe'
  Found   : 7
  Not found: 16
  Errors  : 2
```

---

### Module 2: Email Breach Checker

Check an email against HaveIBeenPwned v3.

```bash
python recon.py email user@example.com --api-key YOUR_KEY
python recon.py email user@example.com  # uses config.json
python recon.py email user@example.com --output breaches.txt
```

**Example output:**

```
  ● Adobe
    Domain      : adobe.com
    Date        : 2013-10-04
    Accounts    : 152,445,165
    Data leaked : Email addresses, Password hints, Passwords, Usernames
    Description : In October 2013, 153 million Adobe accounts were breached...
```

---

### Module 3: Phone Number Lookup

Look up carrier, country, and line type for a phone number.

```bash
python recon.py phone +14155551234 --api-key YOUR_KEY
python recon.py phone +447911123456  # uses config.json
python recon.py phone +14155551234 --output phone_result.txt
```

**Example output:**

```
  Number (intl)  : +1 415-555-1234
  Number (local) : (415) 555-1234
  Valid          : YES
  Country        : United States (US)
  Location       : California
  Carrier        : AT&T
  Line type      : mobile
```

---

## Saving Output

Any module supports `--output filename.txt`:

```bash
python recon.py username target --output ~/storage/downloads/report.txt
```

Results are appended, so you can run multiple modules to the same file.

---

## Notes

- Some platforms (Instagram, TikTok) aggressively block scrapers. Results may vary.
- Twitter/X frequently changes its behavior for unauthenticated requests.
- The tool adds a small delay between username checks to avoid rate limiting.
- All requests use a realistic Android mobile User-Agent.

---

## Legal

This tool is for educational use and authorized investigations only.
Do not use it to investigate people without their consent or a lawful basis.
The developer assumes no responsibility for misuse.
