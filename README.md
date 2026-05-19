# Recon.py

Lightweight modular OSINT reconnaissance tool built for Termux and low-resource environments.

Designed to run cleanly on Android using Python with minimal dependencies.

## Features

- Username enumeration across 25+ platforms
- Email breach lookup
- Phone number intelligence lookup
- Config-based API key storage
- Colored terminal output
- Output logging to text files
- Minimal dependencies
- Termux compatible

---

## Requirements

- Python 3.8+
- Termux (recommended)
- Internet connection

### Python dependencies

```bash
pip install requests colorama
```

---

## Installation (Termux)

```bash
pkg update && pkg upgrade

pkg install python git

git clone https://github.com/Pha4tom/OSINT-tool.git

cd OSINT-tool

pip install requests colorama
```

Optional:

```bash
chmod +x recon.py
```

---

## Configuration

Create a `config.json` file:

```json
{
  "hibp_key": "YOUR_RAPIDAPI_KEY",
  "phone_key": "YOUR_ABSTRACTAPI_KEY"
}
```

Example template:

```bash
cp config.example.json config.json
```

---

## API Providers

### BreachDirectory (RapidAPI)

Used for email breach checks.

- Free tier available
- Requires RapidAPI account

Website:
https://rapidapi.com/rohan-patra/api/breachdirectory

---

### AbstractAPI

Used for phone number intelligence.

- Carrier lookup
- Country detection
- Line type detection

Website:
https://www.abstractapi.com/phone-validation-api

---

# Usage

## General Syntax

```bash
python recon.py <module> <target> [options]
```

---

# Modules

## Username Enumeration

Search usernames across multiple platforms.

### Example

```bash
python recon.py username johndoe
```

Save output:

```bash
python recon.py username johndoe --output results.txt
```

### Supported Platforms

GitHub, Reddit, Twitter/X, Instagram, TikTok, Twitch, YouTube, Pinterest, Snapchat, LinkedIn, Medium, GitLab, Steam, Roblox, Tumblr, and more.

---

## Email Breach Lookup

Check whether an email appears in known breach datasets.

### Example

```bash
python recon.py email user@example.com
```

Using explicit API key:

```bash
python recon.py email user@example.com --api-key YOUR_KEY
```

---

## Phone Number Lookup

Retrieve metadata about a phone number.

### Example

```bash
python recon.py phone +14155551234
```

Save results:

```bash
python recon.py phone +14155551234 --output phone.txt
```

---

## Output Files

All modules support:

```bash
--output filename.txt
```

Example:

```bash
python recon.py username target --output report.txt
```

Results are appended automatically.

---

## Notes

- Some services aggressively rate-limit automated requests.
- Instagram and TikTok detection may occasionally fail.
- Twitter/X changes behavior frequently.
- Mobile User-Agent headers are used by default.
- Small delays are added between requests to reduce rate limiting.

---

## Legal Disclaimer

This tool is intended for:

- Educational purposes
- Authorized investigations
- Defensive security research

Do not use this tool against targets without authorization.

The developer assumes no liability for misuse.

---

## Author

GitHub:
https://github.com/Pha4tom
