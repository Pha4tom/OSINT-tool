#!/usr/bin/env python3
"""
recon.py - Modular OSINT Reconnaissance Tool
Designed to run on Termux (Android/ARM) with minimal dependencies.
Dependencies: requests, colorama (pip install requests colorama)
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime

import requests
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

# ─────────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────────

CONFIG_FILE = os.path.join(os.path.dirname(__file__), "config.json")

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 12; Pixel 6) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/112.0.0.0 Mobile Safari/537.36"
    )
}

REQUEST_TIMEOUT = 10  # seconds


# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

def load_config() -> dict:
    """Load API keys from config.json if it exists."""
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            print(f"{Fore.YELLOW}[!] Could not parse config.json, ignoring it.")
    return {}


def banner():
    """Print the startup banner."""
    print(f"""
{Fore.CYAN}{Style.BRIGHT}
 ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
 ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
 ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
 ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
 ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
 ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
{Style.RESET_ALL}
{Fore.WHITE} Modular OSINT Recon Tool  |  Termux-Compatible
{Fore.YELLOW} Use responsibly. Only investigate what you have permission to.
{Style.RESET_ALL}
""")


def save_output(filepath: str, content: str):
    """Append a string to the output file."""
    with open(filepath, "a", encoding="utf-8") as f:
        f.write(content + "\n")


def section_header(title: str) -> str:
    """Return a formatted section header string."""
    bar = "─" * 50
    return f"\n{Fore.CYAN}{Style.BRIGHT}{bar}\n  {title}\n{bar}{Style.RESET_ALL}"


# ─────────────────────────────────────────────
#  MODULE 1: USERNAME ENUMERATION
# ─────────────────────────────────────────────

# Each entry: (display_name, url_template, check_method, check_value)
# check_method: "status_code" | "content"
# check_value:  for status_code -> expected HTTP code (int)
#               for content    -> string that appears ONLY when profile exists

USERNAME_SITES = [
    ("GitHub",       "https://github.com/{u}",                        "status_code", 200),
    ("Reddit",       "https://www.reddit.com/user/{u}",               "status_code", 200),
    ("Twitter/X",    "https://twitter.com/{u}",                       "status_code", 200),
    ("Instagram",    "https://www.instagram.com/{u}/",                "content",     '"owner":{"id"'),
    ("TikTok",       "https://www.tiktok.com/@{u}",                   "content",     '"uniqueId":"{u}"'),
    ("Twitch",       "https://www.twitch.tv/{u}",                     "status_code", 200),
    ("YouTube",      "https://www.youtube.com/@{u}",                  "status_code", 200),
    ("Pinterest",    "https://www.pinterest.com/{u}/",                "status_code", 200),
    ("Snapchat",     "https://www.snapchat.com/add/{u}",              "status_code", 200),
    ("LinkedIn",     "https://www.linkedin.com/in/{u}",               "status_code", 200),
    ("Dev.to",       "https://dev.to/{u}",                            "status_code", 200),
    ("Medium",       "https://medium.com/@{u}",                       "status_code", 200),
    ("Keybase",      "https://keybase.io/{u}",                        "status_code", 200),
    ("Pastebin",     "https://pastebin.com/u/{u}",                    "status_code", 200),
    ("Hackernews",   "https://news.ycombinator.com/user?id={u}",      "content",     "created:"),
    ("GitLab",       "https://gitlab.com/{u}",                        "status_code", 200),
    ("Bitbucket",    "https://bitbucket.org/{u}/",                    "status_code", 200),
    ("Steam",        "https://steamcommunity.com/id/{u}",             "content",     "steamid"),
    ("Roblox",       "https://www.roblox.com/user.aspx?username={u}", "content",     "ProfileUserId"),
    ("Replit",       "https://replit.com/@{u}",                       "status_code", 200),
    ("Codecademy",   "https://www.codecademy.com/profiles/{u}",       "status_code", 200),
    ("Imgur",        "https://imgur.com/user/{u}",                    "status_code", 200),
    ("Mastodon",     "https://mastodon.social/@{u}",                  "status_code", 200),
    ("Tumblr",       "https://{u}.tumblr.com",                        "status_code", 200),
    ("Flickr",       "https://www.flickr.com/people/{u}/",            "status_code", 200),
]


def check_username_on_site(site: tuple, username: str) -> dict:
    """
    Check a single site for a username.
    Returns a dict with keys: name, url, found, error
    """
    name, url_template, method, value = site
    url = url_template.replace("{u}", username)

    result = {"name": name, "url": url, "found": False, "error": None}

    try:
        resp = requests.get(
            url,
            headers=DEFAULT_HEADERS,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True
        )

        if method == "status_code":
            result["found"] = (resp.status_code == value)
        elif method == "content":
            check_str = value.replace("{u}", username)
            result["found"] = (check_str in resp.text)

    except requests.exceptions.Timeout:
        result["error"] = "Timeout"
    except requests.exceptions.ConnectionError:
        result["error"] = "Connection error"
    except requests.exceptions.RequestException as e:
        result["error"] = str(e)

    return result


def run_username_enum(username: str, output_file: str = None):
    """Run username enumeration across all configured sites."""
    print(section_header(f"USERNAME ENUMERATION: {username}"))

    found_count = 0
    not_found_count = 0
    error_count = 0

    for site in USERNAME_SITES:
        result = check_username_on_site(site, username)

        name = result["name"]
        url  = result["url"]

        if result["error"]:
            line = f"  {Fore.YELLOW}[?] {name:<20} ERROR: {result['error']}"
            error_count += 1
        elif result["found"]:
            line = f"  {Fore.GREEN}[+] {name:<20} FOUND    {Fore.WHITE}{url}"
            found_count += 1
        else:
            line = f"  {Fore.RED}[-] {name:<20} Not found"
            not_found_count += 1

        print(line)

        if output_file:
            if result["error"]:
                status = "ERROR"
            elif result["found"]:
                status = "FOUND"
            else:
                status = "NOT FOUND"
            save_output(output_file, f"[{status}] {name}: {url}")

        # Small delay to avoid hammering servers
        time.sleep(0.2)

    summary = (
        f"\n{Fore.CYAN}{'─'*50}\n"
        f"  Summary for '{username}'\n"
        f"  {Fore.GREEN}Found    : {found_count}\n"
        f"  {Fore.RED}Not found: {not_found_count}\n"
        f"  {Fore.YELLOW}Errors   : {error_count}\n"
        f"{Fore.CYAN}{'─'*50}{Style.RESET_ALL}"
    )
    print(summary)

    if output_file:
        save_output(output_file, f"\nSummary: Found={found_count} NotFound={not_found_count} Errors={error_count}")


# ─────────────────────────────────────────────
#  MODULE 2: EMAIL BREACH CHECKER
#  Uses BreachDirectory via RapidAPI (free tier)
#  Get key at: https://rapidapi.com/rohan-patra/api/breachdirectory
# ─────────────────────────────────────────────

BREACHDIR_BASE = "https://breachdirectory.p.rapidapi.com/"


def run_email_breach(email: str, api_key: str, output_file: str = None):
    """
    Check an email against BreachDirectory via RapidAPI.
    Requires a free RapidAPI key with BreachDirectory subscribed.
    """
    print(section_header(f"EMAIL BREACH CHECK: {email}"))

    if not api_key:
        print(f"{Fore.RED}[!] No API key provided. Pass it with --api-key or set 'hibp_key' in config.json")
        print(f"{Fore.YELLOW}    Get a free key at: https://rapidapi.com/rohan-patra/api/breachdirectory")
        return

    headers = {
        **DEFAULT_HEADERS,
        "x-rapidapi-key":  api_key,
        "x-rapidapi-host": "breachdirectory.p.rapidapi.com"
    }

    params = {
        "func": "auto",
        "term": email
    }

    try:
        resp = requests.get(
            BREACHDIR_BASE,
            headers=headers,
            params=params,
            timeout=REQUEST_TIMEOUT
        )

        if resp.status_code == 401:
            print(f"{Fore.RED}[!] Unauthorized. Check your RapidAPI key.")
            return

        if resp.status_code == 403:
            print(f"{Fore.RED}[!] Forbidden. Make sure you subscribed to BreachDirectory on RapidAPI.")
            return

        if resp.status_code == 429:
            print(f"{Fore.RED}[!] Rate limited. Wait a moment and try again.")
            return

        if resp.status_code == 400:
            print(f"{Fore.RED}[!] Bad request. Check the email address format.")
            return

        if resp.status_code != 200:
            print(f"{Fore.RED}[!] Unexpected HTTP status: {resp.status_code}")
            return

        data = resp.json()

        # API returns {"success": true/false, "result": [...]}
        if not data.get("success"):
            msg = data.get("message", "Unknown error from API")
            print(f"{Fore.RED}[!] API error: {msg}")
            return

        results = data.get("result", [])

        if not results:
            print(f"{Fore.GREEN}[+] {email} was not found in any known breaches.")
            if output_file:
                save_output(output_file, f"Email {email}: No breaches found.")
            return

        print(f"{Fore.RED}[!] {email} found in {len(results)} breach(es):\n")

        for breach in results:
            # Pull source name from sources list
            sources  = breach.get("sources", [])
            source   = sources[0] if sources else "Unknown"
            has_pwd  = breach.get("has_password", False)
            password = breach.get("password", None)  # may be hashed/partial
            sha1     = breach.get("sha1", None)

            print(f"  {Fore.YELLOW}{Style.BRIGHT}● {source}{Style.RESET_ALL}")
            print(f"    {Fore.WHITE}Source      : {source}")
            print(f"    Has password: {Fore.RED}{'Yes' if has_pwd else 'No'}{Fore.WHITE}")

            if password:
                print(f"    Password    : {Fore.RED}{password}{Fore.WHITE}")
            if sha1:
                print(f"    SHA1        : {sha1}")
            print()

            if output_file:
                save_output(output_file, f"Breach: {source} | Has password: {has_pwd}")

    except requests.exceptions.Timeout:
        print(f"{Fore.RED}[!] Request timed out.")
    except requests.exceptions.RequestException as e:
        print(f"{Fore.RED}[!] Request failed: {e}")
    except (ValueError, KeyError) as e:
        print(f"{Fore.RED}[!] Failed to parse API response: {e}")


# ─────────────────────────────────────────────
#  MODULE 3: PHONE NUMBER LOOKUP
#  Uses AbstractAPI (free tier: 250 lookups/month)
#  Get key at: https://www.abstractapi.com/phone-validation-api
# ─────────────────────────────────────────────

PHONEVALIDATE_BASE = "https://phonevalidation.abstractapi.com/v1/"


def run_phone_lookup(phone: str, api_key: str = None, output_file: str = None):
    """
    Validate and look up a phone number using AbstractAPI.
    Phone should be in international format, e.g. +14155551234
    """
    print(section_header(f"PHONE NUMBER LOOKUP: {phone}"))

    # Normalize: strip spaces and dashes
    phone_clean = phone.replace(" ", "").replace("-", "")
    if not phone_clean.startswith("+"):
        print(f"{Fore.YELLOW}[!] Tip: Provide number in international format, e.g. +14155551234")

    if not api_key:
        print(f"{Fore.RED}[!] No API key provided. Pass it with --api-key or set 'phone_key' in config.json")
        print(f"{Fore.YELLOW}    Get a free key at: https://www.abstractapi.com/phone-validation-api")
        return

    params = {
        "api_key": api_key,
        "phone":   phone_clean.lstrip("+")
    }

    try:
        resp = requests.get(
            PHONEVALIDATE_BASE,
            params=params,
            headers=DEFAULT_HEADERS,
            timeout=REQUEST_TIMEOUT
        )

        if resp.status_code == 401:
            print(f"{Fore.RED}[!] Invalid API key.")
            return

        if resp.status_code == 429:
            print(f"{Fore.RED}[!] Rate limit hit. Try again later.")
            return

        if resp.status_code != 200:
            print(f"{Fore.RED}[!] API error: HTTP {resp.status_code}")
            return

        data = resp.json()

        is_valid  = data.get("valid", False)
        country   = data.get("country", {})
        location  = data.get("location", "Unknown")
        carrier   = data.get("carrier", "Unknown")
        line_type = data.get("type", "Unknown")
        fmt       = data.get("format", {})
        intl_fmt  = fmt.get("international", phone_clean)
        local_fmt = fmt.get("local", phone_clean)

        valid_color = Fore.GREEN if is_valid else Fore.RED
        valid_str   = "YES" if is_valid else "NO"

        print(f"  {Fore.WHITE}Number (intl)  : {intl_fmt}")
        print(f"  Number (local) : {local_fmt}")
        print(f"  Valid          : {valid_color}{valid_str}{Fore.WHITE}")
        print(f"  Country        : {country.get('name', 'Unknown')} ({country.get('code', '?')})")
        print(f"  Location       : {location}")
        print(f"  Carrier        : {Fore.CYAN}{carrier}{Fore.WHITE}")
        print(f"  Line type      : {Fore.CYAN}{line_type}{Style.RESET_ALL}")
        print()

        if output_file:
            save_output(output_file, (
                f"Phone: {intl_fmt} | Valid: {valid_str} | "
                f"Country: {country.get('name','?')} | Carrier: {carrier} | Type: {line_type}"
            ))

    except requests.exceptions.Timeout:
        print(f"{Fore.RED}[!] Request timed out.")
    except requests.exceptions.RequestException as e:
        print(f"{Fore.RED}[!] Request failed: {e}")
    except (KeyError, ValueError) as e:
        print(f"{Fore.RED}[!] Failed to parse API response: {e}")


# ─────────────────────────────────────────────
#  ARGUMENT PARSING
# ─────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recon.py",
        description="Modular OSINT Recon Tool",
        formatter_class=argparse.RawTextHelpFormatter
    )

    subparsers = parser.add_subparsers(dest="module", help="Module to run")

    # username
    p_user = subparsers.add_parser("username", help="Check username across social platforms")
    p_user.add_argument("target", help="Username to search for")
    p_user.add_argument("--output", "-o", metavar="FILE", help="Save results to a text file")

    # email
    p_email = subparsers.add_parser("email", help="Check email against BreachDirectory")
    p_email.add_argument("target", help="Email address to check")
    p_email.add_argument("--api-key", "-k", metavar="KEY", help="RapidAPI key (or set hibp_key in config.json)")
    p_email.add_argument("--output", "-o", metavar="FILE", help="Save results to a text file")

    # phone
    p_phone = subparsers.add_parser("phone", help="Look up phone number info")
    p_phone.add_argument("target", help="Phone number in international format (e.g. +14155551234)")
    p_phone.add_argument("--api-key", "-k", metavar="KEY", help="AbstractAPI key (or set phone_key in config.json)")
    p_phone.add_argument("--output", "-o", metavar="FILE", help="Save results to a text file")

    return parser


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    banner()
    config = load_config()
    parser = build_parser()
    args = parser.parse_args()

    if not args.module:
        parser.print_help()
        sys.exit(0)

    output_file = getattr(args, "output", None)
    if output_file:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        save_output(output_file, f"=== recon.py | {timestamp} | module: {args.module} ===\n")

    if args.module == "username":
        run_username_enum(args.target, output_file)

    elif args.module == "email":
        api_key = args.api_key or config.get("hibp_key")
        run_email_breach(args.target, api_key, output_file)

    elif args.module == "phone":
        api_key = args.api_key or config.get("phone_key")
        run_phone_lookup(args.target, api_key, output_file)


if __name__ == "__main__":
    main()

