#!/usr/bin/env python3
# ============================================================
# NEXTRACE v2.0
# IP INTELLIGENCE & NETWORK CLASSIFICATION
# Author: Farelouzy
# Platform: Linux / Kali / Alpine / Termux
# ============================================================

import os
import re
import json
import socket
import ipaddress
import urllib.request
import urllib.error
from datetime import datetime

# ---------------- TERMINAL COLORS ----------------

R = "\033[91m"
G = "\033[92m"
Y = "\033[93m"
B = "\033[94m"
C = "\033[96m"
M = "\033[95m"
W = "\033[97m"
D = "\033[90m"
RESET = "\033[0m"
BOLD = "\033[1m"

WIDTH = 62


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def line():
    print(D + "━" * WIDTH + RESET)


def info(tag, value, color=C):
    print(f" {color}[{tag:<10}]{RESET} {value}")


def banner():
    clear()

    print(f"""{C}{BOLD}
 ███╗   ██╗███████╗██╗  ██╗████████╗██████╗  █████╗  ██████╗███████╗
 ████╗  ██║██╔════╝╚██╗██╔╝╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝
 ██╔██╗ ██║█████╗   ╚███╔╝    ██║   ██████╔╝███████║██║     █████╗
 ██║╚██╗██║██╔══╝   ██╔██╗    ██║   ██╔══██╗██╔══██║██║     ██╔══╝
 ██║ ╚████║███████╗██╔╝ ██╗   ██║   ██║  ██║██║  ██║╚██████╗███████╗
 ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝
{RESET}
 {M}       IP INTELLIGENCE & NETWORK CLASSIFICATION{RESET}
 {D}              FARELOUZY / NEXTRACE v3.0{RESET}
""")
    line()


# ---------------- IP VALIDATION ----------------

def validate_ip(value):
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def address_type(ip):
    if ip.is_loopback:
        return "LOOPBACK"
    if ip.is_private:
        return "PRIVATE / LOCAL"
    if ip.is_link_local:
        return "LINK-LOCAL"
    if ip.is_multicast:
        return "MULTICAST"
    if ip.is_reserved:
        return "RESERVED"
    if ip.is_unspecified:
        return "UNSPECIFIED"
    return "PUBLIC / GLOBAL"


# ---------------- REVERSE DNS ----------------

def reverse_dns(address):
    try:
        return socket.gethostbyaddr(str(address))[0]
    except (socket.herror, socket.gaierror, OSError):
        return "No PTR record found"


# ---------------- IP INTELLIGENCE API ----------------

def fetch_intelligence(address):
    url = "https://ipwho.is/" + str(address)

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "NEXTRACE/2.0"}
    )

    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode())


# ---------------- ANALYSIS ----------------

def analyze(raw_ip):
    address = validate_ip(raw_ip)

    if not address:
        print(f"\n {R}[!] INVALID IP ADDRESS{RESET}")
        return

    banner()

    print(f"\n {BOLD}{C}TARGET INFORMATION{RESET}")
    line()

    info("TARGET IP", address, G)
    info("VERSION", f"IPv{address.version}")
    info("CATEGORY", address_type(address), Y)

    if not address.is_global:
        print(f"\n {Y}[!] NON-GLOBAL ADDRESS{RESET}")
        print(" This address is not a globally routable IP.")
        print(" External VPN/proxy attribution is unavailable.")
        return

    print(f"\n {BOLD}{C}QUERYING IP INTELLIGENCE DATABASE...{RESET}")

    try:
        data = fetch_intelligence(address)
    except Exception as error:
        print(f"\n {R}[!] INTELLIGENCE QUERY FAILED{RESET}")
        print(f" Reason: {error}")
        return

    if not data.get("success"):
        print(f"\n {R}[!] API ERROR{RESET}")
        print(data.get("message", "Unknown error"))
        return

    # LOCATION
    print(f"\n {BOLD}{C}01 / GEOLOCATION INTELLIGENCE{RESET}")
    line()

    info("COUNTRY", data.get("country", "Unknown"))
    info("REGION", data.get("region", "Unknown"))
    info("CITY", data.get("city", "Unknown"))
    info("CONTINENT", data.get("continent", "Unknown"))

    latitude = data.get("latitude")
    longitude = data.get("longitude")

    if latitude is not None and longitude is not None:
        info("LATITUDE", latitude, G)
        info("LONGITUDE", longitude, G)
        maps_url = f"https://www.google.com/maps?q={latitude},{longitude}"
        info("MAP (EST.)", maps_url, B)
        print(f" {D}Note: derived from IP-to-location data (ISP/network area).{RESET}")
        print(f" {D}This is an approximate area, not the device's real GPS position.{RESET}")
    else:
        info("LATITUDE", "Unknown", Y)
        info("LONGITUDE", "Unknown", Y)

    # NETWORK OWNERSHIP
    print(f"\n {BOLD}{C}02 / NETWORK OWNERSHIP{RESET}")
    line()

    connection = data.get("connection") or {}

    info("ISP", connection.get("isp") or "Unknown")
    info("ORG", connection.get("org") or "Unknown")
    info("ASN", connection.get("asn") or "Unknown")
    info("DOMAIN", connection.get("domain") or "Unknown")
    info("TYPE", data.get("type", "Unknown"))

    # SECURITY INDICATORS
    print(f"\n {BOLD}{C}03 / ANONYMITY & PROXY ANALYSIS{RESET}")
    line()

    security = data.get("security") or {}

    indicators = [
        ("VPN", "vpn"),
        ("PROXY", "proxy"),
        ("TOR", "tor"),
        ("HOSTING", "hosting"),
        ("ANONYMOUS", "anonymous")
    ]

    flagged = []

    for label, key in indicators:
        value = security.get(key)

        if value is True:
            status = f"{R}DETECTED{RESET}"
            flagged.append(label)
        elif value is False:
            status = f"{G}NOT FLAGGED{RESET}"
        else:
            status = f"{Y}UNKNOWN{RESET}"

        info(label, status)

    # REVERSE DNS
    print(f"\n {BOLD}{C}04 / REVERSE DNS ANALYSIS{RESET}")
    line()

    hostname = reverse_dns(address)
    info("PTR RECORD", hostname, G if hostname != "No PTR record found" else Y)

    # FINAL CLASSIFICATION
    print(f"\n {BOLD}{C}05 / INTELLIGENCE CLASSIFICATION{RESET}")
    line()

    if flagged:
        print(f" {R}{BOLD}NETWORK INDICATORS DETECTED{RESET}")
        info("INDICATORS", ", ".join(flagged), Y)

        if "HOSTING" in flagged:
            info("ASSESSMENT", "Hosting / datacenter association", Y)

        if any(x in flagged for x in ("VPN", "PROXY", "TOR")):
            info("ASSESSMENT", "Anonymity infrastructure indicated", Y)

    elif all(security.get(key) is False
             for key in ("vpn", "proxy", "tor", "hosting")):
        print(f" {G}{BOLD}NO KNOWN ANONYMITY INDICATOR FLAGGED{RESET}")
        info("ASSESSMENT", "No listed infrastructure indicator", G)

    else:
        print(f" {Y}{BOLD}INCONCLUSIVE CLASSIFICATION{RESET}")
        info("ASSESSMENT", "Insufficient security intelligence", Y)

    print(f"\n {Y}[!] IMPORTANT{RESET}")
    print(" Classification is based on third-party IP intelligence.")
    print(" A negative result does not prove an original device IP.")
    print(" NAT, residential proxies and unlisted VPNs may be missed.")
    print(" Geolocation (including latitude/longitude) is an estimate")
    print(" derived from IP-to-location data, not an exact device location.")

    print(f"\n {D}Database: ipwho.is")
    print("Scan:", datetime.now().strftime("%Y-%m-%d %H:%M:%S"), RESET)

    line()


# ---------------- MAIN MENU ----------------

def main():
    while True:
        banner()

        print(f"""
 {W}[01]{RESET} Analyze IP Address
 {W}[02]{RESET} About NEXTRACE
 {W}[00]{RESET} Exit
""")

        line()

        choice = input(f"\n {G}NEXTRACE{RESET} {D}::{RESET} ").strip()

        if choice == "1" or choice == "01":
            print()
            target = input(
                f" {C}ENTER TARGET IP ADDRESS{RESET} {D}>>{RESET} "
            ).strip()

            if not target:
                print(f"\n {R}[!] INPUT CANNOT BE EMPTY{RESET}")
                input("\n Press ENTER to continue...")
                continue

            analyze(target)
            input("\n Press ENTER to return to menu...")

        elif choice == "2" or choice == "02":
            banner()
            print(f"""
 {C}NEXTRACE v2.0{RESET}

 Network Forensics & IP Intelligence System

 Developed by Farelouzy.

 Analyze IP classifications, network ownership,
 anonymity indicators and reverse DNS information.

 Intelligence provider: ipwho.is
""")
            line()
            input("\n Press ENTER to return...")

        elif choice == "0" or choice == "00":
            print(f"\n {G}[+] NEXTRACE TERMINATED{RESET}")
            break

        else:
            print(f"\n {R}[!] INVALID MENU OPTION{RESET}")
            input(" Press ENTER to continue...")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n {Y}[!] SESSION INTERRUPTED{RESET}")
