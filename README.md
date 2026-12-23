# NEXTRACE

### Network Forensics & IP Intelligence System

<p align="center">
  <b>NETWORK ANALYSIS • IP CLASSIFICATION • DNS INTELLIGENCE</b>
</p>

NEXTRACE is a lightweight Python-based network intelligence analyzer designed to inspect network interfaces, public IP addresses, DNS resolvers, proxy configurations, VPN-like interfaces, and routing information.

Designed for Linux distributions and Android Termux.

---

## Features

- Local IPv4 and IPv6 detection
- Public IP detection using multiple external services
- DNS resolver analysis
- Domain DNS resolution
- Proxy environment detection
- VPN-like interface identification
- Default routing analysis
- Network intelligence summary
- Terminal-based colored interface
- Lightweight Python implementation

---

## Supported Platforms

| Platform | Support |
|---|---|
| Kali Linux | Supported |
| Debian | Supported |
| Ubuntu | Supported |
| Alpine Linux | Supported |
| Arch Linux | Supported |
| Fedora | Supported |
| Termux Android | Supported |

---

## Requirements

- Python 3.8 or newer
- Internet connection for public IP detection
- `iproute2` recommended for interface and routing inspection

NEXTRACE primarily uses Python standard library modules.

---

# Installation Guide

## 1. Kali Linux

Update system packages:

```bash
sudo apt update && sudo apt upgrade -y
```

Install dependencies:

```bash
sudo apt install -y python3 python3-pip git iproute2
```

Clone repository:

```bash
git clone https://github.com/farelouzy-io/nextrace.git
```

Enter directory:

```bash
cd nextrace
```

Run:

```bash
python3 nextrace.py
```

Domain analysis:

```bash
python3 nextrace.py example.com
```

---

## 2. Debian / Ubuntu

Update packages:

```bash
sudo apt update
```

Install dependencies:

```bash
sudo apt install -y python3 python3-pip git iproute2
```

Clone repository:

```bash
git clone https://github.com/farelouzy-io/nextrace.git
cd nextrace
```

Run:

```bash
python3 nextrace.py
```

---

## 3. Alpine Linux

Update package repositories:

```bash
sudo apk update
```

Install dependencies:

```bash
sudo apk add python3 py3-pip git iproute2
```

Clone repository:

```bash
git clone https://github.com/farelouzy-io/nextrace.git
cd nextrace
```

Run:

```bash
python3 nextrace.py
```

**Note:** Alpine Linux uses BusyBox and may have a minimal environment. Some network inspection features depend on available `iproute2` utilities and system permissions.

---

## 4. Arch Linux

Update system:

```bash
sudo pacman -Syu
```

Install dependencies:

```bash
sudo pacman -S python python-pip git iproute2
```

Clone repository:

```bash
git clone https://github.com/farelouzy-io/nextrace.git
cd nextrace
```

Run:

```bash
python nextrace.py
```

---

## 5. Fedora Linux

Update system:

```bash
sudo dnf upgrade --refresh
```

Install dependencies:

```bash
sudo dnf install python3 python3-pip git iproute
```

Clone repository:

```bash
git clone https://github.com/farelouzy-io/nextrace.git
cd nextrace
```

Run:

```bash
python3 nextrace.py
```

---

## 6. Termux (Android)

Update Termux:

```bash
pkg update && pkg upgrade -y
```

Install dependencies:

```bash
pkg install python git iproute2 -y
```

Clone repository:

```bash
git clone https://github.com/farelouzy-io/nextrace.git
cd nextrace
```

Run:

```bash
python nextrace.py
```

---

# Usage

### Basic Network Scan

```bash
python3 nextrace.py
```

On Termux:

```bash
python nextrace.py
```

### Domain DNS Analysis

```bash
python3 nextrace.py example.com
```

---

# Scan Modules

| Module | Description |
|---|---|
| Local Interface | Detect local IP addresses |
| Public IP | Identify externally visible IP |
| DNS Resolver | Inspect configured DNS servers |
| Proxy Analysis | Inspect proxy environment variables |
| VPN Analysis | Identify VPN-like interfaces |
| Routing | Inspect default network route |
| DNS Lookup | Resolve domain addresses |
| Intelligence Summary | Display network observations |

---

# Understanding IP Classification

| Address Type | Meaning |
|---|---|
| Local IP | Address assigned to a local network interface |
| Public IP | Address observed by external IP services |
| DNS Resolver IP | Address of a DNS resolver |
| Resolved IP | Address returned by DNS lookup |
| Proxy Endpoint | Configured proxy server |
| VPN Interface | Network interface associated with VPN technology |

A DNS-resolved IP is the address of a destination host, not the original IP of a visitor.

---

# Limitations

NEXTRACE cannot guarantee identification of a device's original IP address behind third-party network infrastructure.

- NAT can conceal individual device addresses.
- VPN services can conceal the originating public IP.
- Proxy chains may contain multiple intermediate servers.
- Tor can conceal the originating network address.
- DNS resolver information does not establish device identity.
- VPN interface detection does not prove an active VPN connection.
- Transparent proxies may not appear in environment variables.

Results are network observations, not definitive identity attribution.

---

# Privacy & Authorization

Use NEXTRACE only on devices and networks you own or are authorized to inspect.

Do not use network observations to make unsupported identity or location claims.

---

# Project Information

| Information | Details |
|---|---|
| Project | NEXTRACE |
| Version | 1.0 |
| Author | Farelouzy |
| Language | Python |
| Interface | ANSI Terminal |
| Platforms | Linux / Android Termux |

---

# License

For educational and authorized network analysis purposes.

Copyright (c) Farelouzy. All rights reserved.