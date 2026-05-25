# SafeConnect-Pi

## A Local DNS Filtering and Monitoring System for Child Online Safety

SafeConnect-Pi is a prototype local-first DNS filtering and monitoring system developed for an academic cybersecurity project. It is designed to demonstrate how a Raspberry Pi or Linux server can provide DNS-based filtering, local activity monitoring, and privacy-preserving dashboard visibility for home networks.

The system operates as a local-first DNS gateway using `dnsmasq`, combining content filtering, malicious domain blocking, SafeSearch enforcement, monitoring, and a local web dashboard — all without sending browsing activity or analytics to external cloud services.

SafeConnect-Pi was developed as part of an Open University TM470 final-year computing and IT project focused on practical cybersecurity implementation, network services, and secure systems design.

---

# Project Goals

SafeConnect-Pi was designed to address several common issues with existing parental-control and DNS-filtering systems:

- cloud dependency and privacy concerns
- lack of transparency in filtering decisions
- limited educational feedback
- overly complex enterprise-focused tools
- subscription-based filtering services
- limited visibility into local network DNS activity

The project aims to provide a transparent, locally controlled, and educational alternative suitable for home deployment on low-cost hardware such as the Raspberry Pi.

---

# Core Features

## DNS Filtering and Protection

- DNS-based filtering using `dnsmasq`
- Local-first filtering architecture
- Malware, phishing, adult-content, tracking, gambling, piracy, and social-media protection categories
- SafeSearch enforcement for supported platforms
- Filtering and Monitoring operational modes
- Whitelist support
- Dynamic blocklist management
- Automatic blocklist updates

---

## Monitoring and Dashboard

Local Flask-based dashboard providing:

- recent DNS activity
- blocked DNS activity
- top requested domains
- active device monitoring
- blocked domain categorisation
- filtering status visibility
- deployment/update status
- DNS activity reset controls
- noise filtering for dashboard readability

---

## Security Features

- local authentication system
- protected dashboard/API routes
- session timeout handling
- security response headers
- configuration validation before deployment
- dnsmasq configuration testing prior to restart

---

## Privacy and Transparency

SafeConnect-Pi was intentionally designed to prioritise local control and transparency:

- all logs stored locally
- no cloud analytics
- no external telemetry
- no third-party user tracking
- transparent filtering logic
- visible blocked-domain explanations

---

# Technology Stack

| Component | Technology |
|---|---|
| Hardware Target | Raspberry Pi 4/5 2GB RAM recommended as a minimum |
    Raspberry Pi 3 may be suitable for reduced or experimental deployments |
    Raspberry Pi Zero-class boards are not recommended for the full SafeConnect-Pi feature set |
| DNS Filtering | dnsmasq |
| Backend | Python 3 |
| Dashboard | Flask |
| Frontend | HTML / CSS / JavaScript |
| Database | SQLite3 |
| Automation | systemd services and timers |
| Operating System | Ubuntu Server LTS |
| Blocklists | hagezi, StevenBlack, oisd, URLHaus, PhishTank and others |

---

# Current System Features

The current prototype includes:

- dnsmasq live filtering integration
- Flask dashboard
- SQLite DNS event logging
- SafeSearch enforcement
- filtering and monitoring modes
- blocklist management interface
- whitelist management
- automated blocklist updating
- DNS log parsing automation
- active device detection
- multi-client testing
- dashboard metric filtering
- noise reduction system
- deployment status tracking
- session authentication and timeout protection

---

# Project Structure

```text
SafeConnect-Pi/
│
├── app/
│   ├── app.py
│   ├── blocklist_manager.py
│   └── __init__.py
│
├── scripts/
│   ├── parse_dnsmasq_log.py
│   ├── auto_update_blocklists.py
│   └── suggest_noise_domains.py
│
├── static/
│   ├── css/
│   └── js/
│
├── templates/
│
├── blocklists/
│
├── data/
│
├── logs/
│
├── server_configs/
│   └── dnsmasq_example/
│
├── requirements.txt
├── README.md
└── .gitignore
```

---

# Installation (Development Environment)

## Clone the repository

```bash
git clone https://github.com/JlexLAN/TM470_SafeConnect-Pi.git
cd TM470_SafeConnect-Pi
```

---

## Create Python virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

---

## Install dependencies

```bash
pip install -r requirements.txt
```

---

## Create required local configuration files


Create required local runtime files:

```bash
cp data/noise_patterns.example.json data/noise_patterns.json
```

The authentication file must be created manually for protected dashboard access:

data/auth.json

---

## Run the Flask dashboard

```bash
python3 app/app.py
```

Dashboard will typically be available at:

```text
http://<server-ip>:5000
```

---

# dnsmasq Integration

SafeConnect-Pi integrates with `dnsmasq` using generated configuration files.

Typical deployment includes:

```text
/etc/dnsmasq.d/safeconnect_blocklist.conf
/etc/dnsmasq.d/safeconnect_safesearch.conf
```

Before restarting dnsmasq:

```bash
sudo dnsmasq --test
```

Then restart:

```bash
sudo systemctl restart dnsmasq
```

Example configurations are provided in:

```text
server_configs/dnsmasq_example/
```

---

# Automated Services

The project supports automation using systemd services and timers.

Current automation includes:

- DNS log parsing
- automatic blocklist updating

---

# Testing

Testing performed during development included:

- multi-client DNS filtering validation
- Ubuntu and Windows client testing
- SafeSearch enforcement testing
- blocked-domain validation
- dashboard authentication testing
- session timeout testing
- duplicate-event handling
- dashboard consistency validation
- DNS noise filtering validation
- security header validation

Testing was performed in isolated local environments in accordance with Open University ethical guidelines.

---

# Known Limitations

Current limitations include:

- browser and OS DNS caching may delay SafeSearch changes
- IPv6 DNS behaviour may bypass filtering if not properly configured
- blocklist updates currently regenerate full configurations
- dashboard noise filtering still requires manual review of suggested domains
- no full DNS-over-HTTPS blocking implementation yet

These areas are planned as future enhancements.

---

# Future Enhancements

Planned or proposed future improvements include:

- Raspberry Pi hardware deployment
- firewall-based DNS bypass prevention
- DNS-over-HTTPS detection/blocking
- Unbound recursive DNS integration
- hardware watchdog integration
- improved noise auto-classification
- faster incremental configuration updates
- enhanced reporting and analytics
- optional parental notification features

---

# Academic Context

This project was developed as part of the Open University TM470 Computing and IT project module.

The project focuses on:

- cybersecurity implementation
- DNS security concepts
- secure systems design
- network services
- local-first privacy design
- software integration
- operational testing and evaluation

---

# Licence

Licence selection is still under consideration.

At present, this repository is provided for educational and demonstration purposes.

---

# Author

JlexLAN  
BSc Cyber Security (Open University)

---