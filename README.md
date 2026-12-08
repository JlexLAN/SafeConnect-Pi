
# SafeConnect-Pi

## Local-First DNS Filtering and Monitoring for Home Network Safety

SafeConnect-Pi is a Raspberry Pi/Linux-based DNS filtering and monitoring prototype.

It uses `dnsmasq` as a local DNS resolver, Python for blocklist generation and DNS log parsing, SQLite for local event storage, and a Flask dashboard for monitoring and management.

The system is designed for local-first home deployment: DNS activity is processed and stored locally, with no cloud analytics, no external telemetry, and no third-party browsing-history upload.

---

# Features

- Local DNS filtering using `dnsmasq`
- Raspberry Pi home-network deployment
- Filtering mode and Monitoring mode
- Blocklist and whitelist management
- Automatic blocklist updates
- Google SafeSearch enforcement
- YouTube Restricted Mode enforcement
- IPv4 and IPv6 block responses
- SQLite DNS activity logging
- Flask dashboard
- Active device view
- Recent DNS activity
- Recent blocked activity
- Top requested and blocked domains
- Blocked-category indicators
- Dashboard authentication and session timeout
- DNS noise filtering and summary normalisation
- systemd services and timers
- dnsmasq log rotation
- SQLite database cleanup

---

# Operating Modes

| Mode | Behaviour |
|---|---|
| Filtering | Matching domains are blocked by returning neutral DNS responses such as `0.0.0.0` or `::`. |
| Monitoring | Matching domains are logged as `would_block`, but the DNS request is allowed to resolve normally. |

Monitoring mode is useful during setup because it allows filtering impact to be reviewed before enforcement.

---

# Technology Stack

| Component | Technology |
|---|---|
| Hardware | Raspberry Pi 4/5 recommended |
| OS | Ubuntu Server LTS |
| DNS | dnsmasq |
| Backend | Python 3 |
| Dashboard | Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite3 |
| Automation | systemd services and timers |
| Log management | logrotate |
| Blocklists | HaGeZi DNS blocklists |

Raspberry Pi Zero-class boards are not recommended for the full dashboard, parser and blocklist-management workflow.

---

# Final Tested Blocklist Configuration

The final Raspberry Pi deployment used a stable family-focused set of lists.

## Enabled

```text
pro.txt
fake.txt
anti.piracy.txt
gambling.txt
````

## Disabled

```text
hoster.txt
tif.txt
```

In the tested Raspberry Pi deployment, the final active configuration produced approximately 258,640 blocked domains.

The large `tif.txt` threat feed was tested and increased the active blocklist to over 2.3 million domains, but this caused memory pressure on the Raspberry Pi when the parser loaded the metadata map. It was disabled in the final configuration to prioritise stability.

---

# Blocked Category Indicators

Dashboard blocked-domain categories are source-level indicators:

| Category | Meaning                                                                                    |
| -------- | ------------------------------------------------------------------------------------------ |
| General  | Broad protection, including ads, tracking, telemetry and privacy-related domains           |
| Scam     | Fake, scam or misleading domains                                                           |
| Piracy   | Piracy or illegal streaming-related domains                                                |
| Gambling | Gambling-related domains                                                                   |
| Threat   | Supported by the code, but the large threat feed is disabled in the final Pi configuration |

These are not intended to be perfect forensic classifications of every individual domain.

---

# Project Structure

```text
SafeConnect-Pi/
│
├── app/
│   ├── app.py                # Flask dashboard
│   ├── blocklist_manager.py  # blocklists, whitelist, SafeSearch, safe deployment
│   ├── common.py             # shared paths, database schema, settings, helpers
│   └── __init__.py
│
├── scripts/
│   ├── parse_dnsmasq_log.py
│   ├── auto_update_blocklists.py
│   ├── suggest_noise_domains.py
│   └── maintenance/
│       └── cleanup_dns_db.py
│
├── static/
│   ├── css/
│   └── js/
│
├── templates/
│
├── tests/                    # pytest test suite
│
├── blocklists/
│   ├── sources.json          # local runtime file, not committed
│   ├── whitelist.json        # local runtime file, not committed
│   └── generated/            # generated dnsmasq files, not committed
│
├── data/
│   ├── auth.json             # local sensitive file, not committed
│   ├── dns_logs.db           # local SQLite database, not committed
│   ├── noise_patterns.json   # local dashboard tuning, not committed
│   ├── safesearch_state.json
│   ├── system_mode.json
│   ├── settings.json         # optional local settings (home subnets), not committed
│   ├── secret_key            # created automatically if no key is set, not committed
│   └── device_aliases.json   # optional local aliases, not committed
│
├── wsgi.py                   # gunicorn entry point
├── requirements.txt
├── requirements-dev.txt      # test tools
├── README.md
└── .gitignore
```

---

# Raspberry Pi Deployment Guide

The tested deployment used Ubuntu Server LTS on a Raspberry Pi connected by Ethernet to the home router.

Use placeholders below:

```text
<PI_LAN_IP>       Raspberry Pi LAN IP address
<HOME_SUBNET>     Home subnet, for example 192.168.0.0/24
<PROJECT_PATH>    Path to the cloned repository
<USERNAME>        Linux user running the project
```

Example project path:

```text
/home/<USERNAME>/SafeConnect-Pi
```

---

## 1. Install packages

```bash
sudo apt update
sudo apt install -y git python3-venv python3-pip dnsmasq sqlite3 curl dnsutils logrotate acl
```

Optional diagnostics:

```bash
sudo apt install -y tcpdump arp-scan nmap
```

---

## 2. Clone the repository

```bash
cd ~
git clone https://github.com/JlexLAN/SafeConnect-Pi.git
cd SafeConnect-Pi
git branch
```

Use the `main` branch for deployment.

---

## 3. Create Python environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Check:

```bash
which python
python --version
```

---

## 4. Create required local directories

```bash
mkdir -p data
mkdir -p blocklists/generated
```

### Home network subnets (optional)

The dashboard shows devices with private addresses (192.168.x.x, 10.x.x.x, 172.16-31.x.x and IPv6 local addresses) by default, so it works on most home networks without changes. To limit it to your own subnet, create `data/settings.json`:

```bash
cp data/settings.example.json data/settings.json
nano data/settings.json   # set "lan_subnets", for example ["<HOME_SUBNET>"]
```

---

## 5. Create local runtime files

These files are intentionally not committed to GitHub.

### `data/system_mode.json`

```bash
cat > data/system_mode.json <<'EOF'
{
  "mode": "filtering"
}
EOF
```

### `data/safesearch_state.json`

```bash
cat > data/safesearch_state.json <<'EOF'
{
  "enabled": true,
  "google": {
    "enabled": true
  },
  "youtube": {
    "enabled": true,
    "level": "moderate"
  },
  "updated_at": null
}
EOF
```

### `data/noise_patterns.json`

```bash
cp data/noise_patterns.example.json data/noise_patterns.json
```

### `blocklists/whitelist.json`

```bash
cat > blocklists/whitelist.json <<'EOF'
[]
EOF
```

### `blocklists/sources.json`

```bash
cat > blocklists/sources.json <<'EOF'
[
  {
    "id": "hagezi-pro",
    "source": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/pro.txt",
    "format": "dnsmasq",
    "enabled": true,
    "pending_update": true
  },
  {
    "id": "hagezi-fake",
    "source": "https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/dnsmasq/fake.txt",
    "format": "dnsmasq",
    "enabled": true,
    "pending_update": true
  },
  {
    "id": "hagezi-anti-piracy",
    "source": "https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/dnsmasq/anti.piracy.txt",
    "format": "dnsmasq",
    "enabled": true,
    "pending_update": true
  },
  {
    "id": "hagezi-gambling",
    "source": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/dnsmasq/gambling.txt",
    "format": "dnsmasq",
    "enabled": true,
    "pending_update": true
  },
  {
    "id": "hagezi-hoster",
    "source": "https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/dnsmasq/hoster.txt",
    "format": "dnsmasq",
    "enabled": false,
    "pending_update": false
  },
  {
    "id": "hagezi-tif",
    "source": "https://raw.githubusercontent.com/hagezi/dns-blocklists/refs/heads/main/dnsmasq/tif.txt",
    "format": "dnsmasq",
    "enabled": false,
    "pending_update": false
  }
]
EOF
```

Validate:

```bash
python3 -m json.tool data/system_mode.json
python3 -m json.tool data/safesearch_state.json
python3 -m json.tool blocklists/sources.json
python3 -m json.tool blocklists/whitelist.json
```

---

# Dashboard Authentication

Create:

```text
data/auth.json
```

Generate a password hash:

```bash
python3 - <<'PY'
from werkzeug.security import generate_password_hash

username = "Safe_admin"
password = input("Enter dashboard password: ")

print()
print("{")
print(f'  "username": "{username}",')
print(f'  "password_hash": "{generate_password_hash(password)}"')
print("}")
PY
```

Copy the generated JSON into:

```bash
nano data/auth.json
chmod 600 data/auth.json
```

Expected format:

```json
{
  "username": "Safe_admin",
  "password_hash": "scrypt:..."
}
```

### Session secret

The dashboard signs its login cookie with a secret key. On first start it creates a random key in `data/secret_key` (readable only by `<USERNAME>`). You can set your own instead with the `SAFECONNECT_SECRET_KEY` environment variable. There is no built-in default key.

### Login protection

* Five failed logins from one address within 15 minutes block further attempts from that address for the rest of the 15 minutes.
* Every form and dashboard action carries a CSRF token, so other websites cannot make changes through a logged-in browser.
* Sessions end after 15 minutes without activity.

The dashboard is served over plain HTTP on the home network. To use HTTPS, add `--certfile` and `--keyfile` to the gunicorn command (a self-signed certificate is fine for home use) and set `Environment=SAFECONNECT_HTTPS=1` in the dashboard service.

---

# dnsmasq Configuration

Ubuntu Server may already use `systemd-resolved` on port 53.

Check:

```bash
sudo ss -ltnup | grep ':53'
```

If `systemd-resolved` is using port 53, edit:

```bash
sudo nano /etc/systemd/resolved.conf
```

Set:

```text
DNSStubListener=no
```

Restart:

```bash
sudo systemctl restart systemd-resolved
```

If required, replace `/etc/resolv.conf` with upstream DNS servers:

```bash
sudo rm -f /etc/resolv.conf
sudo nano /etc/resolv.conf
```

Example:

```text
nameserver 1.1.1.1
nameserver 8.8.8.8
```

Use your preferred or ISP-provided upstream DNS servers.

---

## Create SafeConnect-Pi dnsmasq config

Create:

```bash
sudo nano /etc/dnsmasq.d/safeconnect-base.conf
```

Example:

```conf
# SafeConnect-Pi baseline dnsmasq configuration

interface=eth0
bind-interfaces

no-resolv
server=1.1.1.1
server=8.8.8.8

# Do not forward lookups for private addresses or plain names upstream
domain-needed
bogus-priv

# "extra" adds a serial number to every log line, so the parser can match
# each answer to the exact query and device that asked for it
log-queries=extra
log-facility=/var/log/dnsmasq.log

local-service
```

The generated blocklist and SafeSearch files are installed into `/etc/dnsmasq.d/` by SafeConnect-Pi, and Ubuntu's dnsmasq loads everything in that folder. Do not also point `conf-file=` at the files in `blocklists/generated/`, or the blocklist is loaded twice.

Test:

```bash
sudo dnsmasq --test
sudo systemctl restart dnsmasq
systemctl status dnsmasq --no-pager -l
```

Test DNS:

```bash
dig @127.0.0.1 google.com
dig @<PI_LAN_IP> google.com
```

---

# Restricted Sudoers

The updater needs to copy generated dnsmasq files and restart dnsmasq. To avoid running the full updater as root, add restricted sudoers entries.

Create:

```bash
sudo visudo -f /etc/sudoers.d/safeconnect-pi
```

Add, replacing `<USERNAME>` and `<PROJECT_PATH>`:

```text
<USERNAME> ALL=(root) NOPASSWD: /usr/bin/cp <PROJECT_PATH>/blocklists/generated/safeconnect_blocklist.conf /etc/dnsmasq.d/safeconnect_blocklist.conf
<USERNAME> ALL=(root) NOPASSWD: /usr/bin/cp <PROJECT_PATH>/blocklists/generated/safeconnect_safesearch.conf /etc/dnsmasq.d/safeconnect_safesearch.conf
<USERNAME> ALL=(root) NOPASSWD: /usr/sbin/dnsmasq --test
<USERNAME> ALL=(root) NOPASSWD: /usr/bin/systemctl restart dnsmasq
```

Set permissions:

```bash
sudo chmod 440 /etc/sudoers.d/safeconnect-pi
```

Test:

```bash
sudo -n dnsmasq --test
```

### How deployment stays safe

When a configuration is applied (from the dashboard or the daily timer), SafeConnect-Pi:

1. Syntax-checks each new file on its own, without root.
2. Copies the files into `/etc/dnsmasq.d/` and runs `dnsmasq --test` on the full configuration.
3. Restarts dnsmasq only if the test passes. If any step fails, the last configuration that worked is copied back, so a reboot never starts dnsmasq with a broken file.

The dashboard and the timer share a lock file (`data/.deploy.lock`), so they never write the same files at the same time.

### Security note

The files copied into `/etc/dnsmasq.d/` are written by `<USERNAME>`, and dnsmasq reads its configuration as root. Anyone who can run commands as `<USERNAME>` can therefore change the dnsmasq configuration. Use a dedicated account for SafeConnect-Pi, keep the dashboard on your home network only, and use a strong dashboard password.

---

# Generate and Deploy Blocklists

From the project directory:

```bash
cd <PROJECT_PATH>
source venv/bin/activate
python3 scripts/auto_update_blocklists.py
```

After a successful run, check:

```bash
cat data/deployment_status.json
ls -lh blocklists/generated/
```

---

# systemd Services and Timers

## Dashboard service

Create:

```bash
sudo nano /etc/systemd/system/safeconnect-dashboard.service
```

```ini
[Unit]
Description=SafeConnect-Pi Flask dashboard
After=network-online.target dnsmasq.service
Wants=network-online.target

[Service]
Type=simple
User=<USERNAME>
WorkingDirectory=<PROJECT_PATH>
ExecStart=<PROJECT_PATH>/venv/bin/gunicorn --workers 1 --threads 4 --bind 0.0.0.0:5000 wsgi:app
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Enable:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now safeconnect-dashboard.service
systemctl status safeconnect-dashboard.service --no-pager -l
```

Dashboard:

```text
http://<PI_LAN_IP>:5000
```

---

## Parser service and timer

Create:

```bash
sudo nano /etc/systemd/system/safeconnect-parser.service
```

```ini
[Unit]
Description=SafeConnect-Pi DNS log parser
After=dnsmasq.service
Requires=dnsmasq.service

[Service]
Type=oneshot
User=<USERNAME>
WorkingDirectory=<PROJECT_PATH>
ExecStartPre=+/usr/bin/setfacl -m u:<USERNAME>:r /var/log/dnsmasq.log
ExecStart=<PROJECT_PATH>/venv/bin/python <PROJECT_PATH>/scripts/parse_dnsmasq_log.py
```

Create:

```bash
sudo nano /etc/systemd/system/safeconnect-parser.timer
```

```ini
[Unit]
Description=Run SafeConnect-Pi DNS parser every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
Unit=safeconnect-parser.service

[Install]
WantedBy=timers.target
```

Enable:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now safeconnect-parser.timer
```

---

## Blocklist update service and timer

Create:

```bash
sudo nano /etc/systemd/system/safeconnect-blocklist-update.service
```

```ini
[Unit]
Description=SafeConnect-Pi blocklist update
After=network-online.target dnsmasq.service
Wants=network-online.target

[Service]
Type=oneshot
User=<USERNAME>
WorkingDirectory=<PROJECT_PATH>
ExecStart=<PROJECT_PATH>/venv/bin/python <PROJECT_PATH>/scripts/auto_update_blocklists.py
```

Create:

```bash
sudo nano /etc/systemd/system/safeconnect-blocklist-update.timer
```

```ini
[Unit]
Description=Run SafeConnect-Pi blocklist update daily

[Timer]
OnBootSec=10min
OnCalendar=daily
Persistent=true
Unit=safeconnect-blocklist-update.service

[Install]
WantedBy=timers.target
```

Enable:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now safeconnect-blocklist-update.timer
```

---

## Database cleanup service and timer

Create:

```bash
sudo nano /etc/systemd/system/safeconnect-db-cleanup.service
```

```ini
[Unit]
Description=SafeConnect-Pi DNS database cleanup

[Service]
Type=oneshot
User=<USERNAME>
WorkingDirectory=<PROJECT_PATH>
ExecStart=<PROJECT_PATH>/venv/bin/python <PROJECT_PATH>/scripts/maintenance/cleanup_dns_db.py
```

Create:

```bash
sudo nano /etc/systemd/system/safeconnect-db-cleanup.timer
```

```ini
[Unit]
Description=Run SafeConnect-Pi DNS database cleanup daily

[Timer]
OnCalendar=daily
Persistent=true
Unit=safeconnect-db-cleanup.service

[Install]
WantedBy=timers.target
```

Enable:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now safeconnect-db-cleanup.timer
```

---

# dnsmasq Log Rotation

Create:

```bash
sudo nano /etc/logrotate.d/safeconnect-dnsmasq
```

Add:

```conf
/var/log/dnsmasq.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
    su root root
}
```

Test:

```bash
sudo logrotate -d /etc/logrotate.d/safeconnect-dnsmasq
```

---

# Optional Local Hostname

To access the dashboard as:

```text
http://safeconnect-pi:5000
```

create:

```bash
sudo nano /etc/dnsmasq.d/safeconnect-local-name.conf
```

Add:

```conf
host-record=safeconnect-pi,<PI_LAN_IP>
```

Then:

```bash
sudo dnsmasq --test
sudo systemctl restart dnsmasq
```

From a client using SafeConnect-Pi DNS:

```bash
nslookup safeconnect-pi
```

---

# Router Configuration

To use SafeConnect-Pi for the whole home network, configure the router DHCP settings to advertise the Pi as the DNS server:

```text
Router DHCP DNS server: <PI_LAN_IP>
```

Renew the DHCP lease on client devices.

On Windows:

```powershell
ipconfig /release
ipconfig /renew
ipconfig /flushdns
ipconfig /all
```

Confirm the DNS server is `<PI_LAN_IP>`.

---

# Validation Tests

## Allowed domain

```bash
dig @<PI_LAN_IP> open.ac.uk
```

Expected: normal DNS response.

## Blocked domain

```bash
dig @<PI_LAN_IP> 0--0.info
```

Expected:

```text
0.0.0.0
```

## IPv6 blocked response

```bash
dig @<PI_LAN_IP> AAAA 0--0.info
```

Expected:

```text
::
```

## Google SafeSearch

```bash
dig @<PI_LAN_IP> google.com
```

Expected:

```text
216.239.38.120
```

IPv6 lookups must also be answered locally, otherwise IPv6 devices bypass SafeSearch:

```bash
dig @<PI_LAN_IP> AAAA www.google.com
```

Expected: Google's SafeSearch IPv6 address (or `::`), not a normal Google address. Other Google services keep working because only the exact search hostnames are redirected:

```bash
dig @<PI_LAN_IP> mail.google.com
```

Expected: normal DNS response.

## YouTube Restricted Mode

```bash
dig @<PI_LAN_IP> youtube.com
dig @<PI_LAN_IP> www.youtube.com
```

Expected:

```text
216.239.38.119
```

## Parser check

```bash
sudo systemctl start safeconnect-parser.service
systemctl status safeconnect-parser.service --no-pager -l
```

## Recent database rows

```bash
sqlite3 data/dns_logs.db "SELECT timestamp, client_ip, domain, action, block_category, block_source FROM dns_events ORDER BY id DESC LIMIT 10;"
```

---

# Running the Tests

The test suite runs on any Linux or macOS machine with Python 3.10 or newer; it does not need a Raspberry Pi. Tests that run dnsmasq's syntax check are skipped if dnsmasq is not installed.

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest
```

The same tests run on GitHub Actions for every push and pull request.

---

# Final Service Check

```bash
systemctl status dnsmasq --no-pager -l
systemctl status safeconnect-dashboard.service --no-pager -l
systemctl status safeconnect-parser.timer --no-pager -l
systemctl status safeconnect-blocklist-update.timer --no-pager -l
systemctl status safeconnect-db-cleanup.timer --no-pager -l
systemctl list-timers | grep safeconnect
```

---

# Known Limitations

* Browser and operating-system DNS caching can delay visible SafeSearch changes.
* SafeSearch is enforced for google.com, google.es and google.co.uk and for YouTube. Other Google country domains and other search engines are not covered.
* SafeSearch stays active in Monitoring mode; Monitoring mode only affects the blocklists.
* Browser DNS-over-HTTPS may bypass local DNS filtering unless managed separately.
* Unmanaged IPv6 DNS can bypass filtering if the router advertises external IPv6 DNS servers.
* The Raspberry Pi becomes a single DNS dependency if no fallback DNS is configured.
* Very large blocklists can exceed Raspberry Pi/parser memory limits.
* Blocked categories are source-level indicators, not exact per-domain classifications.
* Exact-domain dashboard noise filtering does not scale perfectly on busy home networks.
* The dashboard is primarily desktop-oriented, although mobile browser use is supported.

---

# Future Enhancements

Possible future work includes:

* firewall rules to prevent DNS bypass
* DNS-over-HTTPS detection or blocking
* Unbound recursive DNS integration
* improved automatic device naming
* improved domain/service grouping
* more efficient metadata storage for very large blocklists
* streaming parser design to reduce RAM usage
* improved mobile dashboard layout
* optional reporting/export features
* hardware watchdog support

---

# Licence

Licence selection is still under consideration.

At present, this repository is provided for educational and demonstration purposes.

---

# Author

JlexLAN

```
```
