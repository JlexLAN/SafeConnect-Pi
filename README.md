# SafeConnect-Pi  
### A Raspberry Pi Network Filter for Protecting Children Online

SafeConnect-Pi is a lightweight, privacy-respecting network filtering system designed to help parents, guardians, and small schools protect children online.  
The system runs on a Raspberry Pi and combines DNS-based content filtering, malicious-site blocking, and a local activity dashboard, all without sending any data to external cloud services.

---

## 🚸 Project Purpose
Children increasingly use internet-connected devices with limited adult supervision. Many families lack the tools needed to block harmful websites, chat rooms, or phishing attempts.  
SafeConnect-Pi provides an affordable, transparent, and local solution to improve online safety.

---

## ✨ Core Features (MVP)
- DNS-based filtering using curated family-safe, malware, phishing, and ad-block lists  
- Local dashboard (Flask/Streamlit) showing:
  - Allowed vs blocked requests  
  - Top domains  
  - Device activity  
- “Study Mode” / Internet pause feature  
- Per-device or age-based profile policies  
- Blocking of unsafe chat rooms and social media platforms  
- Privacy-preserving: logs stored locally, no cloud upload  
- Raspberry Pi 4/5 compatible

---

## 🔧 Tech Stack
- **Hardware:** Raspberry Pi 5 (4GB+)  
- **DNS Filtering:** Pi-hole / dnsmasq / AdGuard Home  
- **Backend:** Python 3  
- **Dashboard:** Flask or Streamlit  
- **Database:** SQLite (local-only)  
- **Blocklists:** StevenBlack, oisd, PhishTank, URLHaus etc... 
- **Optional:** Grafana for extended visualisation

---

## 🧩 Project Structure (planned)
```
SafeConnect-Pi/
│
├── dashboard/         # Flask/Streamlit web UI
├── dns-config/        # Pi-hole, dnsmasq or AdGuard configs
├── blocklists/        # Local and custom blocklists
├── scripts/           # Maintenance, updates, utilities
├── data/              # SQLite DB, anonymised logs
├── tests/             # Synthetic traffic & evaluation scripts
└── docs/              # TM470 documentation, diagrams, notes
```

---

## 🚀 Getting Started (development mode)
1. Clone the repository:
   
   git clone https://github.com/<your-username>/SafeConnect-Pi.git
   
2. Install dependencies:
   
   pip install -r requirements.txt
   
3. Run the dashboard:
   
   python dashboard/app.py
  

Pi setup scripts will be added later in the project timeline.

---

## 🧪 Testing
Testing will be performed using:
- Synthetic DNS traffic  
- Safe phishing/malware sample domains  
- Local-only device activity  
- Latency and performance benchmarking  

All testing is performed **in an isolated environment** in compliance with Open University ethical guidelines.

---

## 📜 Licence
Open-source licence will be added once the project direction is finalised.

---

## 📘 TM470 Note
This project forms part of my Open University TM470 final-year project and is designed to demonstrate practical implementation, security awareness, network design, and ethical considerations in a real-world child-safety context.
