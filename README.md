# PhishBox

**PhishBox** is a plug-and-play phishing analysis and detection system developed for the Open University TM470 project.

It runs as a self-contained local device (Raspberry Pi or VM) that analyses `.eml` email files and detects phishing-related DNS or HTTP/SNI traffic on the local network.

---

## Features
- Python-based offline email analysis (Flask / Streamlit)
- Local dashboard with results stored in SQLite
- Passive network alert parsing (Suricata / Zeek sample data)
- Safe testing with synthetic datasets

---

## Getting Started
### Prerequisites
- Python 3.10+
- Git
- (optional) Raspberry Pi 4 or Ubuntu VM

### Installation
```bash
git clone https://github.com/JlexLAN/cyber-data-hub.git
cd cyber-data-hub
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

Run
python app.py
# or
streamlit run phishbox_streamlit.py
Open http://127.0.0.1:5000


Project Context
This project forms part of my final Open University module TM470 – The Computing and IT Project, within the Cyber Security pathway.

Author
John Lanigan

