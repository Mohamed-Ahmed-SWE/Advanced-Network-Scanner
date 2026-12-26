# Advanced Network Scanner

![Vulnerabilities found in a test network](docs/screenshots/vulnerabilities.png)

An advanced network scanning and security auditing tool with an integrated AI assistant. This application is designed for educational purposes and authorized security testing, providing detailed insights into network devices, open ports, and potential vulnerabilities.

---

## 🌟 Key Features

-   **Comprehensive Network Discovery:** Utilizes ARP scans to quickly and reliably find all active devices on your local network.
-   **Detailed Host Information:** Gathers IP address, MAC address, hostname, OS guess, and MAC vendor for each device.
-   **Advanced Port Scanning:** Leverages Nmap to perform service detection (`-sV`) and OS detection (`-O`) on discovered hosts. **Stop Scan** ends a scan at any time.
-   **Vulnerability Assessment:** Identifies common security misconfigurations and high-risk open ports with clear severity ratings and recommendations.
-   **AI-Powered Analysis:** Integrates with Google's Gemini AI to provide context-aware analysis of scan results and answer network security questions.
-   **Professional User Interface:** A clean, multi-tabbed GUI built with CustomTkinter, featuring:
    -   A dedicated sidebar for scan configuration.
    -   Organized tabs for Devices, Ports, and Vulnerabilities.
    -   A real-time logging window for monitoring scan progress.
    -   An interactive AI chat interface.
-   **Data Export:** Allows you to save complete scan results to a JSON or text file for documentation or further analysis.
-   **Auto-Network Detection:** Automatically identifies the local network range to simplify the scanning process.

---

## 📸 Screenshots

These pictures come from a test network made of fake devices on one computer.

| Devices | Open ports |
|---|---|
| ![Devices](docs/screenshots/devices.png) | ![Ports](docs/screenshots/ports.png) |

| Network summary | Logs |
|---|---|
| ![Network map](docs/screenshots/network-map.png) | ![Logs](docs/screenshots/logs.png) |

---

## 🧭 How it works

```mermaid
flowchart LR
    A[You choose a network<br>and a scan type] --> B[Find devices<br>ARP with Scapy]
    B --> C[Scan ports and services<br>Nmap]
    C --> D[Check risky ports<br>severity and advice]
    D --> E[Tables, summary<br>and export]
    E -.optional.-> F[AI Assistant<br>Gemini]
```

| Scan type | What it does |
|---|---|
| Network Discovery | Finds the devices on the network |
| Port Scan | Also finds the open ports you chose |
| Service Detection | Also finds services on the 1,000 most common ports, and guesses the OS |
| Vulnerability Scan | Port scan, then checks the open ports against a list of risky services |
| Full Scan | Everything: ports, services, OS and vulnerabilities |

**Good to know**

- The scanner finds devices only on a network this computer is connected to.
- The vulnerability check looks at which risky services are open. It does not try to attack them, so a result means "check this", not "this was hacked".
- Scan results stay on your computer. If you turn on the AI Assistant, your question and a summary of the scan (IP addresses, OS, vendors, serious findings) are sent to Google Gemini.

---

## ⚖️ Disclaimer & Ethical Use Policy

This software is provided for educational purposes, ethical security testing, and academic research **ONLY**.

-   **DO NOT USE THIS TOOL ON ANY NETWORK OR SYSTEM YOU DO NOT OWN OR HAVE EXPLICIT, WRITTEN PERMISSION TO TEST.**
-   Unauthorized scanning of networks is illegal and can lead to severe legal consequences.
-   The authors and contributors of this software accept **NO liability** for any damage, data loss, or legal issues caused by the use or misuse of this tool.

By using this software, you agree that you are solely responsible for your actions and for complying with all applicable local, state, and federal laws.

---

## 🛠️ Setup & Installation

### Prerequisites

-   Python 3.8+
-   **Nmap:** This tool relies on Nmap for its scanning capabilities. You **must** install Nmap and ensure it is in your system's PATH.
    -   [Download Nmap](https://nmap.org/download.html)
    -   On Windows, keep **Npcap** selected in the Nmap installer. The scanner needs it to find devices.

### Install

```bash
git clone https://github.com/Mohamed-Ahmed-SWE/Advanced-Network-Scanner.git
cd Advanced-Network-Scanner
pip install -r requirements.txt
```

### Run

Scanning needs administrator rights.

**Windows** (open the terminal with *Run as administrator*):

```powershell
python "Network Scanner.py"
```

**Linux:**

```bash
sudo apt install nmap python3-tk
sudo python3 "Network Scanner.py"
```

If you installed the libraries in a virtual environment, use its Python: `sudo venv/bin/python "Network Scanner.py"`.

### AI Assistant (optional)

Copy `.env.example` to `.env` and write your Gemini key in it. Everything else works without a key.

> The AI Assistant still uses older Gemini models and Google's old library, so it may not answer until it is updated.

---

## ✅ Tests

```bash
python -m unittest discover -s tests
```

The tests use fake devices and never scan a real network. GitHub runs them on every push.

---

## 📁 Files

| File | What it is |
|---|---|
| `Network Scanner.py` | The program |
| `tests/` | Automatic tests |
| `requirements.txt` | The libraries it needs |
| `.env.example` | Where to put the AI key |
| `docs/` | Pictures |

---

## 📄 License

[MIT](LICENSE) © Mohamed Ahmed
