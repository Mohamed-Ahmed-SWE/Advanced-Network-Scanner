# Advanced Network Scanner

A desktop program that shows what is on your network and what your computer is doing on it. It finds the devices, checks their open ports, looks up published vulnerabilities, and shows live traffic for each program.

![Devices found on a test network](docs/screenshots/devices.png)

**Use it only on a network you own, or one you have written permission to test.** See the [disclaimer](#disclaimer-and-ethical-use).

## Demo video



https://github.com/user-attachments/assets/618cafa8-1697-4128-ac8b-aa72e234993e



[Watch the demo](docs/demo.mp4) (computer voice and captions). Every device in the video and the pictures is fake.

## Features

| Page | What it does |
|---|---|
| **Traffic** | A live graph of download and upload. The Usage view shows the programs, sites, traffic types and countries that used the data |
| **Devices** | Finds each device and shows its name, maker, type, system and open ports. When the type is only a guess, it says so |
| **Security** | Lists risky open ports and published CVEs for the versions it found, with a severity and advice |
| **Map** | Draws the network. The colour of a device is its highest risk |
| **History** | Keeps finished scans on this computer and shows what changed since the last one |
| **Assistant** | Answers questions about the scan with a local model (Ollama) or Google Gemini |
| **Logs** | Shows each step of the scan |
| **Settings** | Three styles, any main colour, new device alerts and the country list |

It can also repeat a scan every 5, 15 or 30 minutes, show an alert when a new device joins, stop a scan at any time, and save the results as JSON or text.

## Screenshots

| Security | Map |
|---|---|
| ![Risky ports and CVEs](docs/screenshots/security.png) | ![Network map](docs/screenshots/map.png) |

| Traffic usage | New device alert |
|---|---|
| ![Data used by programs, sites and countries](docs/screenshots/usage.png) | ![Alert for a new phone](docs/screenshots/alert.png) |

| History | Assistant |
|---|---|
| ![Changes between two scans](docs/screenshots/history.png) | ![The assistant answers from the scan](docs/screenshots/assistant.png) |

| Settings | Light style |
|---|---|
| ![Settings](docs/screenshots/settings.png) | ![Settings in the light style](docs/screenshots/settings-light.png) |

## How it works

```mermaid
flowchart LR
    A[Choose a network<br>and a scan type] --> B[Find devices<br>ARP, Scapy]
    B --> C[Get names<br>DNS, mDNS, SSDP]
    C --> D[Ports and versions<br>Nmap]
    D --> E[Risky ports<br>and CVEs from NVD]
    E --> F[Devices, Security,<br>Map and History]
    F -.optional.-> G[Assistant<br>Ollama or Gemini]
    H[Network card] --> I[Live traffic<br>per program]
```

| Scan type | What it does |
|---|---|
| Network Discovery | Finds the devices, with their name, maker and type |
| Port Scan | Discovery, then the open ports you chose |
| Service Detection | Discovery, then programs and versions on 1,000 ports, and a guess of the system |
| Vulnerability Scan | Port scan, then risky ports and published CVEs |
| Full Scan | All of the above. The slowest |

**Good to know**

- It finds devices only on a network this computer is connected to.
- It does not attack anything. A finding means "check this", not "this was hacked".
- Scanning your own computer skips its firewall, so a port that looks open there may be closed to other devices.
- The Traffic page measures this computer only, not the other devices.

## Privacy

- Scans, history and settings stay in the `.network-scanner` folder in your user folder.
- CVE lookup sends only the name and version of a program to the [NVD](https://nvd.nist.gov/). You can turn it off.
- The country list is downloaded once and used on your computer. [IP Geolocation by DB-IP](https://db-ip.com).
- With Ollama, the assistant works on your computer. With Gemini, your question and the scan results are sent to Google.

## Run it

You need Python 3.12 and [Nmap](https://nmap.org/download.html). On Windows, keep **Npcap** selected in the Nmap installer.

```bash
git clone https://github.com/Mohamed-Ahmed-SWE/Advanced-Network-Scanner.git
cd Advanced-Network-Scanner
python -m pip install -r requirements.txt
```

**Windows:**

```powershell
python "Network Scanner.py"
```

If Windows says that administrator rights are needed, open the terminal with *Run as administrator*.

**Linux** (reading the network needs root):

```bash
sudo apt install nmap python3-tk
sudo python3 "Network Scanner.py"
```

With a virtual environment, use its Python: `sudo venv/bin/python "Network Scanner.py"`.

### Assistant (optional)

Install [Ollama](https://ollama.com) with any model, or copy `.env.example` to `.env` and write a Gemini key in it. Everything else works without it.

## Tests

```bash
python -m unittest discover -s tests
```

The tests use fake devices. With Nmap installed, one test also scans one port on your own computer. GitHub runs them on every push and checks the libraries for known vulnerabilities.

## Files

| File or folder | What it is |
|---|---|
| `Network Scanner.py` | Starts the program |
| `netscan/` | Scanning, device types, CVEs, traffic, history and the assistant |
| `netscan/ui/` | The window and its pages |
| `tests/` | Automatic tests |
| `.env.example` | Where to put the assistant settings |
| `docs/` | Pictures and the demo video |

## Disclaimer and ethical use

This software is provided for educational purposes, ethical security testing, and academic research **ONLY**.

- **DO NOT USE THIS TOOL ON ANY NETWORK OR SYSTEM YOU DO NOT OWN OR HAVE EXPLICIT, WRITTEN PERMISSION TO TEST.**
- Unauthorized scanning of networks is illegal and can lead to severe legal consequences.
- The authors and contributors of this software accept **NO liability** for any damage, data loss, or legal issues caused by the use or misuse of this tool.

By using this software, you agree that you are solely responsible for your actions and for complying with all applicable local, state, and federal laws.

## License

[MIT](LICENSE) © Mohamed Ahmed
