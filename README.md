# Network Sniffer by 0ctopu3

> **Python + Scapy Network Traffic Analyzer**

A lightweight command-line network sniffer built with Python and Scapy for real-time packet capture, traffic analysis, statistics, and multi-format export.

---

## ✨ Features

- 📡 Real-time network packet capture
- 🌐 IPv4 and IPv6 support
- 🔎 TCP, UDP, ICMP, DNS, HTTP and HTTPS filtering
- 🚦 TCP flag detection
- 🧭 IPv6 Next Header detection
- 📍 Source and destination IP/port analysis
- 📦 Packet and payload size analysis
- 📊 Capture statistics
- 🔝 Top Talkers
- 🎯 Top Destinations
- 🔗 Top Conversations
- ⏱️ Exact packet-count capture
- ♾️ Continuous capture with `Ctrl+C`
- 💾 PCAP export for Wireshark
- 📄 CSV, JSON and TXT reports
- 🖥️ Interactive CLI interface
- 🔧 Windows Npcap support

---

## 🛠️ Technologies

| Technology | Purpose |
|---|---|
| Python | Application development |
| Scapy | Packet capture and analysis |
| Npcap | Windows packet capture |
| Wireshark | PCAP analysis |

---

## 📋 Requirements

- Python 3.x
- Scapy
- Npcap *(Windows)*

---

## 🚀 Installation

### 1. Clone the repository

```bash
git clone https://github.com/0ctopu3/CodeAlpha_NetworkSniffer.git
cd CodeAlpha_NetworkSniffer
```

### 2. Create a virtual environment (Optional)

**Windows:**

```powershell
python -m venv .venv
```

Activate it:

```powershell
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install -r requirements.txt
```

Or install Scapy directly:

```powershell
python -m pip install scapy
```

### 4. Verify Scapy

```powershell
python -c "from scapy.all import sniff; print('Scapy installed successfully')"
```

Expected output:

```text
Scapy installed successfully
```

---

## 🪟 Windows Setup

Windows packet capture requires **Npcap**.

After installing Npcap, verify that Scapy can detect available interfaces:

```powershell
python -c "from scapy.all import get_working_ifaces; print(get_working_ifaces())"
```

If packet capture requires elevated privileges, run the terminal with appropriate permissions.

---

## ▶️ Usage

Start the interactive interface:

```powershell
python sniffer.py
```

The application provides the following filters:

```text
1. All Traffic
2. TCP
3. UDP
4. ICMP
5. DNS
6. HTTP
7. HTTPS
```

---

## 💻 Command-Line Usage

### Capture 20 packets

```powershell
python sniffer.py --count 20
```

### Continuous capture

```powershell
python sniffer.py --count 0
```

Stop continuous capture with:

```text
Ctrl+C
```

### TCP traffic

```powershell
python sniffer.py --filter tcp --count 20
```

### UDP traffic

```powershell
python sniffer.py --filter udp --count 20
```

### ICMP / ICMPv6 traffic

```powershell
python sniffer.py --filter "icmp or icmp6" --count 20
```

### DNS traffic

```powershell
python sniffer.py --filter "port 53" --count 20
```

### UDP DNS

```powershell
python sniffer.py --filter "udp port 53" --count 20
```

### HTTP traffic

```powershell
python sniffer.py --filter "tcp port 80" --count 20
```

### HTTPS traffic

```powershell
python sniffer.py --filter "tcp port 443" --count 20
```

### Select a network interface

```powershell
python sniffer.py --interface "INTERFACE_NAME" --count 20
```

Example:

```powershell
python sniffer.py --interface "INTERFACE_NAME" --count 20
```

### Interface + TCP filter

```powershell
python sniffer.py --interface "INTERFACE_NAME" --filter tcp --count 20
```

### Interface + DNS filter

```powershell
python sniffer.py --interface "INTERFACE_NAME" --filter "udp port 53" --count 20
```

### Skip the save prompt

```powershell
python sniffer.py --count 20 --no-save
```

### Display help

```powershell
python sniffer.py --help
```

### Display version

```powershell
python sniffer.py --version
```

---

## 📚 Command Reference

| Command | Description |
|---|---|
| `python sniffer.py` | Start interactive mode |
| `python sniffer.py --count 20` | Capture 20 packets |
| `python sniffer.py --count 0` | Continuous capture |
| `python sniffer.py --filter tcp --count 20` | Capture TCP traffic |
| `python sniffer.py --filter udp --count 20` | Capture UDP traffic |
| `python sniffer.py --filter "icmp or icmp6" --count 20` | Capture ICMP traffic |
| `python sniffer.py --filter "port 53" --count 20` | Capture DNS traffic |
| `python sniffer.py --filter "tcp port 80" --count 20` | Capture HTTP traffic |
| `python sniffer.py --filter "tcp port 443" --count 20` | Capture HTTPS traffic |
| `python sniffer.py --interface "INTERFACE_NAME" --count 20` | Select interface |
| `python sniffer.py --no-save` | Skip save prompt |
| `python sniffer.py --help` | Display CLI help |
| `python sniffer.py --version` | Display application version |

---

## 🔍 Packet Analysis

The analyzer displays useful packet information including:

- Source IP address
- Destination IP address
- Source port
- Destination port
- Protocol
- TCP flags
- Packet length
- Payload availability
- DNS information
- IPv6 Next Header

### Example

```text
## #001 TCP   IPv4 571 bytes

Source               192.168.1.14:54009
Destination          20.42.65.88:443
Protocol Info        TCP data
TCP Flags            PSH, ACK
Payload              Available (517 bytes)
```

---

## 📊 Statistics

After a capture, the analyzer provides:

- Total packets
- IPv4 / IPv6 packets
- TCP / UDP / ICMP / Other packets
- Total bytes
- Payload bytes
- Minimum packet size
- Maximum packet size
- Average packet size
- Packets per second
- Bytes per second
- Top Talkers
- Top Destinations
- Top Conversations
- IPv6 Next Header statistics

---

## 💾 Export

Captured traffic can be exported in multiple formats:

| Format | Use |
|---|---|
| PCAP | Wireshark / tshark |
| CSV | Excel / data analysis |
| JSON | Scripts / automation |
| TXT | Human-readable reports |

PCAP files can be opened directly in Wireshark for deeper packet analysis.

---

## 🖥️ Example

```text
NETWORK SNIFFER BY 0CTOPU3
Python + Scapy Network Traffic Analyzer  v1.0

CAPTURE FILTER

1. All Traffic
2. TCP
3. UDP
4. ICMP
5. DNS
6. HTTP
7. HTTPS
```

---

## 🔐 Security & Privacy

This tool is intended for:

- Cybersecurity learning
- Network security research
- Authorized network monitoring
- Controlled laboratory environments

Only capture network traffic on systems and networks that you own or have explicit permission to monitor.

HTTPS/TLS application traffic is not decrypted by this tool.

---

## 📁 Project Structure

```text
CodeAlpha_NetworkSniffer/
│
├── sniffer.py
├── README.md
├── requirements.txt
├── .gitignore
└── captures/
    └── .gitkeep
```

---

## 🎓 CodeAlpha Internship

Developed as part of the **CodeAlpha Cyber Security Internship**.

**Basic Network Sniffer**

---

## 👨‍💻 Author

GitHub: [@0ctopu3](https://github.com/0ctopu3)

---

## 📄 License

This project is licensed under the **MIT License**.