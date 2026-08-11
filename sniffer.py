#!/usr/bin/env python3
"""Network Sniffer by 0ctopu3 - Python + Scapy"""

from scapy.all import (
    AsyncSniffer, wrpcap, IP, IPv6, TCP, UDP, ICMP,
    ICMPv6EchoRequest, ICMPv6EchoReply, DNS, DNSQR, Raw,
    conf, get_working_ifaces
)
from datetime import datetime
from collections import Counter
import argparse, csv, json, os, signal, sys, time, shutil

conf.verb = 0

APP_NAME = "NETWORK SNIFFER BY 0CTOPU3"
APP_VERSION = "v1.0"
try:
    WIDTH = shutil.get_terminal_size(fallback=(100, 24)).columns
except OSError:
    WIDTH = 100

RESET, BOLD = "\033[0m", "\033[1m"
CYAN, BLUE, GREEN = "\033[96m", "\033[94m", "\033[92m"
YELLOW, RED, MAGENTA = "\033[93m", "\033[91m", "\033[95m"
WHITE, GRAY = "\033[97m", "\033[90m"

# key: (bpf_filter, label)
FILTERS = {
    "1": (None, "All Traffic"),
    "2": ("tcp", "TCP"),
    "3": ("udp", "UDP"),
    "4": ("icmp or icmp6", "ICMP"),
    "5": ("port 53", "DNS"),
    "6": ("tcp port 80", "HTTP"),
    "7": ("tcp port 443", "HTTPS"),
}

V6_HEADERS = {
    0: "Hop-by-Hop Options", 6: "TCP", 17: "UDP", 43: "Routing",
    44: "Fragment", 50: "ESP", 51: "AH", 58: "ICMPv6",
    59: "No Next Header", 60: "Destination Options",
}

packet_count = 0
requested_count = 10
total_bytes = 0
total_payload_bytes = 0
payload_packets = 0
ipv4_packets = 0
ipv6_packets = 0
protocol_stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
packet_sizes = []
captured_packets = []
top_talkers = Counter()
top_destinations = Counter()
top_conversations = Counter()
ipv6_next_headers = Counter()
capture_start = None
capture_end = None
capture_interrupted = False
active_sniffer = None
selected_filter_name = "All Traffic"
selected_interface_name = "Default"

# ---------------- display helpers ----------------

def enable_ansi():
    """Enable ANSI escape codes on Windows terminals."""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        STD_OUTPUT_HANDLE = -11
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        handle = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
    except Exception:
        pass

def clear():
    print("\033[2J\033[H", end="", flush=True)

def bar(ch="="):
    return ch * WIDTH

def banner():
    clear()

    print(f"{CYAN}{bar()}{RESET}")

    print(
        f"{BOLD}{WHITE}"
        f"{APP_NAME.center(WIDTH)}"
        f"{RESET}"
    )

    subtitle = (
        "Python + Scapy Network Traffic Analyzer"
        f"  {APP_VERSION}"
    )

    print(
        f"{GRAY}"
        f"{subtitle.center(WIDTH)}"
        f"{RESET}"
    )

    print(f"{CYAN}{bar()}{RESET}")

def title(text):
    print(f"{CYAN}{bar()}{RESET}")
    print(f"{BOLD}{WHITE}{text.center(WIDTH)}{RESET}")
    print(f"{CYAN}{bar()}{RESET}")

def section(text):
    n = max(1, WIDTH - len(text) - 4)
    print(f"\n{CYAN}{BOLD}-- {text} {bar('-') [:n]}{RESET}")

def status(label, value, color=WHITE):
    print(f"  {GRAY}{label:<20}{RESET} {color}{value}{RESET}")

def pause():
    input(f"\n{GRAY}Press Enter to continue...{RESET}")

# ---------------- key reading (cross-platform, fixed) ----------------

def select_menu(items, screen_title, instruction):
    """Display a numbered menu and return the selected key."""
    while True:
        banner()
        title(screen_title)
        print()
        for key, label in items:
            print(f"  {CYAN}{key}{RESET}. {label}")
        print(f"\n{CYAN}{bar()}{RESET}")
        print(f"{GRAY}  {instruction}{RESET}")

        choice = input(f"{WHITE}Enter number: {RESET}").strip().lower()

        if choice in ("h", "help"):
            help_menu()
            pause()
            continue
        if choice in ("q", "quit", "exit"):
            raise SystemExit
        if any(key == choice for key, _ in items):
            return choice

        print(f"{RED}[!] Invalid selection. Enter one of the listed numbers.{RESET}")
        time.sleep(1)

def help_menu():
    banner()
    title("HELP & CONTROLS")
    section("FILTERS")
    print("  1 All Traffic   2 TCP   3 UDP   4 ICMP   5 DNS   6 HTTP   7 HTTPS")
    section("KEYBOARD")
    print("  1-9 + Enter   Select a menu option")
    print("  h             Help")
    print("  q             Quit")
    print("  Ctrl+C        Stop active capture")
    section("CAPTURE")
    print("  Default = active interface")
    print("  10 = exactly 10 valid IP/IPv6 packets")
    print("  0  = continuous capture until Ctrl+C")
    section("ANALYSIS")
    print("  IPv4/IPv6, ports, TCP flags, DNS")
    print("  IPv6 Next Header identification")
    print("  Top talkers, destinations and conversations")
    print("  PCAP export for Wireshark")
    section("ENCRYPTED TRAFFIC")
    print("  HTTPS/TLS payloads remain encrypted.")
    print("  UDP/443 may be QUIC/HTTP3.")
    section("SAFETY")
    print("  Capture only traffic you are authorized to monitor.")
    print(f"\n{CYAN}{bar()}{RESET}")

def filter_menu():
    global selected_filter_name
    items = [(k, v[1]) for k, v in FILTERS.items()]
    key = select_menu(items, "CAPTURE FILTER", "Type 1-7 and press Enter to pick a filter   (h = Help, q = Quit)")
    bpf_filter, filter_name = FILTERS[key]
    selected_filter_name = filter_name
    return bpf_filter, filter_name

def get_interfaces():
    result = []
    try:
        for interface in get_working_ifaces():
            raw_name = getattr(interface, "name", None)
            if not raw_name:
                continue
            description = getattr(interface, "description", None)
            name = str(description).strip() if description else str(raw_name).strip()
            combined = f"{name} {raw_name}".lower()
            if "loopback" in combined:
                name = "Loopback"
            if "\\device\\npf_" in name.lower():
                continue
            if not name or any(n.lower() == name.lower() for n, _ in result):
                continue
            result.append((name, raw_name))
    except Exception:
        pass
    return result[:8]  # keep single-digit numbering (1=Default, 2-9=interfaces)

def choose_interface():
    global selected_interface_name

    found = get_interfaces()
    items = [("1", "Default (active interface)")]
    mapping = {"1": None}
    for i, (name, raw) in enumerate(found, start=2):
        items.append((str(i), name))
        mapping[str(i)] = raw

    key = select_menu(items, "NETWORK INTERFACE", "Type a number and press Enter to pick an interface   (h = Help, q = Quit)")
    selected_interface_name = "Default" if key == "1" else dict(items)[key]
    return mapping[key]

def choose_count():
    while True:
        banner()
        title("CAPTURE SIZE")
        print("  Enter valid IP/IPv6 packets to analyze.")
        print("  0 = continuous capture until Ctrl+C.\n")
        choice = input(f"{WHITE}Packets [10]: {RESET}").strip().lower()

        if choice == "":
            return 10
        if choice in ("h", "help"):
            help_menu()
            pause()
            continue
        if choice in ("q", "quit", "exit"):
            raise SystemExit
        try:
            number = int(choice)
            if number >= 0:
                return number
        except ValueError:
            pass
        print(f"{RED}[!] Enter 0 or a positive number.{RESET}")
        time.sleep(1)

def reset_session():
    global packet_count, total_bytes, total_payload_bytes, payload_packets
    global ipv4_packets, ipv6_packets, protocol_stats, packet_sizes
    global captured_packets, capture_start, capture_end, capture_interrupted

    packet_count = total_bytes = total_payload_bytes = payload_packets = 0
    ipv4_packets = ipv6_packets = 0
    protocol_stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "Other": 0}
    packet_sizes = []
    captured_packets = []
    top_talkers.clear()
    top_destinations.clear()
    top_conversations.clear()
    ipv6_next_headers.clear()
    capture_start = capture_end = None
    capture_interrupted = False

# ---------------- packet analysis ----------------

def ip_info(packet):
    if IP in packet:
        return packet[IP].src, packet[IP].dst, "IPv4"
    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst, "IPv6"
    return "N/A", "N/A", "Other"

def get_ports(packet):
    if TCP in packet:
        return packet[TCP].sport, packet[TCP].dport
    if UDP in packet:
        return packet[UDP].sport, packet[UDP].dport
    return "N/A", "N/A"

def get_ipv6_header(packet):
    if IPv6 not in packet:
        return None
    number = int(packet[IPv6].nh)
    return f"{V6_HEADERS.get(number, 'Unknown')} ({number})"

def get_protocol(packet):
    if TCP in packet:
        return "TCP"
    if UDP in packet:
        return "UDP"
    if ICMP in packet or ICMPv6EchoRequest in packet or ICMPv6EchoReply in packet:
        return "ICMP"
    if IPv6 in packet:
        number = int(packet[IPv6].nh)
        return {58: "ICMP", 6: "TCP", 17: "UDP"}.get(number, "Other")
    return "Other"

def protocol_detail(packet):
    if TCP in packet:
        flags = str(packet[TCP].flags)
        if "S" in flags and "A" in flags:
            return "TCP SYN-ACK"
        if "S" in flags:
            return "TCP SYN"
        if "F" in flags:
            return "TCP FIN"
        if "R" in flags:
            return "TCP RST"
        if "P" in flags:
            return "TCP data"
        return "TCP ACK/control"
    if UDP in packet:
        if 53 in (packet[UDP].sport, packet[UDP].dport):
            return "UDP DNS"
        if 443 in (packet[UDP].sport, packet[UDP].dport):
            return "UDP/443 - possible QUIC"
        return "UDP datagram"
    if ICMP in packet:
        return f"ICMP type {packet[ICMP].type}"
    if IPv6 in packet:
        return get_ipv6_header(packet) or "IPv6"
    return "Other network protocol"

def tcp_flags(packet):
    if TCP not in packet:
        return "N/A"
    names = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
             "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}
    flags = [names.get(f, f) for f in str(packet[TCP].flags)]
    return ", ".join(flags) if flags else "None"

def dns_info(packet):
    if DNS not in packet:
        return None
    if packet[DNS].qr == 0 and DNSQR in packet:
        name = packet[DNSQR].qname
        if isinstance(name, bytes):
            name = name.decode("utf-8", errors="replace")
        return f"DNS Query: {name}"
    return "DNS Response"

def payload_info(packet):
    if Raw in packet:
        size = len(packet[Raw].load)
        return f"Available ({size} bytes)", size
    return "Not available", 0

def endpoint(host, port):
    """Format IPv4/IPv6 endpoints for display."""
    display_host = f"[{host}]" if ":" in str(host) else str(host)
    if port in (None, "N/A"):
        return display_host
    return f"{display_host}:{port}"

def display_packet(packet, number):
    source, destination, version = ip_info(packet)
    proto = get_protocol(packet)
    sport, dport = get_ports(packet)
    payload, _ = payload_info(packet)
    dns = dns_info(packet)

    print(f"\n{BLUE}{bar('-')}{RESET}")
    print(f"{BOLD}{WHITE}#{number:03d}{RESET} {CYAN}{proto:<5}{RESET} "
          f"{GRAY}{version} {len(packet)} bytes{RESET}")
    print(f"{BLUE}{bar('-')}{RESET}")

    status("Source", endpoint(source, sport))
    status("Destination", endpoint(destination, dport))
    status("Protocol Info", protocol_detail(packet), MAGENTA)
    status("TCP Flags", tcp_flags(packet))
    status("Payload", payload)
    if IPv6 in packet:
        status("IPv6 Next Header", get_ipv6_header(packet), YELLOW)
    if dns:
        status("DNS", dns, GREEN)

def packet_callback(packet):
    global packet_count, total_bytes, total_payload_bytes, payload_packets
    global ipv4_packets, ipv6_packets

    if IP not in packet and IPv6 not in packet:
        return

    packet_count += 1
    size = len(packet)
    total_bytes += size
    packet_sizes.append(size)
    captured_packets.append(packet)

    if IP in packet:
        ipv4_packets += 1
    else:
        ipv6_packets += 1

    proto = get_protocol(packet)
    protocol_stats[proto] += 1

    source, destination, _ = ip_info(packet)
    sport, dport = get_ports(packet)
    top_talkers[source] += 1
    top_destinations[destination] += 1
    top_conversations[f"{endpoint(source, sport)} -> {endpoint(destination, dport)} [{proto}]"] += 1

    if IPv6 in packet:
        header = get_ipv6_header(packet)
        if header:
            ipv6_next_headers[header] += 1

    if Raw in packet:
        payload_packets += 1
        total_payload_bytes += len(packet[Raw].load)

    display_packet(packet, packet_count)

def stop_condition(packet):
    return requested_count > 0 and packet_count >= requested_count

def sigint_handler(signum, frame):
    global capture_interrupted
    capture_interrupted = True
    if active_sniffer is not None:
        try:
            active_sniffer.stop()
        except Exception:
            pass

def capture(bpf=None, name="All Traffic", iface=None, count=10):
    global requested_count, capture_start, capture_end, active_sniffer

    reset_session()
    requested_count = count

    banner()
    title("LIVE CAPTURE")
    status("Filter", name, CYAN)
    status("Interface", selected_interface_name, CYAN)
    status("Packet target", "Unlimited" if count == 0 else f"{count} analyzed packets", CYAN)

    if name == "HTTPS":
        print(f"\n{YELLOW}[i] HTTPS/TLS is encrypted; content is not decrypted.{RESET}")

    print(f"\n{GREEN}[+] Capture started{RESET}")
    print(f"{GRAY}    Ctrl+C = stop immediately{RESET}")
    print(f"{GRAY}    Filter  = {bpf or 'none (all traffic)'}{RESET}\n")

    capture_start = time.perf_counter()
    old_handler = signal.getsignal(signal.SIGINT)
    signal.signal(signal.SIGINT, sigint_handler)

    try:
        active_sniffer = AsyncSniffer(
            iface=iface, filter=bpf, prn=packet_callback,
            stop_filter=stop_condition if count > 0 else None, store=False,
        )
        active_sniffer.start()
        while active_sniffer.running:
            time.sleep(0.05)
    except PermissionError:
        print(f"\n{RED}[!] Permission denied. Try running as Administrator/root.{RESET}")
    except OSError as error:
        print(f"\n{RED}[!] Packet capture failed: {error}{RESET}")
        print(f"{YELLOW}[*] Verify Npcap/libpcap is installed.{RESET}")
    except Exception as error:
        print(f"\n{RED}[!] Unexpected capture error: {error}{RESET}")
    finally:
        capture_end = time.perf_counter()
        if active_sniffer is not None:
            try:
                if active_sniffer.running:
                    active_sniffer.stop()
            except Exception:
                pass
        active_sniffer = None
        try:
            signal.signal(signal.SIGINT, old_handler)
        except Exception:
            pass

    if capture_interrupted:
        print(f"\n{YELLOW}[!] Capture stopped by Ctrl+C.{RESET}")
    elif count > 0 and packet_count >= count:
        print(f"\n{GREEN}[+] Exact target reached: {packet_count} packets.{RESET}")
    else:
        print(f"\n{GREEN}[+] Capture stopped. {packet_count} packets analyzed.{RESET}")

def statistics():
    duration = max(0, capture_end - capture_start) if capture_start and capture_end else 0
    average = total_bytes / len(packet_sizes) if packet_sizes else 0
    pps = packet_count / duration if duration else 0
    bps = total_bytes / duration if duration else 0

    banner()
    title("CAPTURE SUMMARY")
    label = "Capture interrupted" if capture_interrupted else "Capture completed"
    color = YELLOW if capture_interrupted else GREEN
    print(f"\n{color}{BOLD}{label}{RESET}")

    section("TRAFFIC")
    status("Packets analyzed", packet_count, GREEN)
    status("IPv4 packets", ipv4_packets)
    status("IPv6 packets", ipv6_packets)
    status("TCP packets", protocol_stats["TCP"])
    status("UDP packets", protocol_stats["UDP"])
    status("ICMP packets", protocol_stats["ICMP"])
    status("Other packets", protocol_stats["Other"])

    section("SIZE & PAYLOAD")
    status("Total bytes", f"{total_bytes:,}")
    status("Payload packets", payload_packets)
    status("Payload bytes", f"{total_payload_bytes:,}")
    status("Minimum packet", f"{min(packet_sizes):,} bytes" if packet_sizes else "0 bytes")
    status("Maximum packet", f"{max(packet_sizes):,} bytes" if packet_sizes else "0 bytes")
    status("Average packet", f"{average:,.2f} bytes")

    section("PERFORMANCE")
    status("Duration", f"{duration:.2f} seconds")
    status("Packets / second", f"{pps:.2f}")
    status("Bytes / second", f"{bps:,.2f}")

    for label, counter in (
        ("TOP TALKERS", top_talkers), ("TOP DESTINATIONS", top_destinations),
        ("TOP CONVERSATIONS", top_conversations),
    ):
        section(label)
        items = counter.most_common(5)
        if not items:
            print(f"  {GRAY}No data{RESET}")
        for item, count in items:
            print(f"  {CYAN}{count:>5}{RESET}  {item}")

    if ipv6_next_headers:
        section("IPv6 NEXT HEADERS")
        for header, count in ipv6_next_headers.most_common(8):
            print(f"  {CYAN}{count:>5}{RESET}  {header}")

    section("SESSION")
    status("Filter", selected_filter_name, CYAN)
    status("Interface", selected_interface_name, CYAN)
    print(f"\n{CYAN}{bar()}{RESET}")

def packet_record(packet, number):
    """One packet's fields as a flat dict, reused by CSV/JSON/TXT export."""
    source, destination, version = ip_info(packet)
    proto = get_protocol(packet)
    sport, dport = get_ports(packet)
    payload_text, payload_size = payload_info(packet)
    return {
        "number": number,
        "protocol": proto,
        "ip_version": version,
        "source": source,
        "src_port": sport,
        "destination": destination,
        "dst_port": dport,
        "size_bytes": len(packet),
        "tcp_flags": tcp_flags(packet),
        "protocol_info": protocol_detail(packet),
        "payload": payload_text,
        "payload_bytes": payload_size,
        "dns": dns_info(packet) or "",
    }

def export_pcap(filename):
    wrpcap(filename, captured_packets)

def export_csv(filename):
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = None
        for i, packet in enumerate(captured_packets, start=1):
            record = packet_record(packet, i)
            if writer is None:
                writer = csv.DictWriter(f, fieldnames=list(record.keys()))
                writer.writeheader()
            writer.writerow(record)

def export_json(filename):
    duration = round(capture_end - capture_start, 4) if capture_start and capture_end else 0
    data = {
        "session": {
            "filter": selected_filter_name,
            "interface": selected_interface_name,
            "packet_count": packet_count,
            "total_bytes": total_bytes,
            "duration_seconds": duration,
        },
        "packets": [packet_record(p, i) for i, p in enumerate(captured_packets, start=1)],
    }
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def export_txt(filename):
    with open(filename, "w", encoding="utf-8") as f:
        f.write(f"{APP_NAME} - Capture Report\n")
        f.write(f"Filter: {selected_filter_name}   Interface: {selected_interface_name}\n")
        f.write(f"Packets: {packet_count}   Total bytes: {total_bytes}\n")
        f.write(bar() + "\n\n")
        for i, packet in enumerate(captured_packets, start=1):
            r = packet_record(packet, i)
            f.write(f"#{r['number']:03d} {r['protocol']:<5} {r['ip_version']} {r['size_bytes']} bytes\n")
            f.write(f"  Source      : {endpoint(r['source'], r['src_port'])}\n")
            f.write(f"  Destination : {endpoint(r['destination'], r['dst_port'])}\n")
            f.write(f"  Info        : {r['protocol_info']}\n")
            if r["dns"]:
                f.write(f"  DNS         : {r['dns']}\n")
            f.write("\n")

EXPORT_FORMATS = {
    "1": ("pcap", "PCAP (Wireshark / tshark)", export_pcap),
    "2": ("csv", "CSV (Excel / Google Sheets)", export_csv),
    "3": ("json", "JSON (scripts / programmatic use)", export_json),
    "4": ("txt", "TXT (plain-text report)", export_txt),
}

def save_capture():
    if not captured_packets:
        print(f"\n{YELLOW}[!] No packets to save.{RESET}")
        return

    while True:
        answer = input(f"\n{WHITE}Save this capture? [Y/n]: {RESET}").strip().lower()
        if answer in ("", "y", "yes"):
            break
        if answer in ("n", "no"):
            print(f"{GRAY}[*] Save skipped.{RESET}")
            return
        print(f"{RED}[!] Enter y or n.{RESET}")

    print(f"\n{GRAY}  Choose export format(s):{RESET}")
    for key, (_, label, _) in EXPORT_FORMATS.items():
        print(f"  {CYAN}{key}{RESET}. {label}")
    print(f"  {CYAN}5{RESET}. All of the above")

    while True:
        choice = input(f"{WHITE}Enter number(s), comma-separated [1]: {RESET}").strip().lower()
        if choice == "":
            choice = "1"
        if choice == "5":
            picks = list(EXPORT_FORMATS.keys())
            break
        picks = [c.strip() for c in choice.split(",") if c.strip()]
        if picks and all(p in EXPORT_FORMATS for p in picks):
            break
        print(f"{RED}[!] Enter one or more of 1-5, comma-separated.{RESET}")

    os.makedirs("captures", exist_ok=True)
    stamp = f"{datetime.now():%Y%m%d_%H%M%S}"

    for key in picks:
        ext, label, exporter = EXPORT_FORMATS[key]
        filename = os.path.join("captures", f"capture_{stamp}.{ext}")
        try:
            exporter(filename)
            print(f"\n{GREEN}[+] {label} saved{RESET}")
            print(f"    File    : {filename}")
            print(f"    Packets : {len(captured_packets)}")
        except Exception as error:
            print(f"\n{RED}[!] Failed to save {label}: {error}{RESET}")

def interactive():
    while True:
        bpf, name = filter_menu()
        iface = choose_interface()
        count = choose_count()

        capture(bpf, name, iface, count)
        statistics()
        save_capture()

        print(f"\n{CYAN}{bar()}{RESET}")
        print("1  New capture    h  Help    q  Quit")
        print(f"{CYAN}{bar()}{RESET}")

        choice = input(f"{WHITE}Choose [1]: {RESET}").strip().lower()
        if choice in ("q", "quit", "exit"):
            return
        if choice in ("h", "help"):
            help_menu()
            pause()

def main():
    parser = argparse.ArgumentParser(description="Network Sniffer by 0ctopu3 - Python + Scapy")
    parser.add_argument("-i", "--interface", default=None, help="Scapy interface name")
    parser.add_argument("-c", "--count", type=int, default=None, help="Analyzed IP/IPv6 packets; 0=unlimited")
    parser.add_argument("-f", "--filter", default=None, help="BPF filter, e.g. tcp or udp port 53")
    parser.add_argument("--no-save", action="store_true", help="Skip the save prompt")
    parser.add_argument("--version", action="version", version=f"%(prog)s {APP_VERSION}")
    args = parser.parse_args()

    if args.count is not None and args.count < 0:
        parser.error("--count cannot be negative")

    if args.filter is not None or args.interface is not None or args.count is not None:
        global selected_filter_name, selected_interface_name
        selected_filter_name = args.filter or "All Traffic"
        selected_interface_name = args.interface or "Default"

        capture(args.filter, selected_filter_name, args.interface,
                args.count if args.count is not None else 10)
        statistics()
        if not args.no_save:
            save_capture()
    else:
        interactive()

if __name__ == "__main__":
    enable_ansi()
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[!] Program interrupted. Exiting safely.{RESET}")
        sys.exit(0)
    except SystemExit:
        raise
    except Exception as error:
        print(f"\n{RED}[!] Fatal error: {error}{RESET}")
        sys.exit(1)