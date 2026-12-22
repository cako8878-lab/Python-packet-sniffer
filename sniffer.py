import argparse
from datetime import datetime
from scapy.all import IP, TCP, UDP, sniff


def format_packet(pkt) -> str | None:
    if IP not in pkt:
        return None

    ip = pkt[IP]
    ts = datetime.now().strftime("%H:%M:%S")
    proto = "OTHER"
    ports = ""

    if TCP in pkt:
        proto = "TCP"
        ports = f":{pkt[TCP].sport} -> :{pkt[TCP].dport}"
    elif UDP in pkt:
        proto = "UDP"
        ports = f":{pkt[UDP].sport} -> :{pkt[UDP].dport}"

    return f"[{ts}] {proto} {ip.src}{ports} -> {ip.dst} len={len(pkt)}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Minimal Python packet sniffer")
    parser.add_argument("-i", "--iface", help="Network interface name")
    parser.add_argument("-c", "--count", type=int, default=20, help="Packets to capture")
    parser.add_argument("-f", "--bpf", default="", help="BPF filter, e.g. 'tcp port 443'")
    parser.add_argument("-o", "--out", help="Optional text log file")
    args = parser.parse_args()

    log_file = open(args.out, "a", encoding="utf-8") if args.out else None

    def handle(pkt) -> None:
        line = format_packet(pkt)
        if not line:
            return
        print(line)
        if log_file:
            log_file.write(line + "\n")

    try:
        sniff(
            iface=args.iface,
            filter=args.bpf or None,
            count=args.count,
            prn=handle,
            store=False,
        )
    finally:
        if log_file:
            log_file.close()


if __name__ == "__main__":
    main()