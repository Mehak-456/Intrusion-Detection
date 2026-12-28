"""Records packets from your own computer to a .pcap file (needs Administrator/root and Npcap/libpcap).

  python training/record_traffic.py --list
  python training/record_traffic.py --minutes 30 --out captures/normal.pcap [--iface "Wi-Fi"]

The file can contain private data. Never commit or share it.
"""
import argparse
import os

from dotenv import load_dotenv
from scapy.all import PcapWriter, conf, sniff

load_dotenv()

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--list", action="store_true", help="Show network adapters and exit")
parser.add_argument("--iface", default=os.getenv("CAPTURE_INTERFACE") or None)
parser.add_argument("--minutes", type=float, default=30)
parser.add_argument("--out", default="captures/normal.pcap")
args = parser.parse_args()

if args.list:
    print(conf.ifaces)
    raise SystemExit(0)

os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
writer = PcapWriter(args.out, sync=True)
count = 0


def save(packet):
    global count
    writer.write(packet)
    count += 1


print(f"Recording for {args.minutes} minutes to {args.out}. Use your computer normally.")
try:
    sniff(iface=args.iface, prn=save, store=False, timeout=args.minutes * 60)
finally:
    writer.close()
    print(f"Saved {count} packets to {args.out}")
