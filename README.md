# NetFilter

NetFilter is a 100% offline, pure-Python mini IDS.

## Why
I wanted to understand how tools like Snort actually work under the hood. This is a mini, local IDS that parses raw packets in real-time.

## What it does
- Cleartext credential detection (FTP/Telnet-style payloads)
- Basic TCP SYN port-scan detection (single source IP, many destination ports inside a 1 second window)

## Warnings (read this before you complain)
Packet sniffing usually requires elevated privileges.

- Linux: run with `sudo`
- Windows: run your terminal as Administrator
- Windows note: you will typically need Npcap installed for packet capture

## Install
```bash
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

## Run the IDS
List interfaces:
```bash
python netfilter.py --list-ifaces
```

Start sniffing:
```bash
python netfilter.py --iface "YOUR_INTERFACE_NAME"
```

Tighten or loosen the port-scan rule:
```bash
python netfilter.py --syn-threshold 15 --scan-window 1.0
```

## Generate local test traffic
This spins up a local TCP listener on `127.0.0.1:2121` and then connects to it and sends a cleartext credential blob.

```bash
python generate_traffic.py
```

If your capture stack can see loopback traffic, you should see a `CLEAR_CRED` alert in the SOC console.
