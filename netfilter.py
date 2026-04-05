import argparse
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from threading import Lock

from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from scapy.all import IP, TCP, Raw, get_if_list, sniff


@dataclass(frozen=True)
class Event:
    ts: float
    severity: str
    rule: str
    src: str
    dst: str
    info: str


class RuleEngine:
    def __init__(
        self,
        *,
        syn_threshold: int,
        scan_window_s: float,
        events_max: int,
    ) -> None:
        self._events: deque[Event] = deque(maxlen=events_max)
        self._lock = Lock()

        self._syn_threshold = syn_threshold
        self._scan_window_s = scan_window_s

        self._syn_by_src: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self._last_scan_alert: dict[str, float] = defaultdict(float)

        self._cred_re = re.compile(
            r"(?:\bUSER\s+[^\r\n]{1,64}\b)|(?:\bPASS\s+[^\r\n]{1,128}\b)|(?:\blogin:\s*[^\r\n]{1,64}\b)|(?:\bpassword:\s*[^\r\n]{1,128}\b)",
            re.IGNORECASE,
        )

    def add_event(self, event: Event) -> None:
        with self._lock:
            self._events.append(event)

    def snapshot_events(self) -> list[Event]:
        with self._lock:
            return list(self._events)

    def _rule_cleartext_creds(self, pkt) -> None:
        if Raw not in pkt:
            return
        raw = pkt[Raw].load
        if not raw:
            return

        try:
            text = raw.decode("utf-8", errors="ignore")
        except Exception:
            return

        m = self._cred_re.search(text)
        if not m:
            return

        src = pkt[IP].src if IP in pkt else "?"
        dst = pkt[IP].dst if IP in pkt else "?"
        info = m.group(0).strip().replace("\r", "\\r").replace("\n", "\\n")
        self.add_event(
            Event(
                ts=time.time(),
                severity="HIGH",
                rule="CLEAR_CRED",
                src=src,
                dst=dst,
                info=info,
            )
        )

    def _rule_port_scan_syn(self, pkt) -> None:
        if IP not in pkt or TCP not in pkt:
            return

        tcp = pkt[TCP]
        flags = int(tcp.flags)
        syn = (flags & 0x02) != 0
        ack = (flags & 0x10) != 0
        if not syn or ack:
            return

        src = pkt[IP].src
        dst = pkt[IP].dst
        dport = int(tcp.dport)
        now = time.time()

        q = self._syn_by_src[src]
        q.append((now, dport))
        cutoff = now - self._scan_window_s
        while q and q[0][0] < cutoff:
            q.popleft()

        uniq_ports = {p for _, p in q}
        if len(uniq_ports) < self._syn_threshold:
            return

        if now - self._last_scan_alert[src] < self._scan_window_s:
            return
        self._last_scan_alert[src] = now

        self.add_event(
            Event(
                ts=now,
                severity="MED",
                rule="PORT_SCAN",
                src=src,
                dst=dst,
                info=f"SYNs to {len(uniq_ports)} ports in {self._scan_window_s:.1f}s",
            )
        )

    def process_packet(self, pkt) -> None:
        try:
            if IP in pkt and TCP in pkt:
                self._rule_cleartext_creds(pkt)
                self._rule_port_scan_syn(pkt)
        except Exception as e:
            self.add_event(Event(ts=time.time(), severity="LOW", rule="ENGINE", src="?", dst="?", info=str(e)))


def _render(events: list[Event]) -> Panel:
    table = Table(show_header=True, header_style="bold")
    table.add_column("Time", width=12)
    table.add_column("Sev", width=6)
    table.add_column("Rule", width=12)
    table.add_column("Src", width=16)
    table.add_column("Dst", width=16)
    table.add_column("Info")

    for ev in events[-200:]:
        t = time.strftime("%H:%M:%S", time.localtime(ev.ts))
        sev_style = {
            "HIGH": "bold red",
            "MED": "yellow",
            "LOW": "dim",
        }.get(ev.severity, "")
        table.add_row(t, f"[{sev_style}]{ev.severity}[/{sev_style}]" if sev_style else ev.severity, ev.rule, ev.src, ev.dst, ev.info)

    title = "NetFilter SOC Console"
    subtitle = "Ctrl+C to stop"
    return Panel(table, title=title, subtitle=subtitle, border_style="cyan")


def main() -> int:
    parser = argparse.ArgumentParser(prog="netfilter", description="Offline Python IDS: sniff local traffic and alert on local rules.")
    parser.add_argument("--iface", default=None, help="Interface name to sniff (default: Scapy default / all).")
    parser.add_argument("--list-ifaces", action="store_true", help="Print available interfaces and exit.")
    parser.add_argument("--bpf", default="tcp", help="BPF filter for sniffing.")
    parser.add_argument("--syn-threshold", type=int, default=10, help="Unique destination ports in window to trigger port-scan alert.")
    parser.add_argument("--scan-window", type=float, default=1.0, help="Seconds window for port-scan detection.")
    parser.add_argument("--events", type=int, default=200, help="Max events to keep in the console buffer.")
    args = parser.parse_args()

    if args.list_ifaces:
        for name in get_if_list():
            print(name)
        return 0

    engine = RuleEngine(syn_threshold=args.syn_threshold, scan_window_s=args.scan_window, events_max=args.events)

    with Live(_render([]), refresh_per_second=8, screen=False) as live:
        def _on_pkt(pkt) -> None:
            engine.process_packet(pkt)
            live.update(_render(engine.snapshot_events()))

        try:
            sniff(
                iface=args.iface,
                filter=args.bpf,
                prn=_on_pkt,
                store=False,
            )
        except KeyboardInterrupt:
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
