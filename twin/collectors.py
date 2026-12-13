"""Live system telemetry collector using psutil (read-only and safe)."""

import ipaddress
import logging
import platform
import socket
import time
from datetime import datetime, timezone

import psutil

from twin.models import (
    ConnectionInfo,
    LanHostInfo,
    ListeningPort,
    NetworkInterfaceInfo,
    ProcessInfo,
    SnapshotDiffEvent,
    SystemSnapshot,
)

logger = logging.getLogger(__name__)


def classify_exposure(bind_address: str) -> str:
    """Classify listening socket exposure level."""
    addr = bind_address.strip()
    if addr in ("127.0.0.1", "::1", "localhost"):
        return "loopback-only"
    if addr in ("0.0.0.0", "::", "*"):
        return "all-interfaces"
    try:
        ip_obj = ipaddress.ip_address(addr)
        if ip_obj.is_loopback:
            return "loopback-only"
        if ip_obj.is_private:
            return "private-LAN"
        return "public"
    except ValueError:
        return "private-LAN"


def _infer_privilege(username: str | None) -> str:
    if not username:
        return "unknown"
    u = username.lower()
    if any(k in u for k in ("system", "root", "administrator", "nt authority", "local service", "network service")):
        return "SYSTEM/admin"
    return "user"


def collect_snapshot(
    allow_lan: bool = False,
    lan_ports: list[int] | None = None,
    lan_timeout: float = 0.25,
    lan_delay: float = 0.02,
) -> SystemSnapshot:
    """Collect a live telemetry snapshot of this machine."""
    hostname = socket.gethostname()
    os_name = platform.system()
    os_version = platform.version()

    users = []
    try:
        users = sorted({u.name for u in psutil.users() if u.name})
    except Exception as exc:
        logger.debug("Could not read logged-in users: %s", exc)

    interfaces: list[NetworkInterfaceInfo] = []
    try:
        for iface, addrs in psutil.net_if_addrs().items():
            ip_list = [a.address for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)]
            if ip_list:
                interfaces.append(NetworkInterfaceInfo(name=iface, addresses=ip_list))
    except Exception as exc:
        logger.debug("Could not read network interfaces: %s", exc)

    proc_map: dict[int, ProcessInfo] = {}
    for proc in psutil.process_iter(["pid", "name", "exe", "username"]):
        try:
            info = proc.info
            pid = int(info["pid"])
            uname = info.get("username")
            proc_map[pid] = ProcessInfo(
                pid=pid,
                name=info.get("name") or f"pid-{pid}",
                exe=info.get("exe"),
                username=uname,
                privilege_level=_infer_privilege(uname),
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    listening: list[ListeningPort] = []
    connections: list[ConnectionInfo] = []
    seen_listen: set[tuple[int, str]] = set()

    try:
        net_conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError) as exc:
        logger.warning("Limited permission reading some network connections: %s", exc)
        net_conns = []

    for c in net_conns:
        laddr = c.laddr.ip if c.laddr else ""
        lport = c.laddr.port if c.laddr else 0
        pid = c.pid
        pname = proc_map[pid].name if pid and pid in proc_map else None

        if c.status == psutil.CONN_LISTEN and lport:
            key = (lport, laddr)
            if key not in seen_listen:
                seen_listen.add(key)
                listening.append(
                    ListeningPort(
                        port=lport,
                        protocol="tcp",
                        bind_address=laddr,
                        exposure=classify_exposure(laddr),
                        pid=pid,
                        process_name=pname,
                    )
                )
        elif c.status == psutil.CONN_ESTABLISHED and c.raddr:
            connections.append(
                ConnectionInfo(
                    local_address=laddr,
                    local_port=lport,
                    remote_address=c.raddr.ip,
                    remote_port=c.raddr.port,
                    status=c.status,
                    pid=pid,
                    process_name=pname,
                )
            )

    lan_hosts: list[LanHostInfo] = []
    if allow_lan:
        lan_hosts = _discover_lan_hosts(
            interfaces=interfaces,
            ports=lan_ports or [22, 80, 443, 445, 3389, 8000, 8080],
            timeout=lan_timeout,
            delay=lan_delay,
        )

    return SystemSnapshot(
        timestamp=datetime.now(timezone.utc).isoformat(),
        hostname=hostname,
        os_name=os_name,
        os_version=os_version,
        logged_in_users=users,
        interfaces=interfaces,
        processes=list(proc_map.values()),
        listening_ports=sorted(listening, key=lambda x: x.port),
        connections=connections,
        lan_hosts=lan_hosts,
    )


def _discover_lan_hosts(
    interfaces: list[NetworkInterfaceInfo],
    ports: list[int],
    timeout: float,
    delay: float,
) -> list[LanHostInfo]:
    """Rate-limited, TCP-connect-only discovery on private RFC1918 /24 subnets."""
    discovered: list[LanHostInfo] = []
    scanned_subnets: set[str] = set()
    local_ips: set[str] = set()

    for iface in interfaces:
        for addr in iface.addresses:
            try:
                ip_obj = ipaddress.ip_address(addr)
                if ip_obj.version == 4 and ip_obj.is_private and not ip_obj.is_loopback:
                    local_ips.add(addr)
                    net = ipaddress.ip_network(f"{addr}/24", strict=False)
                    scanned_subnets.add(str(net))
            except ValueError:
                continue

    for subnet_str in list(scanned_subnets)[:1]:  # Limit to first private /24 for safety/speed
        net = ipaddress.ip_network(subnet_str, strict=False)
        for host in list(net.hosts())[:32]:  # Cap host checks for fast, polite discovery
            ip_str = str(host)
            if ip_str in local_ips:
                continue
            open_ports: list[int] = []
            for port in ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                try:
                    if sock.connect_ex((ip_str, port)) == 0:
                        open_ports.append(port)
                except OSError:
                    pass
                finally:
                    sock.close()
                time.sleep(delay)
            if open_ports:
                discovered.append(LanHostInfo(ip=ip_str, open_ports=open_ports))
    return discovered


def diff_snapshots(prev: SystemSnapshot | None, curr: SystemSnapshot) -> list[SnapshotDiffEvent]:
    """Detect meaningful changes between two consecutive snapshots."""
    if prev is None:
        return [
            SnapshotDiffEvent(
                timestamp=curr.timestamp,
                event_type="baseline",
                description=f"Initial twin baseline captured: {len(curr.listening_ports)} listening ports, {len(curr.processes)} processes.",
                severity="info",
            )
        ]

    events: list[SnapshotDiffEvent] = []
    prev_ports = {(p.port, p.bind_address): p for p in prev.listening_ports}
    curr_ports = {(p.port, p.bind_address): p for p in curr.listening_ports}

    for key, p in curr_ports.items():
        if key not in prev_ports:
            sev = "high" if p.exposure == "all-interfaces" else "medium"
            events.append(
                SnapshotDiffEvent(
                    timestamp=curr.timestamp,
                    event_type="new_listening_port",
                    description=f"New listening port {p.port} ({p.exposure}) opened by {p.process_name or 'unknown'}",
                    severity=sev,
                )
            )

    for key, p in prev_ports.items():
        if key not in curr_ports:
            events.append(
                SnapshotDiffEvent(
                    timestamp=curr.timestamp,
                    event_type="closed_port",
                    description=f"Listening port {p.port} ({p.process_name or 'unknown'}) closed",
                    severity="info",
                )
            )

    prev_procs = {p.name.lower() for p in prev.processes}
    curr_procs = {p.name.lower() for p in curr.processes}
    for pname in sorted(curr_procs - prev_procs):
        events.append(
            SnapshotDiffEvent(
                timestamp=curr.timestamp,
                event_type="new_process",
                description=f"New process started: {pname}",
                severity="info",
            )
        )

    prev_remotes = {c.remote_address for c in prev.connections}
    curr_remotes = {c.remote_address for c in curr.connections}
    for raddr in sorted(curr_remotes - prev_remotes):
        events.append(
            SnapshotDiffEvent(
                timestamp=curr.timestamp,
                event_type="new_remote_host",
                description=f"New established connection to remote host {raddr}",
                severity="medium",
            )
        )

    return events
