"""Read-only direct SSH attribution; proxy peers never represent end clients.

direct-ssh-v1 requires live daemon/listener/socket evidence AND a successful
authentication within the current PID lifetime. Bounded/rotated/missing logs can
make coverage unconfirmed; they never turn an unknown connection into zero users.
No WS, HAProxy or SlowDNS end-client attribution is claimed.
"""
import datetime as dt
import ipaddress
import os
from pathlib import Path
import re
import subprocess


def peer_ip(endpoint):
    host, port = endpoint.rsplit(':', 1)
    if not port.isdigit() or not 0 < int(port) <= 65535:
        raise ValueError('SSH_PEER_UNCONFIRMED')
    address = ipaddress.ip_address(host.strip('[]'))
    return str(address.ipv4_mapped or address) if isinstance(address, ipaddress.IPv6Address) else str(address)


def direct_peer(address):
    ip = ipaddress.ip_address(address)
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local)


def parse_sessions(processes, sockets, usernames):
    owners = {}
    for line in processes.splitlines():
        match = re.match(r'\s*(\d+)\s+(\d+)\s+(.*)', line)
        if not match:
            continue
        pid, command = int(match[1]), match[3]
        owner = re.fullmatch(r'sshd: ([A-Za-z0-9_]{3,32})(?: \[priv\]|@.*)', command)
        if owner and owner[1] in usernames:
            owners[pid] = owner[1]
    # OpenSSH may expose the accepted socket on the privileged parent process.
    result = {name: set() for name in usernames}
    for line in sockets.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] != 'ESTAB':
            continue
        pids = [int(p) for p in re.findall(r'pid=(\d+)', line)]
        matched = {owners[p] for p in pids if p in owners}
        if not matched:
            continue
        if len(matched) != 1:
            raise ValueError('SSH_PEER_UNCONFIRMED')
        address = peer_ip(fields[4])
        # Ignore server-side forwarding sockets: only established inbound SSH
        # sessions accepted on the configured SSH port count toward the limit.
        local_port = fields[3].rsplit(':', 1)[1]
        if local_port != '22':
            continue
        if not direct_peer(address):
            raise ValueError('SSH_PROXY_PEER_UNCONFIRMED')
        result[next(iter(matched))].add(address)
    return {name: sorted(peers) for name, peers in result.items()}


def observe_sessions(usernames):
    processes = subprocess.run(['ps', '-eo', 'pid=,ppid=,args='], capture_output=True, text=True, timeout=10, check=True).stdout
    sockets = subprocess.run(['ss', '-Htnp', 'state', 'established'], capture_output=True, text=True, timeout=10, check=True).stdout
    # With an explicit state filter ss omits the state column.
    sockets = '\n'.join('ESTAB ' + line if line and line.split()[0].isdigit() else line for line in sockets.splitlines())
    return parse_sessions(processes, sockets, usernames)


NAME = r'[A-Za-z0-9_]{3,32}'
OWNER = re.compile(r'(?:sshd|sshd-session): (' + NAME + r')(?: \[priv\]|@.*)')
DAEMON = re.compile(r'(?:/\S*/)?(dropbear|sshd)(?:\s|$)')


def process_table(text):
    result = {}
    for line in text.splitlines():
        match = re.fullmatch(r'\s*(\d+)\s+(\d+)\s+(.+)', line)
        if match:
            pid, parent = int(match[1]), int(match[2])
            if pid in result:
                raise ValueError('SSH_PROCESS_UNCONFIRMED')
            result[pid] = (parent, match[3])
    return result


def log_time(line, now):
    """Native RFC3164 local time or RFC3339 rsyslog timestamps; no guessed age."""
    try:
        first = line.split()[0]
        if re.match(r'\d{4}-', first):
            value = dt.datetime.fromisoformat(first.replace('Z', '+00:00'))
            return value if value.tzinfo is not None else None
        match = re.match(r'([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s', line)
        if not match:
            return None
        value = dt.datetime.strptime(str(now.year) + ' ' + match[1], '%Y %b %d %H:%M:%S').replace(tzinfo=now.tzinfo)
        if value > now + dt.timedelta(days=1):
            value = value.replace(year=value.year - 1)
        return value
    except (ValueError, IndexError):
        return None


def auth_records(text, started, now):
    records = {}
    for line in text.splitlines():
        event = re.match(r'^(?:\S+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+(sshd|sshd-session|dropbear)\[(\d+)\]: (.*)$', line)
        if not event:
            continue
        daemon, pid, message = event[1], int(event[2]), event[3]
        when = log_time(line, now)
        if pid not in started or when is None or not started[pid] - 1 <= when.timestamp() <= now.timestamp() + 1:
            continue
        if daemon == 'dropbear':
            match = re.fullmatch(r"(?:Password|Pubkey) auth succeeded for '?(" + NAME + r")'?(?: with \S+(?: \S+)*)? from (\S+)", message)
            if match:
                try:
                    endpoint = (peer_ip(match[2]), int(match[2].rsplit(':', 1)[1]))
                except ValueError:
                    records[pid] = None
                    continue
                records[pid] = (match[1], endpoint, 'dropbear')
            elif message.startswith(('Child connection from ', 'Exit ', 'Early exit:', 'Exit:')):
                records[pid] = None
        else:
            match = re.match(r'Accepted (?:password|publickey|keyboard-interactive/pam) for (' + NAME + r') from (\S+) port (\d+) ssh2(?:$|:)', message)
            if match:
                try:
                    endpoint = (peer_ip('[' + match[2] + ']:' + match[3]), int(match[3]))
                except ValueError:
                    records[pid] = None
                    continue
                records[pid] = (match[1], endpoint, 'openssh')
            elif message.startswith(('Disconnected from ', 'Connection closed by ', 'Received disconnect from ')):
                records[pid] = None
    return records


def parse_session_report(processes, sockets, listeners, auth_log, usernames, *, process_started, now):
    """Pure evidence join. Unknown Dropbear owner fences all requested identities.

    OpenSSH titles identify the account but not successful authentication. Dropbear
    titles do not identify accounts at all; only a fresh native auth record does.
    A listener port alone never attributes an outgoing forwarding socket.
    """
    table = process_table(processes)
    auth = auth_records(auth_log, process_started, now)
    peers = {name: set() for name in usernames}
    errors = set()
    transports = {name: set() for name in usernames}
    ports = {'openssh': set(), 'dropbear': set()}
    owners = {pid: OWNER.fullmatch(command)[1] for pid, (_, command) in table.items() if OWNER.fullmatch(command)}
    def kind(pid):
        command = table.get(pid, (0, ''))[1]
        match = DAEMON.match(command)
        if match:
            return 'dropbear' if match[1] == 'dropbear' else 'openssh'
        return 'openssh' if command.startswith(('sshd:', 'sshd-session:')) else None
    for line in listeners.splitlines():
        fields = line.split()
        if len(fields) < 6 or fields[0] != 'LISTEN':
            continue
        for pid in map(int, re.findall(r'pid=(\d+)', line)):
            daemon = kind(pid)
            if daemon:
                ports[daemon].add(int(fields[3].rsplit(':', 1)[1]))

    def uncertain(name, reason):
        for target in ([name] if name in peers else peers):
            errors.add((target, reason))

    seen = set()
    for line in sockets.splitlines():
        fields = line.split()
        if fields and fields[0].isdigit():
            fields.insert(0, 'ESTAB')
        if len(fields) < 5 or fields[0] != 'ESTAB':
            continue
        pids = set(map(int, re.findall(r'pid=(\d+)', line)))
        candidates = {pid for pid in pids if kind(pid)}
        if not candidates:
            # Missing process visibility on a known SSH listening port cannot be
            # interpreted as an empty account list.
            if (not pids or re.search(r'"(?:sshd|sshd-session|dropbear)"', line)) and int(fields[3].rsplit(':', 1)[1]) in ports['openssh'] | ports['dropbear']:
                uncertain(None, 'SSH_PROCESS_UNCONFIRMED')
            continue
        socket_names = {owners[pid] for pid in candidates if pid in owners}
        socket_names.update(auth[pid][0] for pid in candidates if auth.get(pid))
        if len(socket_names) > 1:
            for name in socket_names & set(peers):
                uncertain(name, 'SSH_AUTH_IDENTITY_CHANGED')
            continue
        for pid in candidates:
            daemon = kind(pid)
            if not ports[daemon]:
                uncertain(owners.get(pid), 'SSH_LISTENER_UNCONFIRMED')
                continue
            local_port = int(fields[3].rsplit(':', 1)[1])
            if local_port not in ports[daemon]:
                continue  # forwarding sockets are not accepted SSH connections
            name = owners.get(pid)
            record = auth.get(pid)
            # OpenSSH's unprivileged child may be the only ss owner. Follow only
            # same-account ssh ancestors, never a listener's unrelated sessions.
            parent = table[pid][0]
            visited = {pid}
            while not record and name and parent in table and parent not in visited and owners.get(parent) == name:
                visited.add(parent)
                record = auth.get(parent)
                parent = table[parent][0]
            if daemon == 'openssh' and not name:
                continue  # [net]/[accepted]/unknown preauth children are not users
            if record:
                if name and name != record[0]:
                    uncertain(name, 'SSH_AUTH_IDENTITY_CHANGED')
                    continue
                name = record[0]
            if name is not None and name not in peers:
                continue
            if not record or record[2] != daemon:
                uncertain(name, 'SSH_AUTH_UNCONFIRMED')
                continue
            seen.update(visited)
            endpoint = (peer_ip(fields[4]), int(fields[4].rsplit(':', 1)[1]))
            if endpoint != record[1]:
                uncertain(name, 'SSH_CONNECTION_CHANGED')
            elif not direct_peer(endpoint[0]):
                uncertain(name, 'SSH_PROXY_PEER_UNCONFIRMED')
            else:
                peers[name].add(endpoint[0])
                transports[name].add(daemon + '-direct')
    # A named active process without its accepted socket is an incomplete scan.
    for pid, name in owners.items():
        if name in peers and pid not in seen:
            # A privileged parent can hold the socket for a same-account child.
            parent = table[pid][0]
            if parent not in seen or owners.get(parent) != name:
                uncertain(name, 'SSH_CONNECTION_UNCONFIRMED')
    return {'coverage': 'direct-ssh-v1', 'peers': {name: sorted(values) for name, values in peers.items()},
            'transports': {name: sorted(values) for name, values in transports.items()},
            'errors': [{'username': name, 'reason': reason} for name, reason in sorted(errors)]}


def read_auth_log():
    path = Path('/var/log/auth.log')
    if not path.exists():
        path = Path('/var/log/secure')
    with path.open('rb') as stream:
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - 4 * 1024 * 1024))
        if size > 4 * 1024 * 1024:
            stream.readline()  # discard partial first record
        return stream.read(4 * 1024 * 1024).decode('utf-8', errors='replace')


def process_birth(pid):
    # Linux start ticks survive exec and identify PID reuse independently of logs.
    return int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[19])


def observe_session_report(usernames):
    if not usernames:
        return {'coverage': 'direct-ssh-v1', 'peers': {}, 'transports': {}, 'errors': []}
    def run(args):
        return subprocess.run(args, capture_output=True, text=True, timeout=10, check=True).stdout
    def relevant(table):
        return {pid: (parent, command) for pid, (parent, command) in table.items()
                if (DAEMON.match(command) and DAEMON.match(command)[1] == 'dropbear')
                or (OWNER.fullmatch(command) and OWNER.fullmatch(command)[1] in usernames)}
    try:
        processes = run(['ps', '-eo', 'pid=,ppid=,args='])
        table = process_table(processes)
        pids = relevant(table)
        births = {pid: process_birth(pid) for pid in pids}
        boot = int(next(line.split()[1] for line in Path('/proc/stat').read_text().splitlines() if line.startswith('btime ')))
        ticks = os.sysconf('SC_CLK_TCK')
        listeners = run(['ss', '-Hlnpt'])
        sockets = run(['ss', '-Htnp', 'state', 'established'])
        log = read_auth_log()
        if (relevant(process_table(run(['ps', '-eo', 'pid=,ppid=,args=']))) != pids
                or any(process_birth(pid) != birth for pid, birth in births.items())):
            raise ValueError('SSH_PROCESS_UNCONFIRMED')
        return parse_session_report(processes, sockets, listeners, log, usernames,
            process_started={pid: boot + birth / ticks for pid, birth in births.items()}, now=dt.datetime.now().astimezone())
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
        return {'coverage': 'direct-ssh-v1', 'peers': {name: [] for name in usernames}, 'transports': {},
                'errors': [{'username': name, 'reason': 'SSH_OBSERVATION_UNCONFIRMED'} for name in sorted(usernames)]}
