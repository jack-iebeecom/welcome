#!/usr/bin/python3 -I
"""Fresh Ubuntu 26.04 gateway. Run with sudo from the initial SSH session."""
import argparse
import contextlib
import ipaddress as ip
import json
import os
import platform
from pathlib import Path
import re
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import time
import zipfile

WG = Path('/etc/wireguard/wg0.conf')
SSH = Path('/etc/ssh/sshd_config.d/00-vpn-gateway.conf')
SOCKET = Path('/etc/systemd/system/ssh.socket.d/zz-vpn-gateway.conf')
BASE = Path('/etc/nftables.conf')
FIRE = Path('/etc/vpn-gateway.nft')
FORWARD = 'vpn-forward.service'
UNIT = Path('/etc/systemd/system') / FORWARD
WGS = 'wg-quick@wg0.service'
ORDER = Path('/etc/systemd/system') / (WGS + '.d/10-vpn-gateway.conf')
CLIENT = Path('/etc/wireguard/vpn-clients')
HELPER = Path('/usr/local/sbin/vpn-gateway')
TARGETS = [SSH, SOCKET, FIRE, WG, UNIT, ORDER, CLIENT, HELPER]
ROLES = {'pc-all': 2, 'mobile-all': 4, 'pc-office': 6, 'mobile-office': 8}
FWD_UNIT = """[Unit]
Description=IPv4 forwarding while the VPN is up
BindsTo=wg-quick@wg0.service
PartOf=wg-quick@wg0.service
After=wg-quick@wg0.service nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/usr/sbin/nft list chain inet vpn_gateway forward
ExecStartPre=/usr/bin/sleep 2
ExecStart=/usr/sbin/sysctl -w net.ipv4.ip_forward=1
ExecStartPost=/usr/bin/sleep 1
ExecStartPost=/usr/bin/grep -qx 1 /proc/sys/net/ipv4/ip_forward
ExecStopPost=/usr/sbin/sysctl -w net.ipv4.ip_forward=0

[Install]
WantedBy=wg-quick@wg0.service
"""
WG_ORDER = """[Unit]
Requires=nftables.service
After=nftables.service
[Service]
ExecStartPre=/usr/sbin/nft list chain inet vpn_gateway forward
"""


class Stop(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Stop(reason)


def run(*cmd, data=None, check=True, timeout=100):
    result = sp.run(cmd, input=data, text=True, capture_output=True, timeout=timeout)
    # Do not echo configuration, key material or subprocess output on errors.
    if check and result.returncode:
        raise Stop(f"{cmd[0]} {' '.join(map(str,cmd[1:3]))} failed ({result.returncode})")
    return result.stdout.strip()


def ok(*cmd):
    return sp.run(cmd, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=30).returncode == 0


def note(s):
    print(s, flush=True)


def put(path, text, mode=0o600):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def public(value):
    addr = ip.IPv4Address(value)
    require(addr.is_global and not addr.is_multicast, 'use a public unicast IPv4 address')
    return str(addr)


def policy(address, number, admins, office, user):
    address = public(address)
    require(1 <= number <= 254, 'site number must be 1-254')
    require(re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user) and user != 'root',
            'use a non-root SSH login with sudo')
    allow = list(dict.fromkeys(public(a.strip()) for a in admins.split(',')))
    routes = [ip.IPv4Network(n.strip()) for n in office.split(',')]
    require(all(n.prefixlen >= 8 and n.is_global and not n.is_multicast for n in routes),
            'OFFICE requires public IPv4 networks, /8 or narrower')
    endpoint = ip.IPv4Network(address + '/32')
    networks = list(ip.collapse_addresses(routes))
    pc = list(ip.collapse_addresses([*networks, endpoint]))
    mobile = []
    for n in pc:
        if endpoint.subnet_of(n):
            mobile.extend(n.address_exclude(endpoint))
        else:
            mobile.append(n)
    require(mobile, 'add an OFFICE destination other than the endpoint')
    return dict(address=address, number=number, prefix=f'10.77.{number}', user=user,
                admins=allow, office=list(map(str, networks)), pc=list(map(str, pc)),
                mobile=list(map(str, sorted(mobile))))


def firewall(p, final):
    a, dev, net = p['address'], p['wan'], p['prefix']
    admins, routes = ', '.join(p['admins']), ', '.join(p['office'])
    close = 'tcp dport 22 ct state new drop' if final else ''
    return f"""destroy table inet vpn_gateway
table inet vpn_gateway {{
    set office {{
        type ipv4_addr
        flags interval
        elements = {{ {routes} }}
    }}
    chain input {{
        type filter hook input priority -10; policy accept;
        iifname "wg0" ip saddr {net}.6 ip daddr {a} tcp dport 51216 accept
        iifname "wg0" ip daddr {net}.1 icmp type echo-request accept
        iifname "wg0" drop
        iifname "{dev}" ip daddr {a} udp dport 51820 accept
        udp dport 51820 drop
        {close}
        iifname "{dev}" ip daddr {a} ip saddr {{ {admins} }} tcp dport 51216 accept
        tcp dport 51216 drop
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
        ct state invalid drop
        iifname "{dev}" oifname "wg0" ip daddr {net}.0/24 ct state established,related accept
        iifname "wg0" ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} drop
        iifname "wg0" oifname "{dev}" ip saddr {{ {net}.2, {net}.4 }} accept
        iifname "wg0" oifname "{dev}" ip saddr {{ {net}.6, {net}.8 }} ip daddr @office accept
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "{dev}" ip saddr {net}.0/24 counter snat ip to {a}
    }}
}}
"""


def ssh_config(p, final):
    ports = [51216] if final else [22, 51216]
    permit = [f"{p['user']}@{p['prefix']}.6/32"] + [f"*@{a}/32" for a in p['admins']]
    config = 'AddressFamily inet\n' + ''.join(f'Port {port}\n' for port in ports)
    config += 'AllowUsers ' + ' '.join(permit) + '\n'
    sock = '[Socket]\nListenStream=\n' + ''.join(f'ListenStream=0.0.0.0:{port}\n' for port in ports)
    return config, sock, permit, ports


def keypair():
    private = run('wg', 'genkey')
    return private, run('wg', 'pubkey', data=private + '\n')


def profiles(p):
    net, number = p['prefix'], p['number']
    sk, pub = keypair()
    server = f'[Interface]\nAddress = {net}.1/24\nListenPort = 51820\nMTU = 1420\nPrivateKey = {sk}\n'
    files, peers = {}, {}
    for role, host in ROLES.items():
        key, peer = keypair()
        addr = f'{net}.{host}/32'
        peers[peer] = addr
        server += f'\n# {role}\n[Peer]\nPublicKey = {peer}\nAllowedIPs = {addr}\n'
        full = role.endswith('-all')
        route = '0.0.0.0/0, ::/0' if full else ', '.join(p[role.split('-')[0]])
        if full:
            addr += f', fd24:c194:7047:{number}::{host}/128'
        dns = 'DNS = 1.1.1.1, 1.0.0.1\n' if full else ''
        files[role] = (f'[Interface]\nPrivateKey = {key}\nAddress = {addr}\nMTU = 1420\n{dns}'
                       f'\n[Peer]\nPublicKey = {pub}\nEndpoint = {p["address"]}:51820\n'
                       f'AllowedIPs = {route}\nPersistentKeepalive = 25\n')
        require(len(files[role]) < 2200, 'too many routes for a mobile QR')
    require(len(peers) == 4 and pub not in peers, 'key generation')
    return server, pub, peers, files


def deliver(mode):
    import pwd
    meta = json.loads((CLIENT / 'site.json').read_text())
    if mode in ('mobile-all', 'mobile-office'):
        require(sys.stdout.isatty(), 'display the QR only on a private terminal')
        note('Private QR. Do not record or share the terminal.')
        with (CLIENT / (mode + '.conf')).open('rb') as config:
            sp.run(['qrencode', '-t', 'ANSIUTF8', '-m', '2'], stdin=config, check=True)
        return
    user, addr, num = meta['user'], meta['address'], meta['number']
    owner = pwd.getpwnam(user)
    folder = Path(tempfile.mkdtemp(prefix='vpn-pc-', dir='/run'))
    package = folder / f'vpn{num:02d}.zip'
    try:
        with zipfile.ZipFile(package, 'x') as out:
            for name in ['all', 'office']:
                out.write(CLIENT / f'pc-{name}.conf', f'vpn{num:02d}-{name}.conf')
        package.chmod(0o400)
        os.chown(package, owner.pw_uid, owner.pw_gid)
        run('systemd-run', '--quiet', '--collect', '--on-active=10min',
            '--timer-property=AccuracySec=1s', '/usr/bin/rm', '-f', '--', str(package))
        os.chown(folder, 0, owner.pw_gid)
        folder.chmod(0o711)
    except BaseException:
        package.unlink(missing_ok=True)
        folder.rmdir()
        raise
    note('Private ZIP valid for 10 minutes. Run in Windows PowerShell:')
    note(f'scp -P 51216 {user}@{addr}:{package} .\\{package.name}')


def active(unit):
    return ok('systemctl', 'is-active', '--quiet', unit)


def enabled(unit):
    return run('systemctl', 'is-enabled', unit, check=False)


def listener(port):
    return bool(run('ss', '-Hlnt', f'sport = :{port}'))


def initial(p, connection):
    import pwd
    osinfo = platform.freedesktop_os_release()
    require(osinfo['ID'] == 'ubuntu' and osinfo['VERSION_ID'] == '26.04', 'requires Ubuntu 26.04')
    require(pwd.getpwnam(p['user']).pw_uid > 0, 'SSH account')
    fields = connection.split()
    require(len(fields) == 4 and fields[2:] == [p['address'], '22'],
            'start from the original IPv4 SSH 22 shell, before sudo -i')
    require(fields[0] in p['admins'], 'current SSH source is outside the approved list')
    route = json.loads(run('ip', '-j', '-4', 'route', 'get', '1.1.1.1'))[0]
    dev = route['dev']
    require(re.fullmatch('[a-zA-Z0-9_.-]{1,15}', dev) and route.get('prefsrc') == p['address'],
            'wrong outbound device or IPv4 address')
    require(' '+p['address']+'/' in run('ip', '-o', '-4', 'addr', 'show', 'dev', dev), 'server IP')
    p['wan'] = dev
    for path in TARGETS + [Path('/sys/class/net/wg0')]:
        require(not os.path.lexists(path), f'already present: {path}')
    require(not Path('/etc/wireguard').is_symlink(), 'WireGuard directory')
    require(not any(Path('/etc/wireguard').glob('*.conf')), 'existing WireGuard configuration')
    net = ip.IPv4Network(p['prefix'] + '.0/24')
    for r in json.loads(run('ip', '-j', '-4', 'route', 'show', 'table', 'all')):
        dst = r.get('dst', 'default')
        if dst not in ('default', '0.0.0.0/0'):
            require(not net.overlaps(ip.IPv4Network(dst, strict=False)), f'route conflict {dst}')
    require(run('sysctl', '-n', 'net.ipv4.ip_forward') == '0', 'existing router')
    require(listener(22) and not listener(51216) and not run('ss', '-Huan', 'sport = :51820'),
            'expected SSH 22 and unused 51216/TCP, 51820/UDP')
    if shutil.which('ufw'):
        require(run('ufw', 'status').startswith('Status: inactive'), 'UFW is active')
    require(not active('firewalld') and not active('docker') and not active(WGS), 'existing services')
    require(not ok('systemctl', 'is-enabled', '--quiet', WGS), 'existing wg0 startup')
    require(run('systemctl', 'show', '-p', 'LoadState', '--value', FORWARD, check=False)
            == 'not-found', 'existing unit')
    p['socket'] = active('ssh.socket')
    require(enabled('ssh.socket' if p['socket'] else 'ssh.service') == 'enabled', 'SSH startup')
    require(run('systemctl', 'show', '-p', 'KillMode', '--value', 'ssh.service') == 'process',
            'unsafe SSH restart mode')
    run('sshd', '-t')
    ssh = run('sshd', '-T')
    require(re.findall(r'^port (\d+)$', ssh, re.M) == ['22'] and
            not re.search('^(allowusers|denyusers|allowgroups|denygroups) ', ssh, re.M),
            'non-default SSH policy')
    if shutil.which('nft'):
        check_tables()


def check_tables():
    # Stock empty filter chains are acceptable, even if nftables has already started.
    for item in json.loads(run('nft', '-j', 'list', 'ruleset'))['nftables']:
        if 'metainfo' in item:
            continue
        obj = item.get('table', item.get('chain', {}))
        require(obj.get('family') == 'inet' and
                (('table' in item and obj.get('name') == 'filter') or
                 ('chain' in item and obj.get('table') == 'filter' and obj.get('policy') == 'accept')),
                'non-default firewall detected')


def packages(d):
    packages = ('openssh-server wireguard-tools nftables iproute2 procps ca-certificates curl wget '
                'nano htop unzip jq rsync bind9-dnsutils iputils-ping unattended-upgrades qrencode').split()
    if run('systemd-detect-virt', '--vm', check=False) == 'vmware':
        packages.append('open-vm-tools')
    apt = ['apt-get', '-y', '--no-remove', '-o', 'DPkg::Lock::Timeout=300',
           '-o', 'Dpkg::Options::=--force-confold']
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l')
    with (d / 'apt.log').open('w') as log:
        for cmd in [['apt-get', '-o', 'APT::Update::Error-Mode=any', 'update'],
                    apt + ['--with-new-pkgs', 'upgrade'],
                    apt + ['--no-install-recommends', 'install'] + packages, ['apt-get', 'check']]:
            result = sp.run(cmd, env=env, stdout=log, stderr=sp.STDOUT, stdin=sp.DEVNULL)
            require(result.returncode == 0, f'package error, see {d}/apt.log')


def restart_ssh(socket):
    Path('/run/sshd').mkdir(mode=0o755, exist_ok=True)
    run('sshd', '-t')
    run('systemctl', 'daemon-reload')
    run('systemctl', 'restart', *(['ssh.socket'] if socket else []), 'ssh.service')


def ports(p, final):
    config, sock, permit, expected = ssh_config(p, final)
    put(SSH, config)
    if p['socket']:
        put(SOCKET, sock, 0o644)
    effective = run('sshd', '-T')
    users = ' '.join(re.findall(r'^allowusers (.*)$', effective, re.M)).split()
    require(set(users) == set(permit), 'effective SSH access list mismatch')
    require(sorted(map(int, re.findall(r'^port (\d+)$', effective, re.M))) == expected,
            'effective SSH port mismatch')
    restart_ssh(p['socket'])
    require(listener(51216) and listener(22) == (not final), 'SSH listeners')


def authenticated(user):
    sockets = run('ss', '-Hntp4', 'state', 'established', '( sport = :51216 )')
    owners = set(re.findall(r'"sshd[^"]*",pid=(\d+)', sockets))
    if not owners:
        return False
    parents, terminals = {}, set()
    for row in run('ps', '-eo', 'pid=,ppid=,tty=,euser:40=,comm=').splitlines():
        pid, parent, tty, login, name = row.split(None, 4)
        parents[pid] = parent
        if tty.startswith('pts/') and login == user and not name.startswith('sshd'):
            terminals.add(pid)
    for pid in terminals:
        seen = set()
        while pid in parents and pid not in seen:
            if pid in owners:
                return True
            seen.add(pid)
            pid = parents[pid]
    return False


@contextlib.contextmanager
def guarded(d):
    import fcntl
    with (d / 'guard').open('a') as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        yield


def restore(d):
    with guarded(d):
        if not (d / 'pending').exists():
            return
        state = json.loads((d / 'state.json').read_text())
        failures = []

        def attempt(label, action, *args):
            try:
                action(*args)
            except Exception:
                failures.append(label)

        # Remove only our dedicated firewall table. Never flush the host ruleset.
        if UNIT.exists():
            attempt('forwarding', run, 'systemctl', 'disable', '--now', FORWARD)
        if WG.exists():
            attempt('wg0', run, 'systemctl', 'disable', '--now', WGS)
            attempt('ip_forward', run, 'sysctl', '-qw', 'net.ipv4.ip_forward=0')
        if FIRE.exists():
            attempt('nft config', shutil.copy2, d / 'nft.before', BASE)
            if not state['nft_enabled']:
                attempt('nft startup', run, 'systemctl', 'disable', 'nftables')
        attempt('firewall', run, 'nft', 'destroy', 'table', 'inet', 'vpn_gateway')
        for file in [SSH, SOCKET, UNIT, ORDER, FIRE, WG, HELPER]:
            if file.exists():
                attempt(file.name, file.unlink)
        if CLIENT.exists():
            for name in [role + '.conf' for role in ROLES] + ['site.json']:
                if (CLIENT / name).exists():
                    attempt(name, (CLIENT / name).unlink)
            attempt('client folder', CLIENT.rmdir)
        attempt('SSH 22', restart_ssh, state['socket'])
        if not listener(22):
            failures.append('port 22')
        require(not failures, 'check recovery from VM console: ' + ', '.join(failures))
        (d / 'pending').rename(d / 'restored')
        note('SSH 22 restored. Package updates retained.')


def check_vpn(pub, peers):
    require(active(WGS) and active(FORWARD), 'VPN services')
    require(run('wg', 'show', 'wg0', 'listen-port') == '51820' and
            run('wg', 'show', 'wg0', 'public-key') == pub, 'WireGuard identity or port')
    live = dict(line.split(None, 1) for line in run('wg', 'show', 'wg0', 'allowed-ips').splitlines())
    require(live == peers, 'WireGuard peer addresses')
    require(run('sysctl', '-n', 'net.ipv4.ip_forward') == '1', 'IPv4 forwarding')
    run('nft', 'list', 'chain', 'inet', 'vpn_gateway', 'forward')


def stage(p, d, server, pub, peers):
    run('nft', '-f', str(d / 'stage.nft'))
    WG.parent.mkdir(mode=0o700, exist_ok=True)
    put(WG, server)
    # Keep privileged sysctl calls out of wg-quick's AppArmor context.
    put(UNIT, FWD_UNIT, 0o644)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'start', WGS)
    run('systemctl', 'start', FORWARD)
    check_vpn(pub, peers)
    ports(p, False)
    for key in sorted(SSH.parent.parent.glob('ssh_host_*_key.pub')):
        note(run('ssh-keygen', '-lf', str(key)))


def commit(p, d, pub, peers, files):
    require((d / 'pending').exists(), 'rollback has already run')
    require(BASE.read_bytes() == (d / 'nft.before').read_bytes(), 'firewall file changed')
    put(FIRE, firewall(p, True))
    put(BASE, BASE.read_text() + f'\ninclude "{FIRE}"\n', BASE.stat().st_mode & 0o777)
    run('nft', '-c', '-f', str(BASE))
    put(ORDER, WG_ORDER, 0o644)
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', 'nftables.service', WGS, FORWARD)
    for unit in ('nftables.service', WGS, FORWARD):
        require(enabled(unit) == 'enabled', f'startup {unit}')
    CLIENT.mkdir(mode=0o700)
    for role, contents in files.items():
        put(CLIENT / (role + '.conf'), contents)
    put(CLIENT / 'site.json', json.dumps({k: p[k] for k in ['address', 'number', 'user']}))
    put(HELPER, (d / 'installer.py').read_text(), 0o700)
    check_vpn(pub, peers)
    require(authenticated(p['user']), 'keep the new SSH session open')
    ports(p, True)
    run('nft', '-f', str(FIRE))
    require(authenticated(p['user']), 'new SSH session lost')
    check_vpn(pub, peers)
    os.sync()
    (d / 'pending').rename(d / 'confirmed')


def install(p, connection):
    import fcntl
    with open('/run/vpn-gateway.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for pending in Path('/root').glob('vpn-install-*/pending'):
            raise Stop(f'previous installation pending, check {pending.parent}')
        initial(p, connection)
        d = Path(tempfile.mkdtemp(prefix='vpn-install-', dir='/root'))
        note(f"1/4  {p['address']} on {p['wan']}  |  {p['prefix']}.0/24  |  {d}/apt.log")
        packages(d)
        initial(p, connection)
        require(BASE.is_file() and not BASE.is_symlink(), 'nftables config')
        require(enabled('nftables') in ['enabled', 'disabled'], 'nftables startup')
        # A fresh system may have the distribution's stock nftables.conf.
        saved = '\n'.join(line.split('#')[0] for line in BASE.read_text().splitlines())
        require(not re.search(r'\b(include|drop|reject|jump|goto|define|vpn_gateway)\b', saved),
                'custom nftables.conf')
        run('nft', '-c', '-f', str(BASE))
        shutil.copy2(BASE, d / 'nft.before')
        put(d / 'state.json', json.dumps(dict(socket=p['socket'], nft_enabled=enabled('nftables') == 'enabled')))
        put(d / 'installer.py', Path(__file__).read_text())
        put(d / 'stage.nft', firewall(p, False))
        run('nft', '-c', '-f', str(d / 'stage.nft'))
        run('nft', '-c', '-f', '-', data=firewall(p, True))
        server, pub, peers, files = profiles(p)
        unit = d.name + '-revert'
        note(f'2/4  Console recovery while pending: python3 -I {d}/installer.py recover')
        run('systemd-run', '--quiet', '--unit=' + unit, '--on-active=24min',
            '--timer-property=AccuracySec=1s', '/usr/bin/python3', '-I', str(d / 'installer.py'), 'recover')
        require(active(unit + '.timer'), 'rollback timer')

        def abort(*_):
            raise Stop('interrupted')

        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, abort)
        try:
            with guarded(d):
                require(active(unit + '.timer'), 'rollback timer')
                put(d / 'pending', '')
                stage(p, d, server, pub, peers)
            end = time.monotonic() + 1200
            note(f"3/4  51216 ready. Open NEW PuTTY {p['user']}@{p['address']}:51216 within 20 minutes.")
            note('Keep both windows open. Wait at the new shell prompt.')
            while not authenticated(p['user']):
                require((d / 'pending').exists() and time.monotonic() < end, 'no new SSH login')
                time.sleep(2)
            with guarded(d):
                commit(p, d, pub, peers, files)
        finally:
            for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
                signal.signal(sig, signal.SIG_IGN)
            restore(d)
            run('systemctl', 'stop', unit + '.timer', check=False)
        note('4/4  vpn ready | SSH 51216 verified | 22 closed | UDP 51820 | 4 peers | forwarding 1')
        note('sudo /usr/local/sbin/vpn-gateway pc')
        note('sudo /usr/local/sbin/vpn-gateway mobile-office')
        note('sudo /usr/local/sbin/vpn-gateway mobile-all')
        if Path('/run/reboot-required').exists():
            note('reboot pending: schedule maintenance after verification')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('command', choices=['install', 'pc', 'mobile-office', 'mobile-all', 'recover'])
    ap.add_argument('--site', type=int)
    ap.add_argument('--ip')
    ap.add_argument('--admins')
    ap.add_argument('--office')
    ap.add_argument('--connection')
    args = ap.parse_args()
    require(sys.platform == 'linux' and os.geteuid() == 0, 'run with sudo on the new Ubuntu server')
    os.umask(0o077)
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C')
    if args.command == 'recover':
        d = Path(__file__).resolve().parent
        require(d.parent == Path('/root') and d.name.startswith('vpn-install-'), 'use the recovery copy')
        restore(d)
    elif args.command != 'install':
        deliver(args.command)
    else:
        require(args.connection and args.admins and args.office, 'missing SSH connection, admins or office')
        address = args.ip or input('Server public IPv4: ').strip()
        site = args.site if args.site is not None else int(input('Site number (1-254): ').strip())
        p = policy(address, site, args.admins, args.office, os.environ.get('SUDO_USER', ''))
        install(p, args.connection)


if __name__ == '__main__':
    try:
        main()
    except Stop as err:
        sys.exit('stop - ' + str(err))
    except BlockingIOError:
        sys.exit('stop - another installation is running')
    except (KeyError, OSError, ValueError, sp.SubprocessError, EOFError) as err:
        sys.exit('stop - ' + type(err).__name__ + ' (check arguments, file access and system services)')
