#!/usr/bin/env python3
"""Generate and optionally publish routing profiles from local RosPanel GEO files."""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
ORDER = ('block', 'proxy', 'direct')
GEO = Path('/var/lib/rospanel/geo')


def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), *args], text=True).strip()


def varint(buf, pos):
    result = 0
    for shift in range(0, 70, 7):
        if pos >= len(buf):
            raise ValueError('truncated protobuf')
        byte = buf[pos]; pos += 1
        result |= (byte & 127) << shift
        if byte < 128:
            return result, pos
    raise ValueError('invalid protobuf varint')


def fields(buf):
    pos = 0
    while pos < len(buf):
        tag, pos = varint(buf, pos)
        n, wire = tag >> 3, tag & 7
        if not n:
            raise ValueError('invalid protobuf tag')
        if wire == 0:
            v, pos = varint(buf, pos)
            yield n, wire, v
            continue
        if wire == 2:
            size, pos = varint(buf, pos)
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
        else:
            raise ValueError('unsupported protobuf wire type')
        end = pos + size
        if end > len(buf):
            raise ValueError('truncated protobuf field')
        yield n, wire, buf[pos:end]
        pos = end


def categories(data):
    names = set()
    for n, w, entry in fields(memoryview(data)):
        if (n, w) == (1, 2):
            for k, t, value in fields(entry):
                if (k, t) == (1, 2):
                    names.add(bytes(value).decode('utf-8').lower())
                    break
    if not names:
        raise ValueError('empty GEO catalog')
    return names


def read_rules(path, kind, names):
    result = []
    for line_no, raw in enumerate(path.read_text(encoding='utf-8-sig').splitlines(), 1):
        s = raw.split('#', 1)[0].strip().lower()
        if not s:
            continue
        try:
            prefix = 'geoip:' if kind == 'ips' else 'geosite:'
            if s.startswith(prefix):
                if s[len(prefix):] not in names:
                    raise ValueError('unknown GEO category: ' + s)
            elif kind == 'ips':
                s = str(ipaddress.ip_network(s, strict=True))
            else:
                if s.startswith('full:'):
                    p, s = 'full:', s[5:]
                else:
                    p, s = 'domain:', s.removeprefix('domain:').removeprefix('*.').lstrip('.')
                s = s.rstrip('.').encode('idna').decode('ascii')
                if len(s) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in s.split('.')):
                    raise ValueError('invalid domain')
                s = p + s
            if s not in result:
                result.append(s)
        except (ValueError, UnicodeError) as e:
            raise ValueError(f'{path.name}:{line_no}: {e}') from e
    return result


def render(geo_dir, base, old=None):
    blobs = {name: (geo_dir / name).read_bytes() for name in ('geoip.dat', 'geosite.dat')}
    for name, data in blobs.items():
        if len(data) >= 100 * 1024**2:
            raise ValueError(f'{name} exceeds GitHub regular Git file limit')
    names = {k: categories(v) for k, v in blobs.items()}
    rules = {(a, k): read_rules(ROOT / 'rules' / f'{a}-{k}.txt', k, names['geoip.dat' if k == 'ips' else 'geosite.dat']) for a in ORDER for k in ('domains', 'ips')}
    for k in ('domains', 'ips'):
        seen = {}
        for a in ORDER:
            for r in rules[a, k]:
                if r in seen:
                    raise ValueError(f'conflicting rule {r}: {seen[r]} / {a}')
                seen[r] = a
    hashes = {k: hashlib.sha256(v).hexdigest() for k,v in blobs.items()}
    # Content-addressed directory keeps the exact GEO pair associated with a profile.
    version = hashlib.sha256(''.join(hashes.values()).encode()).hexdigest()[:24]
    geo_path = f'release/GEO/{version}'
    urls = {k: f'{base}/{geo_path}/{k}' for k in blobs}
    profile = dict(Name='Highlight VPN', GlobalProxy='true', RouteOrder='block-proxy-direct',
        RemoteDNSType='DoH', RemoteDNSDomain='https://8.8.8.8/dns-query', RemoteDNSIP='8.8.8.8',
        DomesticDNSType='DoH', DomesticDNSDomain='https://77.88.8.8/dns-query', DomesticDNSIP='77.88.8.8',
        Geoipurl=urls['geoip.dat'], Geositeurl=urls['geosite.dat'], DnsHosts={},
        DomainStrategy='IPIfNonMatch', FakeDNS='false', UseChunkFiles='false')
    for a in ORDER:
        profile[a.title()+'Sites'] = rules[a,'domains']
        profile[a.title()+'Ip'] = rules[a,'ips']
    previous = dict(old or {})
    last = int(previous.pop('LastUpdated', '0'))
    profile['LastUpdated'] = str(last if previous == profile else max(int(time.time()), last+1))
    out = {f'{geo_path}/{k}':v for k,v in blobs.items()}
    out.update({f'{geo_path}/{k}.sha256':(v+'\n').encode() for k,v in hashes.items()})
    for client in ('happ','incy'):
        payload = json.dumps(profile, ensure_ascii=False, separators=(',', ':')).encode()
        link = f'{client}://routing/onadd/' + base64.b64encode(payload).decode()
        out[f'release/{client.upper()}/DEFAULT.JSON'] = (json.dumps(profile, ensure_ascii=False, indent=2)+'\n').encode()
        out[f'release/{client.upper()}/DEFAULT.DEEPLINK'] = (link+'\n').encode()
    yaml = ['mode: rule','allow-lan: false','log-level: warning','geodata-mode: true','geo-auto-update: true','geo-update-interval: 24','geox-url:',f'  geoip: "{urls["geoip.dat"]}"',f'  geosite: "{urls["geosite.dat"]}"', 'dns:', '  enable: true', '  enhanced-mode: redir-host', '  nameserver: ["https://8.8.8.8/dns-query"]', '  direct-nameserver: ["https://77.88.8.8/dns-query"]', '  proxy-server-nameserver: ["https://77.88.8.8/dns-query"]','proxies: # LEAVE THIS LINE!', 'proxy-groups:', '  - name: PROXY','    type: select','    proxies:', '    # LEAVE THIS LINE!', 'rules:']
    for a in ORDER:
        target = {'block':'REJECT','proxy':'PROXY','direct':'DIRECT'}[a]
        for k in ('domains','ips'):
            for r in rules[a,k]:
                if r.startswith(('geosite:','geoip:','domain:','full:')):
                    p,v = r.split(':',1)
                    typ = {'geosite':'GEOSITE','geoip':'GEOIP','domain':'DOMAIN-SUFFIX','full':'DOMAIN'}[p]
                else:
                    v = r; typ = 'IP-CIDR6' if ':' in r else 'IP-CIDR'
                yaml.append('  - '+json.dumps(f'{typ},{v},{target}'))
    yaml.append('  - "MATCH,PROXY"')
    out['release/MIHOMO/default.yaml'] = ('\n'.join(yaml)+'\n').encode()
    return out, names, rules


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--geo-dir', type=Path, default=GEO)
    args = ap.parse_args()
    remote = git('remote','get-url','origin')
    m = re.fullmatch(r'(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([\w.-]+)/([\w.-]+?)(?:\.git)?', remote)
    if not m:
        raise ValueError('origin must be a GitHub repository URL without embedded credentials')
    if git('branch','--show-current') != 'main':
        raise ValueError('run on main branch')
    base = f'https://raw.githubusercontent.com/{m[1]}/{m[2]}/main'
    lock = ROOT / '.git' / 'highlight-routing.lock'
    with lock.open('w') as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = ROOT / 'release/HAPP/DEFAULT.JSON'
        old = json.loads(previous.read_text()) if previous.exists() else None
        output, names, rules = render(args.geo_dir, base, old)
        for name, data in output.items():
            path = ROOT / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists() or path.read_bytes() != data:
                tmp = path.with_suffix(path.suffix+'.tmp')
                tmp.write_bytes(data); tmp.replace(path)
        print('GeoSite:', len(names['geosite.dat']), 'GeoIP:', len(names['geoip.dat']))
        print('Rules:', sum(map(len, rules.values())))
        for p in ('release/HAPP/DEFAULT.DEEPLINK','release/INCY/DEFAULT.DEEPLINK','release/MIHOMO/default.yaml'):
            print(f'{base}/{p}')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        raise SystemExit(f'ERROR: {e}')
