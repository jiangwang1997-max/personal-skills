"""Read-only TLS and HTTP routing checks. Uses only Python's standard library."""
import argparse
import datetime as dt
import hashlib
import http.client
import re
import secrets
import ssl
import sys
from urllib.parse import urlsplit


def domain(text):
    try:
        host = text.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise argparse.ArgumentTypeError('invalid hostname') from exc
    labels = host.split('.')
    if (len(host) > 253 or len(labels) < 2 or labels[-1].isdigit() or
            not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', s) for s in labels)):
        raise argparse.ArgumentTypeError('use a DNS name without scheme, port or path')
    return host


def http_check(host, path, redirects):
    conn = http.client.HTTPConnection(host, timeout=10)
    try:
        conn.request('GET', path)
        response = conn.getresponse()
        if not redirects:
            print(f'  HTTP-01 missing file: {response.status} (expected 404)')
            return response.status == 404
        dest = urlsplit(response.getheader('Location', ''))
        src = urlsplit(path)
        valid = (response.status in redirects and dest.scheme == 'https' and
                 dest.netloc.lower() in (host, host + ':443') and
                 (dest.path, dest.query, dest.fragment) == (src.path, src.query, ''))
        print(f'  HTTP {response.status} redirect preserves host/path/query: {valid}')
        return valid
    finally:
        conn.close()


def tls_check(host, warn_days):
    conn = http.client.HTTPSConnection(host, timeout=10, context=ssl.create_default_context())
    try:
        conn.connect()
        cert = conn.sock.getpeercert()
        digest = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert['notAfter']), dt.timezone.utc)
        days = (expires - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400
        issuer = ' / '.join(v for group in cert['issuer'] for k, v in group if k in ('organizationName', 'commonName'))
        print(f'  {conn.sock.version()} verified, issuer={issuer}, expires={expires.isoformat()}, days={days:.2f}')
        print('  SAN:', ', '.join(v for k, v in cert['subjectAltName'] if k == 'DNS'))
        print('  SHA256:', digest)
        if days <= warn_days:
            print('  WARNING: within expiry warning window')
            return False
        return True
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('domains', type=domain, nargs='+')
    parser.add_argument('--warn-days', type=int, default=3,
                        help='Warn when at most this many days remain (default: %(default)s).')
    parser.add_argument('--redirect', type=int, choices=[301, 302, 307, 308], nargs='+', default=[308])
    parser.add_argument('--tls-only', action='store_true')
    args = parser.parse_args()
    if args.warn_days < 0:
        parser.error('--warn-days cannot be negative')
    ok = True
    for host in dict.fromkeys(args.domains):
        print(host)
        checks = [(tls_check, (host, args.warn_days))]
        if not args.tls_only:
            checks.extend([(http_check, (host, '/certimate-check?probe=1&tls=1', args.redirect)),
                           (http_check, (host, '/.well-known/acme-challenge/' + secrets.token_hex(16), None))])
        for fn, params in checks:
            try:
                if not fn(*params):
                    ok = False
            except (OSError, http.client.HTTPException, ValueError, KeyError) as exc:
                print(f'  {fn.__name__} failed: {exc}')
                ok = False
    return int(not ok)


if __name__ == '__main__':
    sys.exit(main())
