#!/usr/bin/env python3
"""Run with python3 boat_dns.py --output mac.json (or boat.json).

Measures IPv4 system lookups and fresh direct HTTPS HEAD requests. First means
first in this run, since OS and upstream caches may already be warm. Requires
Python 3.9+ and curl. No cache flushes, proxy use, redirects or TLS bypass.
"""
import argparse
import json
import math
import platform
import random
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

HOSTS = """
github.com api.github.com raw.githubusercontent.com objects.githubusercontent.com
codeload.github.com gist.github.com github.blog docs.github.com ghcr.io githubstatus.com
npmjs.com registry.npmjs.org www.npmjs.com yarnpkg.com registry.yarnpkg.com
nodejs.org deno.com deno.land bun.sh pnpm.io
pypi.org files.pythonhosted.org python.org docs.python.org packaging.python.org
astral.sh docs.astral.sh conda.io repo.anaconda.com pypa.io
crates.io index.crates.io static.crates.io docs.rs rust-lang.org
static.rust-lang.org doc.rust-lang.org go.dev proxy.golang.org sum.golang.org
pkg.go.dev rubygems.org repo.maven.apache.org maven.apache.org gradle.org
services.gradle.org nuget.org api.nuget.org packagist.org getcomposer.org
docker.com docs.docker.com registry-1.docker.io auth.docker.io hub.docker.com
quay.io gcr.io registry.k8s.io kubernetes.io helm.sh
deb.debian.org security.debian.org archive.ubuntu.com security.ubuntu.com dl-cdn.alpinelinux.org
brew.sh formulae.brew.sh nixos.org cache.nixos.org archlinux.org
gitlab.com bitbucket.org codeberg.org sourceforge.net git-scm.com
stackoverflow.com developer.mozilla.org w3.org example.com wikipedia.org
openai.com api.openai.com platform.openai.com anthropic.com api.anthropic.com
huggingface.co ollama.com ai.google.dev cloud.google.com aws.amazon.com
vercel.com cloudflare.com developers.cloudflare.com tailwindcss.com react.dev
nextjs.org vite.dev typescriptlang.org eslint.org prettier.io
""".split()
HTTPS = ['github.com', 'registry.npmjs.org', 'pypi.org', 'crates.io', 'api.openai.com']


def lookup(host, gate=None):
    if gate:
        gate.wait(timeout=15)
    start = time.perf_counter_ns()
    try:
        ip = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except OSError as exc:
        return dict(host=host, error=str(exc))
    return dict(host=host, ip=ip, ms=(time.perf_counter_ns() - start) / 1e6)


def burst(hosts, workers):
    # Release one batch together, excluding thread creation from lookup time.
    rows = []
    with ThreadPoolExecutor(workers) as pool:
        for i in range(0, len(hosts), workers):
            batch = hosts[i:i + workers]
            gate = Barrier(len(batch))
            futures = [pool.submit(lookup, host, gate) for host in batch]
            rows.extend(f.result() for f in futures)
    return rows


def request(host, ip=None):
    cmd = ['curl', '-q', '-4', '-sSI', '--noproxy', '*', '--max-time', '8',
           '-o', '/dev/null', '-w', '%{remote_ip} %{http_code} %{time_namelookup} %{time_total}']
    if ip:
        cmd.extend(['--resolve', f'{host}:443:{ip}'])
    result = subprocess.run(cmd + [f'https://{host}/'], capture_output=True, text=True)
    if result.returncode:
        return dict(error=result.stderr.strip())
    remote, status, dns, total = result.stdout.split()
    return dict(ip=remote, status=status, dns_ms=float(dns)*1000, ms=float(total)*1000)


def pair(host, pinned_first):
    row = dict(host=host, pinned_first=pinned_first)
    if pinned_first:
        seed = lookup(host)
        if 'error' in seed:
            return dict(row, error=seed['error'])
        row['pinned'] = request(host, seed['ip'])
    row['normal'] = request(host)
    if 'error' in row['normal']:
        return dict(row, error='normal request failed')
    if not pinned_first:
        row['pinned'] = request(host, row['normal']['ip'])
    normal, pinned = row['normal'], row['pinned']
    if 'error' in pinned or any(normal[k] != pinned[k] for k in ('ip', 'status')):
        return dict(row, error='pinned request failed or IP/status changed')
    row['ms'] = normal['ms'] - pinned['ms']
    return row


def summarize(rows):
    times = sorted(r['ms'] for r in rows if 'error' not in r)
    if not times:
        return dict(ok=0, excluded=len(rows))
    return dict(ok=len(times), excluded=len(rows)-len(times), **{
        f'p{p}': round(times[math.ceil(p * len(times) / 100)-1], 4)
        for p in (50, 95, 99)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--rounds', type=int, choices=range(1, 11), default=4,
                        help='HTTPS pairs per host (default 4)')
    args = parser.parse_args()
    rng = random.Random(42)
    data = dict(platform=platform.platform(), python=platform.python_version(),
                curl=subprocess.check_output(['curl', '-q', '--version'], text=True).splitlines()[0],
                started_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), results={})

    def record(label, rows):
        stats = summarize(rows)
        data['results'][label] = dict(summary_ms=stats, samples=rows)
        args.output.write_text(json.dumps(data, indent=2) + '\n')
        print(label, stats, flush=True)

    hosts = HOSTS.copy()
    rng.shuffle(hosts)
    record('first', [lookup(h) for h in hosts])
    for n in (1, 10, 50, 100):
        rng.shuffle(hosts)
        record(f'repeat_{n}', burst(hosts, n))
    pairs = [pair(h, bool(i % 2)) for i in range(args.rounds) for h in HTTPS]
    record('normal_minus_pinned', pairs)
    record('normal_curl_dns', [dict(ms=r['normal']['dns_ms'], host=r['host'])
                               for r in pairs if 'error' not in r])


if __name__ == '__main__':
    main()
