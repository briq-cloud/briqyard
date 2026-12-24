#!/usr/bin/env python3
"""Bench only, on a disposable KVM runner after hack/native-ci.sh: the same workload on builds
of the host binaries that differ only by their profile, alternated on one machine. Root."""
import http.client, json, os, resource, shutil, statistics, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / 'bench-results'
BINARIES = ('briqyardd', 'briqyard', 'briqyard-fleet')
VARIANTS = os.environ['VARIANTS'].split()
ROUNDS = int(os.environ.get('ROUNDS', '5'))
TICK = os.sysconf('SC_CLK_TCK')


def sh(*args, check=True, timeout=300):
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f'{args}: {r.returncode}: {r.stderr[-600:]}')
    return r.stdout


def note(text):
    print(f'{time.strftime("%H:%M:%S")} {text}', flush=True)


class Api:
    def __init__(self, port):
        self.port = port
        self.c = http.client.HTTPConnection('127.0.0.1', port, timeout=120)

    def call(self, method, path, body=None):
        headers = {'Content-Type': 'application/json'}
        if os.environ.get('BRIQYARD_TOKEN'):
            headers['Authorization'] = 'Bearer ' + os.environ['BRIQYARD_TOKEN']
        self.c.request(method, path, json.dumps(body) if body is not None else None, headers)
        r = self.c.getresponse()
        data = r.read()
        if r.status >= 300:
            raise RuntimeError(f'{method} {path}: {r.status} {data[:400]}')
        return json.loads(data) if data else None


def pid(unit):
    return int(sh('systemctl', 'show', '-p', 'MainPID', '--value', unit).strip())


def cpu(p):
    f = Path(f'/proc/{p}/stat').read_text().rsplit(')', 1)[1].split()
    return (int(f[11]) + int(f[12])) / TICK


def rss_kb(p):
    fields = dict(l.split(':', 1) for l in Path(f'/proc/{p}/status').read_text().splitlines())
    return {'rss': int(fields['VmRSS'].split()[0]), 'anon': int(fields['RssAnon'].split()[0])}


def pct(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))]


def wait_ready(api, fleet):
    for _ in range(600):
        try:
            api.call('GET', '/v1/machines?namespace=fill')
            hosts = Api(fleet).call('GET', '/v1/hosts')
            if hosts and all(h['state'] == 'ready' for h in hosts):
                return
        except Exception:
            api.c.close()
        time.sleep(0.2)
    raise RuntimeError('not ready')


def install(variant):
    sh('systemctl', 'stop', 'briqyard-fleet', 'briqyardd')
    host, init = variant.split('+')[0], 's'
    if host == 'init3':
        host, init = 's', 'o3'
    for name in BINARIES:
        shutil.copy2(ROOT / f'target-{host}/release/{name}', f'/usr/local/bin/{name}.next')
        os.replace(f'/usr/local/bin/{name}.next', f'/usr/local/bin/{name}')
    source = ROOT / ('target-init-o3' if init == 'o3' else 'target-s') / 'x86_64-unknown-linux-musl/release/briqyard-init'
    shutil.copy2(source, '/usr/local/bin/briqyard-init.next')
    os.replace('/usr/local/bin/briqyard-init.next', '/usr/local/bin/briqyard-init')
    sh('systemctl', 'reset-failed', 'briqyardd', 'briqyard-fleet', check=False)
    sh('systemctl', 'start', 'briqyardd', 'briqyard-fleet')


def create(api, namespace, name, **extra):
    body = dict(namespace=namespace, name=name, image='alpine:3.20', cmd=['sleep', '36000'],
                size=dict(vcpus=1, memory_mb=128), **extra)
    return api.call('POST', '/v1/machines', body)['id']


def running(api, machine):
    api.call('POST', f'/v1/machines/{machine}/wait?for=running&timeout=120')


def execs(api, machine, count, daemon):
    before, times = cpu(daemon), []
    for _ in range(count):
        t = time.perf_counter()
        r = api.call('POST', f'/v1/machines/{machine}/exec', {'cmd': ['true']})
        times.append((time.perf_counter() - t) * 1000)
        assert r['exit_code'] == 0, r
    return times, (cpu(daemon) - before) * 1000 / count


def parallel_execs(port, machine, count, concurrency, daemon):
    import threading
    times, lock, left = [], threading.Lock(), iter(range(count))

    def work():
        api = Api(port)
        while True:
            with lock:
                if next(left, None) is None:
                    return
            t = time.perf_counter()
            api.call('POST', f'/v1/machines/{machine}/exec', {'cmd': ['true']})
            with lock:
                times.append((time.perf_counter() - t) * 1000)

    before, began = cpu(daemon), time.perf_counter()
    threads = [threading.Thread(target=work) for _ in range(concurrency)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(times) == count
    return times, (cpu(daemon) - before) * 1000 / count, count / (time.perf_counter() - began)


def workload(variant, round_):
    install(variant)
    api, via = Api(7420), Api(7430)
    wait_ready(api, 7430)
    time.sleep(5)
    daemon, fleet = pid('briqyardd'), pid('briqyard-fleet')
    out = {'variant': variant, 'round': round_}

    api.call('GET', '/v1/machines?namespace=fill')
    before, walls, made = cpu(daemon), [], []
    for i in range(20):
        t = time.perf_counter()
        made.append(create(api, 'bench', f'{variant.replace("+", "-")}-{round_}-{i}'))
        running(api, made[-1])
        walls.append((time.perf_counter() - t) * 1000)
    out['create_daemon_cpu_ms'] = (cpu(daemon) - before) * 1000 / len(made)
    out['create_p50_ms'] = statistics.median(walls)

    m = made[0]
    for other in made[1:]:
        api.call('DELETE', f'/v1/machines/{other}')
    time.sleep(2)
    execs(api, m, 100, daemon)
    times, out['exec_daemon_cpu_ms'] = execs(api, m, 3000, daemon)
    out['exec_p50_ms'], out['exec_p99_ms'] = pct(times, 0.5), pct(times, 0.99)
    times, out['exec25_daemon_cpu_ms'], out['exec25_per_s'] = parallel_execs(7420, m, 5000, 25, daemon)
    out['exec25_p50_ms'], out['exec25_p99_ms'] = pct(times, 0.5), pct(times, 0.99)

    fleet_before = cpu(fleet)
    times, _ = execs(via, m, 2000, daemon)
    out['fleet_exec_cpu_ms'] = (cpu(fleet) - fleet_before) * 1000 / 2000
    out['fleet_exec_p50_ms'] = pct(times, 0.5)

    for target, port_api, proc, label in ((7420, api, daemon, 'list'), (7430, via, fleet, 'fleet_list')):
        before, times = cpu(proc), []
        for _ in range(1000):
            t = time.perf_counter()
            listed = port_api.call('GET', '/v1/machines?namespace=fill')
            times.append((time.perf_counter() - t) * 1000)
        assert len(listed) == 100, len(listed)
        out[f'{label}_cpu_ms'] = (cpu(proc) - before) * 1000 / 1000
        out[f'{label}_p50_ms'] = pct(times, 0.5)

    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    before = usage.ru_utime + usage.ru_stime
    for _ in range(300):
        subprocess.run(['/usr/local/bin/briqyard', 'machine', 'ls', '--namespace', 'fill'],
                       check=True, stdout=subprocess.DEVNULL)
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    out['cli_list_cpu_ms'] = (usage.ru_utime + usage.ru_stime - before) * 1000 / 300

    out['daemon_kb'], out['fleet_kb'] = rss_kb(daemon), rss_kb(fleet)
    guest = api.call('POST', f'/v1/machines/{m}/exec', {'cmd': ['cat', '/proc/1/status']})['stdout']
    out['init_rss_kb'] = int(next(l for l in guest.splitlines() if l.startswith('VmRSS')).split()[1])
    api.call('DELETE', f'/v1/machines/{m}')
    note(json.dumps(out))
    return out


def main():
    RESULTS.mkdir(exist_ok=True)
    api = Api(7420)
    for i in range(100):
        create(api, 'fill', f'fill-{i}', start=False)
    rows, sizes = [], {}
    for variant in VARIANTS:
        host = 's' if variant == 'init3' else variant
        sizes[variant] = {n: (ROOT / f'target-{host}/release/{n}').stat().st_size for n in BINARIES}
        init = ROOT / ('target-init-o3' if variant == 'init3' else 'target-s')
        sizes[variant]['briqyard-init'] = (init / 'x86_64-unknown-linux-musl/release/briqyard-init').stat().st_size
    try:
        # One round thrown away: the image, the page cache.
        workload(VARIANTS[0], -1)
        for round_ in range(ROUNDS):
            order = VARIANTS[round_ % len(VARIANTS):] + VARIANTS[:round_ % len(VARIANTS)]
            for variant in (order if round_ % 2 == 0 else order[::-1]):
                rows.append(workload(variant, round_))
    finally:
        summary = {}
        for variant in VARIANTS:
            mine = [r for r in rows if r['variant'] == variant]
            if not mine:
                continue
            flat = [{k: v for k, v in r.items() if not isinstance(v, dict) and k not in ('variant', 'round')}
                    | {f'{k}_{kk}': vv for k, v in r.items() if isinstance(v, dict) for kk, vv in v.items()} for r in mine]
            summary[variant] = {k: {'median': round(statistics.median(x[k] for x in flat), 3),
                                    'min': round(min(x[k] for x in flat), 3),
                                    'max': round(max(x[k] for x in flat), 3)} for k in flat[0]}
        build = json.loads((ROOT / 'build-seconds.json').read_text())
        (RESULTS / 'speed.json').write_text(json.dumps(
            {'rounds': rows, 'summary': summary, 'sizes': sizes, 'build_seconds': build}, indent=1))
        note('build seconds ' + json.dumps(build))
        note('sizes ' + json.dumps(sizes))
        for k in next(iter(summary.values()), {}):
            note(f'{k:26} ' + '  '.join(f'{v}={summary[v][k]["median"]} [{summary[v][k]["min"]}..{summary[v][k]["max"]}]' for v in summary))


if __name__ == '__main__':
    main()
