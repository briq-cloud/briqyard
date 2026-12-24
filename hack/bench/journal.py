#!/usr/bin/env python3
"""Bench only, on a disposable KVM runner after hack/native-ci.sh: the journal log against the
published releases (upgrade, fallback, kills) and command latency with it off and on. Root."""
import collections, json, os, queue, random, re, secrets, shutil, subprocess, sys, threading, time, urllib.request
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / 'target/release/scoped-execution-native'
D = Path('/var/lib/briqyard/journal-bench')
BINS = D / 'bins'
RESULTS = ROOT / 'bench-results'
NS = 'journal-bench'
DAEMON_ENV = Path('/etc/briqyard/briqyardd.env')
OUT = {'proof': [], 'timing': {}, 'torn_tails': [], 'failures': []}
generation = 0
authority = None
authority_log = None
machines = []


def sh(*args, check=True, timeout=300):
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f'{args}: {r.returncode}: {r.stderr[-600:]} {r.stdout[-300:]}')
    return r.stdout


def note(text):
    print(f'{time.strftime("%H:%M:%S")} {text}', flush=True)


def check(name, ok, detail=''):
    OUT['proof'].append({'check': name, 'ok': bool(ok), 'detail': str(detail)[:300]})
    note(f'{"ok  " if ok else "FAIL"} {name} {detail}')
    if not ok:
        OUT['failures'].append(name)


def fetch_release(tag):
    d = BINS / tag
    d.mkdir(parents=True, exist_ok=True)
    for name in ('briqyardd', 'briqyard-fleet'):
        urllib.request.urlretrieve(
            f'https://github.com/briq-cloud/briqyard/releases/download/{tag}/{name}-linux-x86_64', d / name)
        (d / name).chmod(0o755)


def setup():
    D.mkdir(mode=0o700)
    BINS.mkdir()
    (BINS / 'new').mkdir()
    for name in ('briqyardd', 'briqyard-fleet'):
        shutil.copy2(f'/usr/local/bin/{name}', BINS / 'new' / name)
    for tag in ('v0.2.33', 'v0.2.34'):
        fetch_release(tag)
    sh(str(DRIVER), 'provision', str(D))
    sh('openssl', 'req', '-x509', '-newkey', 'ed25519', '-nodes', '-keyout', str(D / 'key.pem'), '-out',
       str(D / 'cert.pem'), '-days', '1', '-subj', '/CN=scoped-native')
    sh('systemctl', 'stop', 'briqyardd', 'briqyard-fleet')
    config = Path('/etc/briqyard/config.yaml')
    host = yaml.safe_load(config.read_text())
    creds = {r: secrets.token_hex(32) for r in
             ('host_installer', 'host_execution', 'central_installer', 'gateway', 'fleet_administrator')}
    creds['host_administrator'] = host.get('token') or secrets.token_hex(32)
    host['token'] = creds['host_administrator']
    (D / 'credentials.json').write_text(json.dumps(creds))
    (D / 'host-admin').write_text(creds['host_administrator'])
    (D / 'fleet-admin').write_text(creds['fleet_administrator'])
    channel = dict(listen='127.0.0.1:7441', cert=str(D / 'cert.pem'), key=str(D / 'key.pem'),
                   journal=str(D / 'host-journal'), credentials=str(D / 'credentials.json'),
                   verification_keys=str(D / 'verification.json'), central_issuer='central',
                   authority_issuer='authority', audience='runtime')
    host['execution'] = channel
    config.write_text(yaml.safe_dump(host, sort_keys=False))
    host_id = (Path(host['data_dir']) / 'state/meta/host_id.json').read_text()
    fingerprint = sh('openssl', 'x509', '-in', str(D / 'cert.pem'), '-noout', '-fingerprint', '-sha256')
    fingerprint = fingerprint.strip().split('=', 1)[1].replace(':', '').lower()
    a = dict(execution=dict(channel=dict(channel, listen='127.0.0.1:7442', journal=str(D / 'authority-journal')),
                            host_id=host_id, host_url='https://127.0.0.1:7441', authority='native',
                            key_id='native-authority', signing_key=str(D / 'authority.pk8')),
             host_tls_fingerprint=fingerprint, host_administrator_file=str(D / 'host-admin'),
             fleet_administrator_file=str(D / 'fleet-admin'))
    (D / 'authority.yaml').write_text(yaml.safe_dump(a, sort_keys=False))
    for f in D.iterdir():
        if f.is_file():
            f.chmod(0o600)
    os.environ['BRIQYARD_URL'] = 'http://127.0.0.1:7420'
    os.environ['BRIQYARD_TOKEN'] = creds['host_administrator']


def wait_daemon(seconds=90):
    end = time.time() + seconds
    while time.time() < end:
        if subprocess.run(['briqyard', 'status'], capture_output=True).returncode == 0:
            return True
        time.sleep(0.5)
    return False


def set_env(log):
    lines = [l for l in (DAEMON_ENV.read_text().splitlines() if DAEMON_ENV.exists() else [])
             if not l.startswith('BRIQYARD_JOURNAL_LOG=')]
    if log:
        lines.append(f'BRIQYARD_JOURNAL_LOG={log}')
    DAEMON_ENV.write_text(''.join(l + '\n' for l in lines))


def install(path, binary):
    tmp = Path(path + '.next')
    shutil.copy2(binary, tmp)
    os.replace(tmp, path)


def repair(which, label):
    d = D / f'{which}-journal'
    report = sh(str(BINS / 'new/briqyard-fleet'), 'journal', 'repair-tail', str(d), check=False)
    OUT['torn_tails'].append({'journal': which, 'when': label, 'report': report.strip()[:300]})
    note(f'torn tail on the {which} journal ({label}): {report.strip()}')


def start_daemon(version, log, label=''):
    set_env(log)
    install('/usr/local/bin/briqyardd', BINS / version / 'briqyardd')
    sh('systemctl', 'reset-failed', 'briqyardd', check=False)
    sh('systemctl', 'restart', 'briqyardd', check=False)
    if wait_daemon():
        return
    journal = sh('journalctl', '-u', 'briqyardd', '--no-pager', '-n', '40', '-o', 'cat', check=False)
    if 'incomplete frame' in journal:
        sh('systemctl', 'stop', 'briqyardd', check=False)
        repair('host', label)
        sh('systemctl', 'reset-failed', 'briqyardd', check=False)
        sh('systemctl', 'start', 'briqyardd', check=False)
        if wait_daemon():
            return
    raise RuntimeError(f'the daemon did not start ({label}): {journal[-1500:]}')


def start_authority(version, log, label=''):
    global authority, authority_log
    for attempt in (1, 2):
        env = dict(os.environ, BRIQYARD_LOG='info')
        env.pop('BRIQYARD_JOURNAL_LOG', None)
        if log:
            env['BRIQYARD_JOURNAL_LOG'] = log
        authority_log = D / f'authority-{time.time_ns()}.log'
        authority = subprocess.Popen(
            [str(BINS / version / 'briqyard-fleet'), '--config', str(D / 'authority.yaml'), 'authority'],
            stdout=open(authority_log, 'w'), stderr=subprocess.STDOUT, env=env)
        time.sleep(1.5)
        if authority.poll() is None:
            return
        text = authority_log.read_text()
        if 'incomplete frame' in text and attempt == 1:
            repair('authority', label)
            continue
        raise RuntimeError(f'the authority did not start ({label}): {text[-1500:]}')


def stop_authority(sig=15):
    global authority
    if authority and authority.poll() is None:
        authority.send_signal(sig)
        authority.wait(60)
    authority = None


def kill_daemon():
    sh('systemctl', 'kill', '--kill-whom=main', '-s', 'KILL', 'briqyardd', check=False)


def stop_all():
    stop_authority()
    sh('systemctl', 'stop', 'briqyardd', check=False)


def start_all(version, log, label=''):
    start_daemon(version, log, label)
    start_authority(version, log, label)


def ensure_machines():
    for m in machines:
        sh('briqyard', 'machine', 'start', m, check=False)
    end = time.time() + 60
    while time.time() < end:
        if all(subprocess.run(['briqyard', 'machine', 'exec', m, '--', 'true'], capture_output=True,
                              timeout=60).returncode == 0 for m in machines):
            return
        time.sleep(1)
    raise RuntimeError('the machines did not come back')


class Driver:
    def __init__(self):
        global generation
        ensure_machines()
        generation += 1
        self.err = open(D / f'driver-{generation}.log', 'w')
        self.p = subprocess.Popen([str(DRIVER), 'load', str(D), NS, machines[0], machines[1], str(generation)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err, text=True)
        self.lines = queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()
        first = self.lines.get(timeout=180)
        if not first or 'ready' not in first:
            raise RuntimeError(f'the driver did not install: {(D / f"driver-{generation}.log").read_text()[-800:]}')

    def read(self):
        for line in self.p.stdout:
            self.lines.put(json.loads(line))
        self.lines.put(None)

    def send(self, command):
        try:
            self.p.stdin.write(command + '\n')
            self.p.stdin.flush()
        except BrokenPipeError:
            pass

    def collect(self, timeout=600):
        rows = []
        end = time.time() + timeout
        while True:
            row = self.lines.get(timeout=max(1, end - time.time()))
            if row is None:
                return rows, None
            if 'done' in row:
                return rows, row
            rows.append(row)

    def exec(self, prefix, count, concurrency):
        self.send(f'exec {prefix} {count} {concurrency}')
        return self.collect()

    def observe(self, prefix, count):
        self.send(f'observe {prefix} {count}')
        return self.collect()[0]

    def close(self):
        self.send('quit')
        try:
            self.p.wait(30)
        except subprocess.TimeoutExpired:
            self.p.kill()


def journals():
    found = {}
    for which in ('host', 'authority'):
        d = D / f'{which}-journal'
        head = (d / 'journal.json').open('rb').read(6) if (d / 'journal.json').exists() else b''
        log = d / 'journal.log'
        found[which] = {'v2': head == b'{"v":2',
                        'json_bytes': (d / 'journal.json').stat().st_size if (d / 'journal.json').exists() else 0,
                        'log_bytes': log.stat().st_size if log.exists() else None}
    return found


def is_v1():
    return all(not j['v2'] and j['log_bytes'] is None for j in journals().values())


def is_logged():
    return all(j['v2'] and j['log_bytes'] is not None for j in journals().values())


def ran():
    ids = []
    for m in machines:
        ids += sh('briqyard', 'machine', 'exec', m, '--', 'sh', '-c', 'cat /root/ran 2>/dev/null || true').split()
    return collections.Counter(ids)


def completed(rows):
    return {r['id'] for r in rows if r.get('state') == 'completed'}


def states(rows):
    return dict(collections.Counter(f'{r.get("status")}/{r.get("state")}' for r in rows))


ACKED = set()


def verify(driver, label, prefixes):
    """Every command a caller saw complete is known as finished; no command ran twice."""
    missing = []
    for prefix, count in prefixes:
        for row in driver.observe(prefix, count):
            answer = row.get('answer', {})
            if row.get('observed') in ACKED:
                phase = json.dumps(answer)
                if answer.get('state') != 'known' or 'finished' not in phase:
                    missing.append((row['observed'], phase[:120]))
    check(f'{label}: every completed command is known as finished', not missing, missing[:3])
    counts = ran()
    twice = [i for i, n in counts.items() if n > 1]
    lost = [i for i in ACKED if counts[i] == 0]
    check(f'{label}: no command ran twice', not twice, twice[:5])
    check(f'{label}: every completed command ran', not lost, lost[:5])


def run_commands(driver, label, prefix, count, concurrency, expect_all=True):
    rows, _ = driver.exec(prefix, count, concurrency)
    ACKED.update(completed(rows))
    if expect_all:
        check(f'{label}: {count} commands completed', len(completed(rows)) == count, states(rows))
    return rows


def resend(driver, label, prefix, count):
    before = ran()
    rows, _ = driver.exec(prefix, count, 10)
    after = ran()
    again = [i for i in before if after[i] > before[i]]
    check(f'{label}: resending {prefix} runs none again', not again, f'{again[:3]} {states(rows)}')
    ACKED.update(completed(rows))


def reset_journals():
    for which in ('host', 'authority'):
        shutil.rmtree(D / f'{which}-journal', ignore_errors=True)


def upgrade_and_fallback(old):
    note(f'=== upgrade from {old} and back')
    stop_all()
    reset_journals()
    for m in machines:
        sh('briqyard', 'machine', 'start', m, check=False)
    ACKED.clear()
    for m in machines:
        pass
    start_all(old, None, old)
    for m in machines:
        sh('briqyard', 'machine', 'exec', m, '--', 'rm', '-f', '/root/ran', check=False)
    p = old.replace('.', '')
    d = Driver(); run_commands(d, f'{old}', f'{p}a', 100, 10); d.close()
    stop_all()
    start_all('new', 'on', 'upgrade')
    d = Driver()
    verify(d, f'{old} → new, log on', [(f'{p}a', 100)])
    resend(d, f'{old} → new', f'{p}a', 100)
    run_commands(d, 'new, log on', f'{p}b', 200, 25)
    d.close()
    check(f'{old}: the upgraded journals write a log', is_logged(), journals())
    stop_all()
    check(f'{old}: a clean stop leaves v1 files', is_v1(), journals())
    start_all('new', 'on', 'restart')
    d = Driver(); run_commands(d, 'new, log on again', f'{p}c', 50, 10); d.close()
    stop_authority(9)
    kill_daemon()
    sh('systemctl', 'stop', 'briqyardd', check=False)
    check(f'{old}: a kill leaves live logs', is_logged(), journals())
    start_all(old, None, 'fallback')
    check(f'{old}: the old release opens the logs and folds them', is_v1(), journals())
    d = Driver()
    verify(d, f'fallback to {old}', [(f'{p}a', 100), (f'{p}b', 200), (f'{p}c', 50)])
    resend(d, f'fallback to {old}', f'{p}b', 50)
    run_commands(d, f'{old} after fallback', f'{p}d', 50, 10)
    d.close()
    stop_all()
    start_all('new', 'on', 'forward')
    d = Driver()
    verify(d, 'forward again', [(f'{p}d', 50)])
    run_commands(d, 'forward again', f'{p}e', 50, 10)
    d.close()
    # Hand-over: the running daemon checks the installed binary and passes the log on.
    since = int(time.time())
    install('/usr/local/bin/briqyardd', BINS / old / 'briqyardd')
    set_env(None)
    sh('systemctl', 'kill', '--kill-whom=main', '-s', 'USR2', 'briqyardd')
    time.sleep(8)
    log = sh('journalctl', '-u', 'briqyardd', '--since', f'@{since}', '--no-pager', '-o', 'cat', check=False)
    check(f'hand-over to {old} with a live log is taken', 'refused' not in log and wait_daemon(), log[-200:])
    # A hand-over opens a new journal instance, so the authority registers it again (SYL-453).
    stop_all()
    start_all(old, None, 'after the hand-over')
    d = Driver()
    verify(d, f'after the hand-over to {old}', [(f'{p}e', 50)])
    run_commands(d, f'{old} after the hand-over', f'{p}f', 20, 5)
    d.close()
    stop_all()
    start_all('new', None, 'off')
    d = Driver(); run_commands(d, 'new, log off', f'{p}g', 20, 5); d.close()
    check(f'{old}: log off leaves v1 files', is_v1(), journals())


def kills(rounds):
    note(f'=== {rounds} kills under load')
    stop_all()
    reset_journals()
    ACKED.clear()
    start_all('new', 'on', 'kills')
    for m in machines:
        sh('briqyard', 'machine', 'exec', m, '--', 'rm', '-f', '/root/ran', check=False)
    done = []
    random.seed(1025)
    for i in range(rounds):
        target = ('daemon', 'authority', 'both')[i % 3]
        d = Driver()
        prefix = f'k{i}'
        d.send(f'exec {prefix} 120 25')
        first = d.lines.get(timeout=120)
        after = random.uniform(0.0, 2.0)
        time.sleep(after)
        if target in ('authority', 'both'):
            stop_authority(9)
        if target in ('daemon', 'both'):
            kill_daemon()
        rows = [first] if first and 'done' not in first else []
        more, _ = d.collect()
        rows += more
        d.close()
        ACKED.update(completed(rows))
        note(f'kill {i}: {target} {after:.2f}s after the first answer: {states(rows)}')
        stop_authority(9)
        kill_daemon()
        sh('systemctl', 'stop', 'briqyardd', check=False)
        start_all('new', 'on', f'kill {i} ({target})')
        done.append((prefix, 120))
        d = Driver()
        verify(d, f'kill {i} ({target})', [(prefix, 120)])
        resend(d, f'kill {i}', prefix, 40)
        d.close()
    d = Driver()
    verify(d, 'after every kill', done)
    d.close()


def cpu_seconds(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')


def daemon_pid():
    return int(sh('systemctl', 'show', '-p', 'MainPID', '--value', 'briqyardd').strip())


def pct(values, q):
    values = sorted(values)
    return round(values[min(len(values) - 1, int(q * len(values)))], 1) if values else None


def commit_ms(path, since):
    commits = collections.defaultdict(float)
    with open(path) as f:
        f.seek(since)
        for line in f:
            if 'execution_authority_timing' not in line:
                continue
            fields = json.loads(line).get('fields', {})
            if str(fields.get('op', '')).startswith('exec'):
                commits['exec_commit_ms'] += float(fields.get('commit_ms', 0))
                commits['exec_commits'] += float(fields.get('commit_count', 0))
                commits['exec_lock_wait_ms'] += float(fields.get('lock_wait_ms', 0))
    return dict(commits)


def timing(rounds):
    note('=== command latency, log off and on')
    stop_all()
    reset_journals()
    start_all('new', None, 'seed')
    d = Driver(); run_commands(d, 'seed', 'seed', 600, 25); d.close()
    stop_all()
    seed = D / 'seed'
    for which in ('host', 'authority'):
        shutil.copytree(D / f'{which}-journal', seed / which)
    OUT['timing']['seed_bytes'] = {w: (seed / w / 'journal.json').stat().st_size for w in ('host', 'authority')}
    OUT['timing']['arms'] = []
    for r in range(rounds):
        for mode in (('off', 'on') if r % 2 == 0 else ('on', 'off')):
            stop_all()
            reset_journals()
            for which in ('host', 'authority'):
                shutil.copytree(seed / which, D / f'{which}-journal')
            start_all('new', mode, f'timing {mode}')
            d = Driver()
            for concurrency, count in ((1, 60), (25, 250), (100, 300)):
                offset = authority_log.stat().st_size
                cpu = (cpu_seconds(daemon_pid()), cpu_seconds(authority.pid))
                rows, summary = d.exec(f't{r}{mode}{concurrency}', count, concurrency)
                used = (cpu_seconds(daemon_pid()) - cpu[0], cpu_seconds(authority.pid) - cpu[1])
                ms = [x['ms'] for x in rows if x.get('state') == 'completed']
                time.sleep(0.5)
                arm = {'round': r, 'mode': mode, 'concurrency': concurrency, 'count': count,
                       'completed': len(ms), 'p50_ms': pct(ms, 0.5), 'p99_ms': pct(ms, 0.99),
                       'per_s': round(len(ms) / summary['seconds'], 1) if summary and summary['seconds'] else None,
                       'daemon_cpu_ms_per': round(1000 * used[0] / max(1, len(ms)), 2),
                       'authority_cpu_ms_per': round(1000 * used[1] / max(1, len(ms)), 2),
                       'journals': journals(), **commit_ms(authority_log, offset)}
                OUT['timing']['arms'].append(arm)
                note(json.dumps(arm))
            d.close()


def main():
    RESULTS.mkdir(exist_ok=True)
    setup()
    start_all('new', None, 'first')
    sh('briqyard', 'namespace', 'gateway', 'set', NS, '--image', 'python:3.12-alpine', '--memory', '128',
       '--port', '3128', '--', 'python3', '-m', 'http.server', '3128', timeout=600)
    for name, extra in (('primary', ('--egress', 'via:gateway+siblings')), ('sibling', ())):
        out = sh('briqyard', 'machine', 'run', '--namespace', NS, '--name', name, '--image', 'alpine:3.20',
                 '--memory', '256', *extra, '-l', f'briq_id=native-{name}', '-l', f'team={NS}', '--',
                 'sleep', '36000', timeout=600)
        machines.append(json.loads(out)['id'])
    phases = sys.argv[1:] or ['upgrade', 'kills', 'timing']
    try:
        if 'timing' in phases:
            timing(int(os.environ.get('ROUNDS', '3')))
        if 'upgrade' in phases:
            upgrade_and_fallback('v0.2.34')
            upgrade_and_fallback('v0.2.33')
        if 'kills' in phases:
            kills(int(os.environ.get('KILLS', '12')))
    finally:
        (RESULTS / 'journal.json').write_text(json.dumps(OUT, indent=1))
        note(f'checks: {sum(c["ok"] for c in OUT["proof"])} of {len(OUT["proof"])}, torn tails: {len(OUT["torn_tails"])}')
        for f in D.glob('driver-*.log'):
            if f.stat().st_size:
                note(f'{f.name}: {f.read_text()[-300:]}')
        stop_authority()
    sys.exit(1 if OUT['failures'] else 0)


if __name__ == '__main__':
    main()
