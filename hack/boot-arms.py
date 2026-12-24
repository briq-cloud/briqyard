#!/usr/bin/env python3
"""PROOF ONLY. Cold boots of Postgres in four arms (first or second host, image or restored
backup), each checked for guest memory corruption. Disposable two-host CI only."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import types

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rq', here / 'restore-qualify.py')
rq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rq)

PROBE = r'''ulimit -c unlimited
cd /
cat /var/lib/dpkg/info/*.md5sums | md5sum -c --quiet --ignore-missing - 2>&1 | grep -vE 'postgresql/17/postgresql.conf.sample|^md5sum: WARNING' | head -20
n=0; for i in $(seq 1 100); do find /data/pg ! -user postgres -exec chown postgres '{}' + || n=$((n+1)); done
echo find_failures=$n
ls /data/core.* 2>/dev/null | head
dmesg | grep -iE 'segfault|general protection|BUG:|corrupt|Oops|mce:|Bad page|bad swap|list_add|list_del' | head -40
echo probe_done
'''
BAD = ('FAILED', 'segfault', 'general protection', 'BUG:', 'corrupt', 'Oops', 'mce:', 'Bad page')
CRASH = ('double free', 'corruption', 'corrupted', 'Segmentation fault', 'malloc():', 'free():', 'BUG:', 'Bad page', 'general protection')
args = types.SimpleNamespace(
    url='http://127.0.0.1:7430', token=os.environ.get('BRIQYARD_TOKEN', ''), cafile=None,
    output='native-logs/arms', source_region='restore-source', destination_region='restore-target',
    store_transfer=str(here / 'native-restore-transfer.sh'), source_offline_hook=None,
    require='', rounds=1, allow_daemon_kill=False)
s = rq.Suite(args)
extra = dict(entrypoint=rq.ENTRY, env={'POSTGRES_HOST_AUTH_METHOD': 'trust', 'PGDATA': '/data/pg'},
             volume={'size_gb': 1, 'mount': '/data'})
src = s.create(rq.POSTGRES, **extra)['id']
s.postgres_ready(src)
s.sql(src, 'CREATE TABLE ledger (id bigint PRIMARY KEY, payload text NOT NULL)')
s.sql(src, "INSERT INTO ledger SELECT i, repeat(md5(i::text),128) FROM generate_series(1,2000) i")
backup, _, _ = s.backup(src)
subprocess.run([args.store_transfer, 'copy', src], check=True, timeout=300)
tally = {}
for i in range(int(os.environ.get('PROOF_BOOTS', '25'))):
    for arm in ('second-image', 'second-restore', 'first-image', 'first-restore'):
        s.round = i
        offhost = arm.startswith('second')
        counts = tally.setdefault(arm, dict(ok=0, crash=0, other=0))
        mid = None
        output = ''
        try:
            if arm.endswith('image'):
                mid = s.create(rq.POSTGRES, offhost=offhost, **extra)['id']
            else:
                mid = s.create(restore={'machine_id': src, 'backup': backup['id']}, offhost=offhost)['id']
            s.postgres_ready(mid)
            probe = s.execute(mid, ['sh', '-c', PROBE], check=False, timeout_ms=180000)
            output = probe['stdout'] + probe['stderr']
            logs = json.dumps(s.api('GET', f'/v1/machines/{mid}/logs?limit=1000'))
            found = [w for w in BAD if w in output] + [w for w in CRASH if w in logs]
            clean = 'find_failures=0' in output and 'probe_done' in output
            if found or not clean:
                raise rq.Failure(f'found={found} clean={clean}')
            counts['ok'] += 1
            s.record('arm', arm=arm, i=i, status='ok')
        except Exception as err:
            logs = ''
            try:
                logs = json.dumps(s.api('GET', f'/v1/machines/{mid}/logs?limit=1000'))
            except Exception:
                pass
            (s.output / f'{arm}-{i}-logs.json').write_text(logs)
            crash = any(w in logs or w in output or w in str(err) for w in CRASH + BAD + ('went down',))
            counts['crash' if crash else 'other'] += 1
            s.record('arm', arm=arm, i=i, status='crash' if crash else 'other', error=str(err)[:600],
                     output=output[-1500:], log_tail=logs[-1500:] if crash else '')
        finally:
            for extra_mid in [m for m in s.machines if m != src]:
                try:
                    s.destroy(extra_mid)
                except Exception as err:
                    s.record('cleanup_error', machine=extra_mid, error=str(err)[:300])
    s.record('tally', after=i + 1, tally=tally)
s.record('final', tally=tally)
