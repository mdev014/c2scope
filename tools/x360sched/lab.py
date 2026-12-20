"""Trace a corpus of before/after C++ pairs on the Xbox 360 compiler cl 14.00.6251 (alias 6251) and say where each
pair's scheduling and register allocation first differ (docs/c2/port-x360-6251-lsc4.md section 3).

usage (from the repository root, Git Bash: export MSYS_NO_PATHCONV=1 C2TRACE_REMOTE=0 CCACHE=0; C2_BUILD=6251):
  uv run python tools/x360sched/lab.py build   [--lab work/lab]   stock cl.exe on every builds.csv row -> LAB/out
  uv run python tools/x360sched/lab.py hashes  [--lab work/lab] [--dir out|trace]   side hashes against pairs.csv
  uv run python tools/x360sched/lab.py trace   [--lab work/lab] [--jobs 6]   one traced compile per build (scheduler
                                                log of every function, LAB/trace/BUILD/c2trace.log) and one
                                                `c2trace regs --all-classes` compile (LAB/trace/BUILD/regs/)
  uv run python tools/x360sched/lab.py replay  [--lab work/lab]   replay.py over every function of every kept log
  uv run python tools/x360sched/lab.py fill    [--lab work/lab]   LAB/trace-results.csv from trace-template.csv
                                                + LAB/trace-summary.json (kind counts, technique x kind)
  uv run python tools/x360sched/lab.py pair EVIDENCE_ID [--lab work/lab]   one pair, printed in full

LAB holds builds.csv, pairs.csv, trace-template.csv and src/BUILD/*.cpp; nothing in it is executed, only compiled.
A pair is the same symbol of two builds (or two symbols of one). For every pair whose hashes differ, the last Schedule
run of each side (dop2_CodegenFinish: the order that is emitted) is aligned region by region by the position of each
instruction (lex) in its region:
  - a region with another instruction count on the two sides: "structure: N vs M instructions in region R" (or
    "structure: N vs M scheduled regions" when only the region count differs);
  - else the first pick (cycle, slot) where the two sides issue different instructions: each side says why IT picked
    its instruction over the one the other side issued, in why.py's words: a DAG edge (kind: true / anti / output /
    memory store->load, load->store, store->store, volatile, control) from its instruction to the other's or from an
    unissued predecessor; latency (est > cycle); priority A>B with height / nsucc; or unit (same unit used this cycle,
    or busy);
  - else "none": the same issue order everywhere (the instructions differ in operands, or outside a scheduled region).
The pair's kind is the VARIANT side's reason."""
import argparse, csv, hashlib, json, os, re, struct, subprocess, sys, shlex
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
os.environ.setdefault('C2_BUILD', '6251')
XDK = os.environ.get('XDK6274', r'G:\Game Dev\xdk6274\XDK')


# ------------------------------------------------------------------------------------------------ COFF hashes
def coff(path):
    d = open(path, 'rb').read()
    mach, nsec, ts, symp, nsym, opt, fl = struct.unpack_from('<HHIIIHH', d, 0)   # the PowerPC COFF header is little endian
    secs = []
    for i in range(nsec):
        o = 20 + opt + 40 * i
        name, vs, va, rsz, rptr, relp, lnp, nrel, nln, ch = struct.unpack_from('<8sIIIIIIHHI', d, o)
        secs.append((name.rstrip(b'\0').decode('latin1'), rsz, rptr, ch))
    syms, i, stro = [], 0, symp + 18 * nsym
    while i < nsym:
        o = symp + 18 * i
        nm = d[o:o + 8]
        if nm[:4] == b'\0\0\0\0':
            off = struct.unpack_from('<I', nm, 4)[0]
            n = d[stro + off:d.index(b'\0', stro + off)].decode('latin1')
        else:
            n = nm.rstrip(b'\0').decode('latin1')
        val, sn, typ, sc, na = struct.unpack_from('<IhHBB', d, o + 8)
        syms.append((n, val, sn, sc))
        i += 1 + na
    return d, secs, syms


def func_hashes(path):
    """{public code symbol: sha256 of its raw bytes up to the next public code symbol of its section (or its end)}"""
    d, secs, syms = coff(path)
    bysec = defaultdict(list)
    for n, val, sn, sc in syms:
        if sn >= 1 and sc == 2 and secs[sn - 1][3] & 0x20:      # external, in a code section
            bysec[sn].append((val, n))
    out = {}
    for sn, l in bysec.items():
        l.sort()
        _, rsz, rptr, _ = secs[sn - 1]
        for k, (val, n) in enumerate(l):
            end = l[k + 1][0] if k + 1 < len(l) else rsz
            out[n] = hashlib.sha256(d[rptr + val:rptr + end]).hexdigest()
    return out


def rows(lab, name):
    return list(csv.DictReader(open(os.path.join(lab, name), newline='', encoding='utf-8')))


def obj_path(lab, kind, b):
    if kind == 'out':
        return os.path.join(lab, 'out', b + '.obj')
    src = [r for r in rows(lab, 'builds.csv') if r['build_id'] == b][0]['source']
    return os.path.join(lab, 'trace', b, os.path.splitext(os.path.basename(src))[0] + '.obj')


def cmd_build(a):
    env = dict(os.environ, INCLUDE=os.path.join(XDK, 'include', 'xbox'), MSYS_NO_PATHCONV='1')
    env.pop('CL', None); env.pop('_CL_', None)
    cl = os.path.join(XDK, 'bin', 'win32', 'cl.exe')
    os.makedirs(os.path.join(a.lab, 'out'), exist_ok=True)
    bad = 0
    for r in rows(a.lab, 'builds.csv'):
        p = subprocess.run([cl] + shlex.split(r['flags'], posix=False) + [r['source']], cwd=a.lab, env=env,
                           capture_output=True, text=True)
        open(os.path.join(a.lab, 'out', r['build_id'] + '.log'), 'w').write(p.stdout + p.stderr)
        if p.returncode:
            bad += 1
            print('FAIL', r['build_id'])
    print('built %d, failed %d' % (len(rows(a.lab, 'builds.csv')) - bad, bad))


def cmd_hashes(a):
    cache, ok, tot, bad = {}, 0, 0, []
    for r in rows(a.lab, 'pairs.csv'):
        for s in ('baseline', 'variant'):
            b = r[s + '_build']
            if b not in cache:
                cache[b] = func_hashes(obj_path(a.lab, a.dir, b))
            tot += 1
            if cache[b].get(r[s + '_symbol']) == r[s + '_sha256']:
                ok += 1
            else:
                bad.append((r['evidence_id'], s))
    print('side hashes matching: %d of %d' % (ok, tot))
    for x in bad[:20]:
        print('  no match', *x)


# ------------------------------------------------------------------------------------------------ traced compiles
def cl_flags(flags):
    return [f for f in shlex.split(flags, posix=False) if not f.startswith(('/Fo', '/Fa', '/FA'))]


def trace_build(lab, r):
    b = r['build_id']
    d = os.path.join(lab, 'trace', b)
    env = dict(os.environ, MSYS_NO_PATHCONV='1', C2TRACE_REMOTE='0', CCACHE='0', C2TRACE_FUNC='', PYTHONUTF8='1',
               C2_BUILD='6251')
    for k in ('CL', '_CL_'):
        env.pop(k, None)
    fl = cl_flags(r['flags'])
    msgs = []
    if not os.path.exists(os.path.join(d, 'c2trace.log')):
        p = subprocess.run(['uv', 'run', os.path.join(ROOT, 'tools', 'c2sched.py'), '--c2', '6251', '--func', '', '--all',
                            '--keep', d, os.path.join(lab, r['source']), '--'] + fl, cwd=ROOT, env=env,
                           capture_output=True, text=True, errors='replace')
        open(os.path.join(d, 'sched.txt'), 'w', encoding='utf-8').write(p.stdout + p.stderr) \
            if os.path.isdir(d) else None
        if p.returncode or not os.path.exists(os.path.join(d, 'c2trace.log')):
            msgs.append('sched rc %d: %s' % (p.returncode, (p.stdout + p.stderr)[-300:]))
    rd = os.path.join(d, 'regs')
    if not os.path.exists(os.path.join(rd, 'regs.txt')):
        p = subprocess.run(['uv', 'run', os.path.join(ROOT, 'tools', 'c2trace.py'), 'regs', '--c2', '6251',
                            os.path.join(lab, r['source']), '--all-classes', '--keep', rd, '--'] + fl, cwd=ROOT,
                           env=env, capture_output=True, text=True, errors='replace')
        if p.returncode:
            msgs.append('regs rc %d: %s' % (p.returncode, (p.stdout + p.stderr)[-300:]))
        else:
            open(os.path.join(rd, 'regs.txt'), 'w', encoding='utf-8').write(p.stdout)
    return b, msgs


def cmd_trace(a):
    bl = rows(a.lab, 'builds.csv')
    if a.build:
        bl = [r for r in bl if r['build_id'] in a.build]
    bad = {}
    with ThreadPoolExecutor(a.jobs) as ex:
        for b, msgs in ex.map(lambda r: trace_build(a.lab, r), bl):
            if msgs:
                bad[b] = msgs
                print('FAIL', b, msgs)
    print('traced %d builds, %d with a failure' % (len(bl), len(bad)))
    json.dump(bad, open(os.path.join(a.lab, 'trace', 'failures.json'), 'w'), indent=1)


def cmd_replay(a):
    logs = []
    for r in rows(a.lab, 'builds.csv'):
        p = os.path.join(a.lab, 'trace', r['build_id'], 'c2trace.log')
        if os.path.exists(p):
            logs.append(p + ':')           # replay.py's LOG:FUNC with an empty FUNC: every function
    env = dict(os.environ, C2_BUILD='6251', PYTHONUTF8='1')
    p = subprocess.run([sys.executable, os.path.join(HERE, 'replay.py')] + logs, cwd=ROOT, env=env,
                       capture_output=True, text=True, errors='replace')
    open(os.path.join(a.lab, 'trace', 'replay.txt'), 'w', encoding='utf-8').write(p.stdout + p.stderr)
    print(p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr[-500:])


# ------------------------------------------------------------------------------------------------ the analysis
import c2sched      # noqa: E402  (after sys.path / C2_BUILD)

EDGE_NAMES = ((0x20, 'memory store->load'), (0x40, 'memory load->store'), (0x80, 'memory store->store'),
              (0x2000, 'volatile memory'), (0x80000, 'control'), (1, 'true'), (2, 'anti'), (4, 'output'))
MEMBITS = 0x20 | 0x40 | 0x80 | 0x2000


def edge_name(t):
    return '+'.join(n for bit, n in EDGE_NAMES if t & bit) or 'type %x' % t


def edge_kind(t):
    return 'memory edge' if t & MEMBITS else 'register edge'


def norm(s):
    return re.sub(r'\bt\d+\b', 't', s)


class Side:
    """The last Schedule run of one function of one kept log: regions' nodes in lex order and issue sequence."""

    def __init__(self, funcs, name):
        runs = [f for f in funcs if f[0] == name]
        self.ok = bool(runs)
        if not self.ok:
            return
        self.name, pre, post, self.regions = runs[-1]
        self.txt = c2sched.instr_text(pre)
        self.nruns = len(runs)

    def text(self, t):
        return c2sched.short(self.txt.get(t, '?%x' % t))

    def by_lex(self, k):
        N = self.regions[k]['nodes']
        return {n['lex']: t for t, n in N.items() if t}

    def picks(self, k):
        """[(cycle, slot, tuple)] in issue order"""
        out = []
        for c, ts in self.regions[k]['issue']:
            for j, t in enumerate(x for x in ts if x):
                out.append((c, j, t))
        return out


def clip(s, n=48):
    s = re.sub(r'\s+', ' ', s)
    return s if len(s) <= n else s[:n - 1] + '~'


def why(S, k, cyc, slot, x, y):
    """(kind, text): why side S issued tuple x at (cyc, slot) and not y (the instruction the other side issued)."""
    r = S.regions[k]
    N = r['nodes']
    nx, ny = N[x], N[y]
    lx = lambda t: N[t]['lex'] if t in N else 0
    succ, pred = {}, {}
    for e in r['edges']:
        succ.setdefault(e[0], []).append(e)
        pred.setdefault(e[1], []).append(e)
    # a forward DAG path x -> y: y cannot go before x
    st, seen, par = [x], {x}, {}
    while st:
        u = st.pop()
        for e in succ.get(u, ()):
            if e[0] in N and e[1] in N and N[e[1]]['lex'] > N[e[0]]['lex'] and e[1] not in seen:
                seen.add(e[1]); par[e[1]] = e; st.append(e[1])
    if y in seen:
        path, v = [], y
        while v != x:
            e = par[v]; path.append(e); v = e[0]
        path.reverse()
        first = path[0]
        txt = 'DAG edge %d>%d %s' % (lx(first[0]), lx(first[1]), edge_name(first[3]))
        if len(path) > 1:
            txt += ' (path to lex %d, %d edges)' % (ny['lex'], len(path))
        return edge_kind(first[3]), txt
    issued_before = {t for c, ts in r['issue'] for t in ts if t and c < cyc}
    unready = [e for e in pred.get(y, ()) if e[0] in N and e[0] and e[0] not in issued_before]
    if unready:
        e = unready[0]
        return edge_kind(e[3]), 'DAG edge %d>%d %s lat %d (lex %d not ready)' % (lx(e[0]), ny['lex'], edge_name(e[3]), e[2], ny['lex'])
    if ny['est'] > cyc:
        return 'latency', 'latency: lex %d est %d > cycle %d' % (ny['lex'], ny['est'], cyc)
    if (ny['prio'], -ny['lex']) < (nx['prio'], -nx['lex']):
        why_ = 'priority %x>%x (ht %d/%d ns %d/%d%s)' % (nx['prio'], ny['prio'], nx['ht'], ny['ht'], nx['ns'], ny['ns'],
                                                         ', fl %s/%s' % (c2sched.flags(nx['fl']), c2sched.flags(ny['fl']))
                                                         if nx['fl'] != ny['fl'] else '')
        if nx['prio'] == ny['prio']:
            why_ = 'priority tie %x: lex %d before %d' % (nx['prio'], nx['lex'], ny['lex'])
        return 'priority', why_
    return 'unit', 'unit: lex %d (unit %d) key %x ahead but its unit %d is taken or busy at cycle %d slot %d' % (
        ny['lex'], ny['unit'] & 0xffff, ny['prio'], ny['unit'] & 0xffff, cyc, slot)


def diverge(A, B):
    """-> (kind_a, text_a, kind_b, text_b) for the first scheduler divergence of two Sides"""
    if not A.ok or not B.ok:
        t = 'no Schedule run for %s' % ('baseline' if not A.ok else 'variant')
        return 'none', t, 'none', t
    na, nb = len(A.regions), len(B.regions)
    for k in range(min(na, nb)):
        ca, cb = len(A.by_lex(k)), len(B.by_lex(k))
        if ca != cb:
            t = 'structure: %d vs %d instructions in region %d' % (ca, cb, k)
            return 'structure', t, 'structure', t
        pa, pb = A.picks(k), B.picks(k)
        la, lb = A.by_lex(k), B.by_lex(k)
        inv = lambda S, m: {t: lx for lx, t in m.items()}
        ia, ib = inv(A, la), inv(B, lb)
        for p, ((ca_, sa, ta), (cb_, sb, tb)) in enumerate(zip(pa, pb)):
            xa, xb = ia[ta], ib[tb]
            if xa != xb:
                ya, yb = la[xb], lb[xa]      # the other side's pick, as a node of this side's region
                ka, wa = why(A, k, ca_, sa, ta, ya)
                kb, wb = why(B, k, cb_, sb, tb, yb)
                pre = 'region %d pick %d' % (k, p)
                return (ka, '%s cyc %d: %s (lex %d) over lex %d: %s' % (pre, ca_, clip(A.text(ta)), xa, xb, wa),
                        kb, '%s cyc %d: %s (lex %d) over lex %d: %s' % (pre, cb_, clip(B.text(tb)), xb, xa, wb))
    if na != nb:
        t = 'structure: %d vs %d scheduled regions' % (na, nb)
        return 'structure', t, 'structure', t
    # same issue order everywhere: where does the instruction text differ?
    for k in range(na):
        la, lb = A.by_lex(k), B.by_lex(k)
        for lx in sorted(la):
            ta, tb = norm(A.text(la[lx])), norm(B.text(lb[lx]))
            if ta != tb:
                t = 'none: same issue order; region %d lex %d: %s vs %s' % (k, lx, clip(ta, 40), clip(tb, 40))
                return 'none', t, 'none', t
    t = 'none: same issue order and instruction text in all %d scheduled regions' % na
    return 'none', t, 'none', t


# ---- registers
CALLEE = re.compile(r'^(?:[rf](?:1[4-9]|2\d|3[01])|v(?:1[4-9]|2\d|3[01]|6[4-9]|[7-9]\d|1[01]\d|12[0-7]))$')


def parse_regs(path):
    """{function: [(class, pop, var, kind, reg)]} from a kept `regs --all-classes` report"""
    out, cur = {}, None
    if not os.path.exists(path):
        return out
    for ln in open(path, encoding='utf-8', errors='replace'):
        m = re.match(r'^(\S.*?)\s+\((\d+) globregs?\)\s*$', ln)
        if m:
            cur = out.setdefault(m[1], [])
            continue
        if cur is None or not ln.startswith(' '):
            continue
        f = ln.split()
        if len(f) < 8 or not f[0].isdigit():
            continue
        cls = re.search(r'\[(\w+)\]\s*$', ln)
        reg = f[7] if ':' not in f[7] and not f[7].startswith('[') else '-'
        cur.append((cls[1] if cls else '?', int(f[0]), f[1], f[2], reg))
    return out


def reg_notes(RA, RB):
    if RA is None or RB is None:
        return 'no globregs for %s' % ('baseline' if RA is None else 'variant')
    ca = sorted({r[4] for r in RA if CALLEE.match(r[4])}, key=lambda s: (s[0], int(s[1:])))
    cb = sorted({r[4] for r in RB if CALLEE.match(r[4])}, key=lambda s: (s[0], int(s[1:])))
    parts = ['callee-saved ' + ('same (%d)' % len(ca) if ca == cb else '%s vs %s' % (','.join(ca) or '-', ','.join(cb) or '-'))]
    # temporaries are numbered per compile (t165 here, t163 there): key them by their order among temporaries
    def keyed(R):
        seen, out = Counter(), []
        for r in R:
            n = 't' if re.match(r't\d+$', r[2]) else r[2]
            seen[(r[0], n, r[3])] += 1
            out.append(((r[0], n, r[3], seen[(r[0], n, r[3])]), r))
        return out
    ka, kb = keyed(RA), keyed(RB)
    oa, ob = [k[1:3] for k, _ in ka], [k[1:3] for k, _ in kb]
    if oa == ob:
        parts.append('order same (%d)' % len(oa))
    else:
        p = next((i for i, (x, y) in enumerate(zip(oa, ob)) if x != y), min(len(oa), len(ob)))
        xa = oa[p][0] if p < len(oa) else 'end'
        xb = ob[p][0] if p < len(ob) else 'end'
        parts.append('order differs at pop %d (%s vs %s; %d vs %d globregs)' % (p + 1, xa, xb, len(oa), len(ob)))
    rb = dict(kb)
    first = None
    for k, r in ka:
        o = rb.get(k)
        if o is not None and o[4] != r[4]:
            first = 'first reg diff %s pop %d: %s vs %s' % (r[2], r[1], r[4], o[4])
            break
    if first is None:
        first = 'no reg differs among the %d shared candidates' % sum(1 for k, _ in ka if k in rb)
    parts.append(first)
    return '; '.join(parts)


# ---- all pairs
class Lab:
    def __init__(self, lab):
        self.lab = lab
        self.builds = {r['build_id']: r for r in rows(lab, 'builds.csv')}
        self.logs, self.regs, self.hash = {}, {}, {}

    def funcs(self, b):
        if b not in self.logs:
            p = os.path.join(self.lab, 'trace', b, 'c2trace.log')
            self.logs[b] = c2sched.parse(open(p, errors='replace').read(), '') if os.path.exists(p) else None
        return self.logs[b]

    def side(self, b, sym):
        f = self.funcs(b)
        return Side(f, sym) if f is not None else None

    def regtab(self, b):
        if b not in self.regs:
            self.regs[b] = parse_regs(os.path.join(self.lab, 'trace', b, 'regs', 'regs.txt'))
        return self.regs[b]

    def analyse(self, r):
        A, B = self.side(r['baseline_build'], r['baseline_symbol']), self.side(r['variant_build'], r['variant_symbol'])
        if A is None or B is None:
            return None
        ka, ta, kb, tb = diverge(A, B)
        notes = reg_notes(self.regtab(r['baseline_build']).get(r['baseline_symbol']),
                          self.regtab(r['variant_build']).get(r['variant_symbol']))
        return ka, ta, kb, tb, notes


def pair_rows(L):
    return {r['evidence_id']: r for r in rows(L.lab, 'pairs.csv')}


def cmd_fill(a):
    L = Lab(a.lab)
    pairs = pair_rows(L)
    tmpl = rows(a.lab, 'trace-template.csv')
    cols = list(csv.DictReader(open(os.path.join(a.lab, 'trace-template.csv'), newline='', encoding='utf-8')).fieldnames)
    res, kinds, tech = {}, Counter(), defaultdict(Counter)
    traced = failed = 0
    for ev, r in pairs.items():
        if r['baseline_sha256'] == r['variant_sha256']:
            res[ev] = ('identical', 'identical', 'identical', 'identical')
            continue
        x = L.analyse(r)
        if x is None:
            res[ev] = ('failed: no trace', 'failed: no trace', 'failed: no trace', 'failed: no trace')
            failed += 1
            continue
        ka, ta, kb, tb, notes = x
        res[ev] = (ta, tb, notes, kb)
        traced += 1
        kinds[kb] += 1
        tech[r['technique']][kb] += 1
    with open(os.path.join(a.lab, 'trace-results.csv'), 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, cols, lineterminator='\r\n')
        w.writeheader()
        for t in tmpl:
            r = pairs[t['evidence_id']]
            ta, tb, notes, kb = res[t['evidence_id']]
            same = ta == 'identical'
            t['trace_file'] = 'trace/%s/c2trace.log' % t['build_id']
            t['first_scheduler_divergence'] = 'identical' if same else (ta if t['side'] == 'baseline' else tb)
            t['register_allocation_notes'] = 'identical' if same else notes
            w.writerow(t)
    json.dump(dict(traced=traced, failed=failed, kinds=kinds, technique=tech),
              open(os.path.join(a.lab, 'trace-summary.json'), 'w'), indent=1)
    print('pairs traced %d (no trace %d); kinds (variant side) %s' % (traced, failed, dict(kinds)))


def cmd_pair(a):
    L = Lab(a.lab)
    r = pair_rows(L)[a.id]
    print(r['evidence_id'], r['family'], r['technique'], r['result'])
    for s in ('baseline', 'variant'):
        print(' ', s, r[s + '_build'], r[s + '_symbol'], r[s + '_sha256'][:12])
    if r['baseline_sha256'] == r['variant_sha256']:
        print('identical hashes'); return
    x = L.analyse(r)
    if x is None:
        print('no trace (run: lab.py trace)'); return
    ka, ta, kb, tb, notes = x
    print('baseline:', ta); print('variant :', tb); print('regs    :', notes)
    print('traces  : trace/%s/c2trace.log  trace/%s/c2trace.log' % (r['baseline_build'], r['variant_build']))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('cmd', choices=['build', 'hashes', 'trace', 'replay', 'fill', 'pair'])
    ap.add_argument('id', nargs='?')
    ap.add_argument('--lab', default=os.path.join(ROOT, 'work', 'lab'))
    ap.add_argument('--dir', default='out', choices=['out', 'trace'])
    ap.add_argument('--jobs', type=int, default=6)
    ap.add_argument('--build', action='append')
    a = ap.parse_args()
    {'build': cmd_build, 'hashes': cmd_hashes, 'trace': cmd_trace, 'replay': cmd_replay, 'fill': cmd_fill,
     'pair': cmd_pair}[a.cmd](a)


if __name__ == '__main__':
    main()
