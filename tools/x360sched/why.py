"""Name the scheduler decision behind a near miss's first order difference (docs/c2/port-x360-6251-lsc4.md 2).
C2_BUILD=6251 uv run python tools/x360sched/why.py ADDR [SYM]
Reads $NM_DIR/ADDR.diff (LSC4 match.py's side-by-side listing, ours | the game's) and $NM_DIR/ADDR/c2trace.log (a kept
`c2sched.py --c2 6251 --keep` trace); nm.sh makes both. NM_DIR defaults to work/s3/nm.
Ours is mapped to the last Schedule run's issued nodes by aligning register sets (difflib); the first differing row
gives X (ours) and Y (what the game put there); the answer is a forward DAG path X -> Y, Y not ready (an unissued
predecessor), Y's est above the cycle (latency), priority (prio, then lex), or a unit conflict at the pick."""
import sys, re, difflib, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import c2sched
D = os.environ.get('NM_DIR', 'work/s3/nm') + '/'
a = sys.argv[1]
sym = sys.argv[2] if len(sys.argv) > 2 else 'Sub_' + a
REG = re.compile(r'\b(r\d+|f\d+|cr\d|v\d+)\b')
ILREG = re.compile(r'\b(r\d+|fp\d+|cr\d|vr\d+)=')
rows = []
for ln in open(D + a + '.diff', encoding='utf-8', errors='replace'):
    m = re.match(r'^(\*\*|  ) ([0-9a-f]{8})  (.*?)\s*\| (.*)$', ln.rstrip('\n'))
    if m:
        rows.append((m[1] == '**', m[3].strip(), m[4].strip()))
funcs = c2sched.parse(open(D + a + '/c2trace.log', errors='replace').read(), sym)
runs = [f for f in funcs]
name, pre, post, regions = runs[-1]          # the last Schedule run (dop2_CodegenFinish): the order that is emitted
txt = c2sched.instr_text(pre)
seq = []                                      # (region, tuple) in issue order
for k, r in enumerate(regions):
    for c, ts in r['issue']:
        for t in ts:
            if t:
                seq.append((k, t))
def lsig(s):
    regs = sorted(set(x for x in REG.findall(s.split(None, 1)[1] if ' ' in s else '') if x not in ('r1', 'r0')))
    return ' '.join(regs)
def isig(t):
    return ' '.join(sorted(set(x.replace('fp', 'f').replace('vr', 'v') for x in ILREG.findall(txt.get(t, '')) if x not in ('r1', 'r0'))))
ours = [lsig(o) for _, o, _ in rows]
mine = [isig(t) for _, t in seq]
sm = difflib.SequenceMatcher(None, ours, mine, autojunk=False)
m2n = {}
for i, j, n in sm.get_matching_blocks():
    for d in range(n):
        m2n[i + d] = seq[j + d]
# first divergence: ours X at row p, game's Y at row p, Y = ours at a later row q
first = next((p for p, r in enumerate(rows) if r[0]), None)
if first is None:
    print(a, 'no moved row'); sys.exit()
X = rows[first][1]; Yg = rows[first][2]
q = next((p for p in range(first + 1, len(rows)) if rows[p][1] == Yg), None)
norm = lambda s: re.sub(r'\b(r|f|v|cr)\d+', 'R', s)
if q is None:
    q = next((p for p in range(first + 1, len(rows)) if rows[p][0] and norm(rows[p][1]) == norm(Yg)), None)
if q is None:
    q = next((p for p in range(first + 1, len(rows)) if rows[p][1].split()[0] == Yg.split()[0] and lsig(rows[p][1]) == lsig(Yg)), None)
print('%s: ours "%s" where the game has "%s" (ours at row %s)' % (a, X, Yg, q))
if q is None or first not in m2n or q not in m2n:
    print('  not located in the trace (rows %s %s)' % (first in m2n, q in m2n)); sys.exit()
(kx, tx), (ky, ty) = m2n[first], m2n[q]
if kx != ky:
    print('  different regions: X in region %d, Y in region %d -> not a scheduler choice (a region wall)' % (kx, ky)); sys.exit()
r = regions[kx]; N = r['nodes']
nx, ny = N[tx], N[ty]
print('  region %d: X lex %d prio %x est %d unit %d  |  Y lex %d prio %x est %d unit %d' % (
    kx, nx['lex'], nx['prio'], nx['est'], nx['unit'] & 0xffff, ny['lex'], ny['prio'], ny['est'], ny['unit'] & 0xffff))
print('  X: %s\n  Y: %s' % (c2sched.short(txt.get(tx, '?')), c2sched.short(txt.get(ty, '?'))))
succ, pred = {}, {}
for e in r['edges']:
    succ.setdefault(e[0], []).append(e); pred.setdefault(e[1], []).append(e)
# path X -> Y ?
st, seen, par = [tx], {tx}, {}
while st:
    u = st.pop()
    for e in succ.get(u, ()):
        if e[1] in N and e[0] in N and N[e[1]]['lex'] > N[e[0]]['lex'] and e[1] not in seen:
            seen.add(e[1]); par[e[1]] = e; st.append(e[1])
lx = lambda t: N[t]['lex'] if t in N else t
if ty in seen:
    path, v = [], ty
    while v != tx:
        e = par[v]; path.append('%s>%s type %x' % (lx(e[0]), lx(e[1]), e[3])); v = e[0]
    print('  DECISION: DAG edge(s) X -> Y: ' + ', '.join(reversed(path)))
    sys.exit()
# when X issued, where was Y?
cyc_of = {t: c for c, ts in r['issue'] for t in ts if t}
cx = cyc_of[tx]
issued_before = {t for c, ts in r['issue'] for t in ts if t and c < cx}
unready = [e for e in pred.get(ty, ()) if e[0] in N and e[0] not in issued_before and e[0] != 0]
same_cycle = [t for c, ts in r['issue'] for t in ts if t and c == cx]
if unready:
    print('  DECISION: Y not ready at X\'s cycle %d: waits on %s' % (cx, ', '.join('lex %d (type %x)' % (lx(e[0]), e[3]) for e in unready)))
elif (ny['prio'], -ny['lex']) < (nx['prio'], -nx['lex']):
    print('  DECISION: priority: both ready at cycle %d, X prio %x > Y prio %x (ht %d/%d ns %d/%d fl %s/%s)' % (
        cx, nx['prio'], ny['prio'], nx['ht'], ny['ht'], nx['ns'], ny['ns'], c2sched.flags(nx['fl']), c2sched.flags(ny['fl'])))
elif ny['est'] > cx:
    print('  DECISION: latency: Y est %d > cycle %d (X prio %x, Y prio %x)' % (ny['est'], cx, nx['prio'], ny['prio']))
else:
    print('  DECISION: ready-list pick at cycle %d: Y has the higher key (%x vs %x) but was passed over (unit %d busy / taken this cycle by %s)' % (
        cx, ny['prio'], nx['prio'], ny['unit'] & 0xffff, [lx(t) for t in same_cycle]))
