"""Validation of `c2trace regs` (6274) on matched GTA IV functions, against regs.py (lsc4-work/cpp/c2trace) and the game's code.

  python tools/val_gta4_regs.py ADDR [ADDR..]      (Git Bash: . lsc4-work/cpp/c2trace/e.sh first; INCLUDE = XDK include;src)
Env: GTA4_CPP (the cpp repo), LSC4_C2TRACE (dir of regs.py), CCACHE=0 C2TRACE_REMOTE=0.
Per function prints: trace rows, rasim check numbers, regs.py comparison, listing check.  Writes work/val/ADDR.{txt,json}."""
import csv, os, re, subprocess, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CPP = os.environ.get("GTA4_CPP", "G:/Game Dev/large-steal-car-4-cpp")
RT = os.environ.get("LSC4_C2TRACE", "G:/Game Dev/lsc4-work/cpp/c2trace")
RASIM = os.path.join(HERE, "tools/c2rs/target/release/rasim.exe")
ROW = re.compile(r"^\s+(\d+)\s+(\S+)\s+(\w+)\s+(-?\d+)\s+(-?\d+)\s+(\d+)\s+(\d+)\s+(\S+)")

def sh(cmd, cwd=HERE, env=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, errors="replace").stdout

def one(a):
    sym, flags = next((r["symbol"], r["flags"]) for r in csv.DictReader(open(CPP + "/matches.csv")) if r["address"] == a)
    src = "%s/src/%s.cpp" % (CPP, a); out = os.path.join(HERE, "work/val/" + a)
    import shutil; shutil.rmtree(out + ".k", ignore_errors=True)
    txt = sh(["uv", "run", "tools/c2trace.py", "regs", "--c2", "6274", src, "--func", sym, "--all-classes", "--keep", out + ".k",
              "--export", out + ".json", "--", "/c", flags])
    log = open(out + ".k/c2trace.log", errors="replace").read().splitlines()
    ev = {k: sum(1 for l in log if l.startswith("E ") and l.split()[3] == str(k)) for k in (5, 6, 12)}
    open(out + ".txt", "w").write(txt)
    rows = [m.groups() for m in map(ROW.match, txt.splitlines()) if m]
    tr = [dict(pop=int(r[0]), name=r[1], kind=r[2], prio=int(r[3]), ben=int(r[4]), refs=int(r[5]), d=int(r[6]), reg=r[7]) for r in rows]
    rs = sh([RASIM, "check", out + ".json"])
    mt = re.search(r"(\d+) terms, (\d+) pop totals checked; (\d+) mismatches; colouring order: (\d+) of (\d+)", rs)
    # regs.py: (prio, deford, reg-1) in colouring order, colour events only
    sys.path.insert(0, RT); os.chdir(RT)
    import regs as R
    R_, _ = R.trace(src, (flags,))
    mine = [(x["prio"], x.get("deford"), x["reg"]) for x in R_ if x.get("reg") is not None]
    # trace colour events, in the same order, successes only
    num = lambda r: int(r[1:]) + 1 if re.fullmatch(r"r\d+", r) else int(r[2:]) + 33 if re.fullmatch(r"fp\d+", r) else int(r[2:]) + 228 if re.fullmatch(r"vr\d+", r) else None
    got = [(t["prio"], t["d"], num(t["reg"])) for t in tr if num(t["reg"]) is not None]
    # per class (int regs 1..32, fp 33..): the trace lists classes in its own order, regs.py in the compiler's
    import difflib
    def cls(x): return 0 if x[2] < 33 else 1 if x[2] < 228 else 2
    same_prio = same_reg = n = 0; first_diff = None; mine_i = mine
    for c in (0, 1, 2):
        g = [x for x in got if cls(x) == c]; m = [x for x in mine if cls(x) == c]
        sm = difflib.SequenceMatcher(None, g, m, autojunk=False); same_reg += sum(b.size for b in sm.get_matching_blocks())
        sp = difflib.SequenceMatcher(None, [x[:2] for x in g], [x[:2] for x in m], autojunk=False); same_prio += sum(b.size for b in sp.get_matching_blocks())
        n += max(len(g), len(m))
        if first_diff is None and g != m: first_diff = (c, next((i for i in range(min(len(g), len(m))) if g[i] != m[i]), min(len(g), len(m))), g, m)
    # the game's code: callee-saved registers in the original's listing
    os.chdir(CPP)
    lst = sh([sys.executable, "tools/match.py", "src/%s.cpp" % a], cwd=CPP)
    right = [l.split("|", 1)[1] for l in lst.splitlines() if l.startswith("   8") and "|" in l]
    orig_cs = sorted({int(x) for l in right for x in re.findall(r"\br(1[4-9]|2\d|3[01])\b", l)})
    tr_cs = sorted({int(t["reg"][1:]) for t in tr if t["reg"].startswith("r") and int(t["reg"][1:]) >= 14})
    return dict(a=a, sym=sym, flags=flags, ninstr=len(right), tr_pops=len(tr), tr_colored=len(got),
                terms=int(mt.group(1)) if mt else None, mism=int(mt.group(3)) if mt else None,
                order=(int(mt.group(4)), int(mt.group(5))) if mt else None, regs_py_n=len(mine_i),
                same_prio=same_prio, same_reg=same_reg, n_union=n, first_diff=first_diff,
                orig_cs=orig_cs, tr_cs=tr_cs, cs_equal=orig_cs == tr_cs,
                ev=ev, n_int=sum(1 for x in got if x[2] < 33), n_fp=sum(1 for x in got if 33 <= x[2] < 228), n_vr=sum(1 for x in got if x[2] >= 228), n_all=len(got), regs_py_int=sum(1 for x in mine if x[2] < 33), regs_py_fp=sum(1 for x in mine if 33 <= x[2] < 228), regs_py_vr=sum(1 for x in mine if x[2] >= 228), regs_py_all=len(mine), rasim=rs.strip().splitlines()[0] if rs.strip() else "", got=got, mine=mine_i)

if __name__ == "__main__":
    import json
    for a in sys.argv[1:]:
        r = one(a); print(json.dumps({k: v for k, v in r.items() if k not in ("got", "mine", "first_diff")}))
        if r["first_diff"] is not None:
            c, i, g, m = r["first_diff"]; print("  class", c, "first difference at index", i, "trace", g[max(i - 1, 0):i + 2], "regs.py", m[max(i - 1, 0):i + 2])
        os.chdir(HERE)
