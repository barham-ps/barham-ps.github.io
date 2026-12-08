#!/usr/bin/env python3
"""SMT proof of the Boolean static-access policy plus implementation truth-table equivalence.
This proves the bounded decision predicate, not URL parsing or the Cloudflare runtime.
"""
import ctypes as C
import ctypes.util
import itertools
import json
import subprocess
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
VARS=("read_method","valid_envelope","allowlisted","private_path","scanner")
FORMULA="(and read_method valid_envelope allowlisted (not private_path) (not scanner))"
def solve(assertions):
    libname=ctypes.util.find_library("z3")
    if not libname:raise RuntimeError("Z3 unavailable; no proof issued")
    lib=C.CDLL(libname)
    def bind(name,args,result):
        f=getattr(lib,name);f.argtypes=args;f.restype=result;return f
    cfg=bind("Z3_mk_config",[],C.c_void_p)()
    ctx=bind("Z3_mk_context",[C.c_void_p],C.c_void_p)(cfg)
    bind("Z3_del_config",[C.c_void_p],None)(cfg)
    evaluate=bind("Z3_eval_smtlib2_string",[C.c_void_p,C.c_char_p],C.c_char_p)
    try:
        program="(set-logic QF_UF)\n"+"\n".join("(declare-const "+v+" Bool)" for v in VARS)+"\n"
        program+="(define-fun permit () Bool "+FORMULA+")\n"
        for condition in assertions:
            program+="(push)\n(assert "+condition+")\n(check-sat)\n(pop)\n"
        return evaluate(ctx,program.encode()).decode().split()
    finally:bind("Z3_del_context",[C.c_void_p],None)(ctx)

def prove():
    bad=["(and permit (not read_method))","(and permit (not valid_envelope))","(and permit (not allowlisted))","(and permit private_path)","(and permit scanner)","(and read_method valid_envelope allowlisted (not private_path) (not scanner) (not permit))"]
    result=solve(bad)
    if result!=["unsat"]*len(bad):raise RuntimeError("SMT proof failed")
    states=list(itertools.product((False,True),repeat=5))
    js='''import {authorizeStatic} from "./worker/waf-policy.mjs"; const states=JSON.parse(process.argv[1]); console.log(JSON.stringify(states.map(s=>authorizeStatic(...s))));'''
    actual=json.loads(subprocess.check_output(["node","--input-type=module","-e",js,json.dumps(states)],cwd=ROOT,text=True,timeout=10))
    expected=[a and b and c and not d and not e for a,b,c,d,e in states]
    if actual!=expected:raise RuntimeError("actual JavaScript decision disagrees with proven model")
    print(f"Z3: {len(bad)} counterexample queries UNSAT; actual JS matches all {len(states)} Boolean input states")
if __name__=="__main__":prove()
