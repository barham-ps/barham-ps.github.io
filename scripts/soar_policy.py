#!/usr/bin/env python3
"""Deterministic response policy. No account bans, deletion, key rotation or live mutations."""
import argparse
import itertools
import json
from pathlib import Path
SIGNALS=("release_integrity","malware","data_loss","authorization","collector_liveness","recovery")
STATES=("pass","fail","unknown")
def decide(signals):
    if set(signals)!=set(SIGNALS) or any(v not in STATES for v in signals.values()):
        raise ValueError("incomplete or invalid security evidence")
    blocked=tuple(k for k in SIGNALS if signals[k]!="pass")
    actions=set()
    if blocked:actions.update(("hold_release","preserve_evidence","notify_operator"))
    if signals["authorization"]!="pass":actions.add("review_privileges")
    if signals["collector_liveness"]!="pass":actions.add("review_monitoring")
    if signals["data_loss"]!="pass":actions.add("review_data_boundary")
    if signals["recovery"]!="pass":actions.add("review_recovery")
    if signals["malware"]!="pass":actions.add("isolate_candidate_artifact")
    return {"release_allowed":not blocked,"actions":sorted(actions),"blocked":list(blocked)}
def model_check():
    """Exhaustive finite-state safety check of this decision function, not a proof of the infrastructure."""
    count=0
    for state in itertools.product(STATES,repeat=len(SIGNALS)):
        signals=dict(zip(SIGNALS,state))
        decision=decide(signals)
        expected=all(x=="pass" for x in state)
        assert decision["release_allowed"]==expected
        assert ("hold_release" in decision["actions"])==(not expected)
        if not expected:
            assert {"preserve_evidence","notify_operator"}<=set(decision["actions"])
        assert not {"delete","ban","rotate","rollback","deploy"}&set(decision["actions"])
        for k in SIGNALS:
            # Degrading a signal cannot turn a denied release into a permitted one.
            if signals[k]=="pass":
                assert not decide({**signals,k:"unknown"})["release_allowed"]
        count+=1
    return count
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--model-check",action="store_true");p.add_argument("--signals")
    a=p.parse_args()
    if a.model_check:print(f"Exhaustive response-policy states verified: {model_check()}")
    elif a.signals:
        path=Path(a.signals)
        if path.stat().st_size>4096:raise SystemExit("invalid signal inventory")
        result=decide(json.loads(path.read_bytes()))
        print(json.dumps(result,sort_keys=True))
        if not result["release_allowed"]:raise SystemExit(1)
    else:p.error("choose --model-check or --signals")
