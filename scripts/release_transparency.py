#!/usr/bin/env python3
"""Domain-separated Merkle commitment to the exact public build; no private files."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from validate_public_build import ALLOWED, validate

def digest(data):
    return hashlib.sha256(data).digest()

def leaf(path, sha):
    if path not in ALLOWED or not re.fullmatch(r'[0-9a-f]{64}', sha):
        raise ValueError('invalid public entry')
    return digest(b'\x00' + path.encode() + b'\x00' + bytes.fromhex(sha))

def levels(entries):
    if not entries:
        raise ValueError('empty tree')
    layers = [[leaf(p, h) for p, h in entries]]
    while len(layers[-1]) > 1:
        a = layers[-1]
        layers.append([digest(b'\x01' + a[i] + a[min(i+1,len(a)-1)]) for i in range(0,len(a),2)])
    return layers

def create(root, commit):
    if not re.fullmatch(r'[0-9a-f]{40}',commit):
        raise ValueError('invalid commit')
    validate(root)
    entries = [(p,hashlib.sha256((Path(root)/p).read_bytes()).hexdigest()) for p in sorted(ALLOWED)]
    layers = levels(entries)
    proofs = {}
    for idx,(p,h) in enumerate(entries):
        proof = []
        for layer in layers[:-1]:
            other = min(idx ^ 1,len(layer)-1)
            proof.append(layer[other].hex())
            idx //= 2
        proofs[p] = {'sha256':h,'siblings':proof}
    return {'schema':'barham-release-merkle-v1','commit':commit,'root':layers[-1][0].hex(),'files':proofs}

def verify_proof(path, sha, siblings, root, index, count):
    if not isinstance(siblings,list) or len(siblings) != (count-1).bit_length():
        return False
    try:
        cur = leaf(path,sha)
        for item in siblings:
            if not re.fullmatch(r'[0-9a-f]{64}',item):
                return False
            other = bytes.fromhex(item)
            cur = digest(b'\x01'+(other+cur if index%2 else cur+other))
            index //= 2
        return cur.hex() == root
    except (ValueError,TypeError):
        return False

def verify(root, receipt, commit):
    # Recompute all content, position and proofs; reject extra or missing fields.
    expected = create(root,commit)
    if receipt != expected:
        raise ValueError('release commitment mismatch')
    for i,(path,item) in enumerate(sorted(receipt['files'].items())):
        if not verify_proof(path,item['sha256'],item['siblings'],receipt['root'],i,len(ALLOWED)):
            raise ValueError('invalid inclusion proof')
    return expected['root']

if __name__ == '__main__':
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=('create','verify'))
    p.add_argument('root',type=Path)
    p.add_argument('commit')
    p.add_argument('receipt',type=Path)
    a=p.parse_args()
    if a.mode=='create':
        a.receipt.write_text(json.dumps(create(a.root,a.commit),sort_keys=True,separators=(',',':'))+'\n')
    else:
        print('Verified release Merkle root:',verify(a.root,json.loads(a.receipt.read_text()),a.commit))
