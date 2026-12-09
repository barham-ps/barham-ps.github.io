import hashlib,json,os,sys,tempfile,unittest
from datetime import datetime,timedelta,timezone
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"scripts"))
from independent_approval import verify,run,public_fingerprint,read_small,unique_json,ROLES
from recovery_inventory import verify_recovery

class IndependentApproval(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.trust=self.root/"trust";self.bundle=self.root/"bundle"
        self.trust.mkdir();self.bundle.mkdir();pins={}
        for role in ROLES:
            key=self.root/(role+".key");run("genpkey","-algorithm","Ed25519","-out",key)
            pub=self.trust/(role+".pem");run("pkey","-in",key,"-pubout","-out",pub)
            pins[role]=public_fingerprint(pub)
        (self.trust/"trust.json").write_text(json.dumps(pins))
        self.commit="a"*40;self.digest="b"*64
    def sign(self,purpose="release",digest=None,expired=False):
        now=datetime.now(timezone.utc)
        issued=now-timedelta(hours=2);expires=now+timedelta(hours=-1 if expired else 1)
        payload=dict(schema=1,purpose=purpose,commit=self.commit,digest=digest or self.digest,decision="approve",issued_at=issued.strftime("%Y-%m-%dT%H:%M:%SZ"),expires_at=expires.strftime("%Y-%m-%dT%H:%M:%SZ"))
        f=self.bundle/"approval.json";f.write_text(json.dumps(payload,sort_keys=True,separators=(",",":")))
        for role in ROLES:run("pkeyutl","-sign","-inkey",self.root/(role+".key"),"-rawin","-in",f,"-out",self.bundle/(role+".sig"))
    def test_two_distinct_signatures(self):
        self.sign();self.assertTrue(verify(self.bundle,self.trust,self.commit,self.digest,"release"))
    def test_wrong_digest_and_wrong_purpose(self):
        self.sign()
        for digest,purpose in [("c"*64,"release"),(self.digest,"recovery")]:
            with self.assertRaises(ValueError):verify(self.bundle,self.trust,self.commit,digest,purpose)
    def test_repeated_key_rejected(self):
        self.sign();p=self.trust/"trust.json";v=json.loads(p.read_text());v[ROLES[1]]=v[ROLES[0]];p.write_text(json.dumps(v))
        with self.assertRaises(ValueError):verify(self.bundle,self.trust,self.commit,self.digest,"release")
    def test_missing_or_expired(self):
        self.sign(expired=True)
        with self.assertRaises(ValueError):verify(self.bundle,self.trust,self.commit,self.digest,"release")
        self.sign();(self.bundle/(ROLES[1]+".sig")).unlink()
        with self.assertRaises(ValueError):verify(self.bundle,self.trust,self.commit,self.digest,"release")
    def test_signed_recovery_inventory(self):
        d=self.root/"recovery";d.mkdir();files=[]
        for kind in ["database","storage"]:
            data=("synthetic "+kind).encode();name=kind+".gpg";(d/name).write_bytes(data)
            files.append(dict(name=name,kind=kind,sha256=hashlib.sha256(data).hexdigest(),bytes=len(data)))
        raw=json.dumps(dict(schema=1,files=files)).encode();(d/"inventory.json").write_bytes(raw)
        self.sign("recovery",hashlib.sha256(raw).hexdigest())
        self.assertEqual(verify_recovery(d,self.commit,self.trust,self.bundle),2)
        (d/"storage.gpg").write_bytes(b"altered")
        with self.assertRaises(ValueError):verify_recovery(d,self.commit,self.trust,self.bundle)

    def test_audit_anchor_rejects_rewritten_history(self):
        from audit_checkpoint import check
        old=self.root/"old.json";new=self.root/"new.json"
        old.write_text(json.dumps(dict(schema=1,position=1,digest="a"*64,prior_position=0,prior_digest="0"*64)))
        new.write_text(json.dumps(dict(schema=1,position=2,digest="b"*64,prior_position=1,prior_digest="a"*64)))
        self.sign("audit-anchor",hashlib.sha256(new.read_bytes()).hexdigest())
        self.assertTrue(check(old,new,self.trust,self.bundle,self.commit))
        new.write_text(json.dumps(dict(schema=1,position=2,digest="b"*64,prior_position=1,prior_digest="c"*64)))
        self.sign("audit-anchor",hashlib.sha256(new.read_bytes()).hexdigest())
        with self.assertRaises(ValueError):check(old,new,self.trust,self.bundle,self.commit)

    def test_evidence_read_rejects_symlinks_special_files_and_oversize(self):
        target=self.root/"target";target.write_bytes(b"1234")
        self.assertEqual(read_small(target,4),b"1234")
        with self.assertRaises(ValueError):read_small(target,3)
        link=self.root/"link";link.symlink_to(target)
        with self.assertRaises((ValueError,OSError)):read_small(link,4)
        fifo=self.root/"fifo";os.mkfifo(fifo)
        with self.assertRaises(ValueError):read_small(fifo,4)

    def test_evidence_json_rejects_ambiguous_fields_and_constants(self):
        for raw in (b'{"schema":1,"schema":1}',b'{"schema":NaN}',b'{"nested":{"key":1,"key":2}}'):
            with self.assertRaises(ValueError):unique_json(raw)
        self.assertEqual(unique_json(b'{"schema":1}'),{"schema":1})

    def test_recovery_archive_read_is_size_bound_and_no_follow(self):
        from recovery_inventory import digest
        p=self.root/"archive.gpg";p.write_bytes(b"sample")
        self.assertEqual(digest(p,6),hashlib.sha256(b"sample").hexdigest())
        with self.assertRaises(ValueError):digest(p,5)
        link=self.root/"archive-link.gpg";link.symlink_to(p)
        with self.assertRaises(ValueError):digest(link,6)
        fifo=self.root/"archive-fifo.gpg";os.mkfifo(fifo)
        with self.assertRaises(ValueError):digest(fifo,6)
