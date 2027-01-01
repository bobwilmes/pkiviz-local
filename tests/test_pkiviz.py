import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE))
import pkiviz as p

def dt(s): return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
def name(s): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,s)])
def issue(subject,key,issuer,signer,ca,serial,expiry="2027-06-01",path_length=None):
    b=(x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
       .public_key(key.public_key()).serial_number(serial)
       .not_valid_before(dt("2026-12-20")).not_valid_after(dt(expiry))
       .add_extension(x509.BasicConstraints(ca,path_length),True)
       .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False)
       .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),False)
       .add_extension(x509.KeyUsage(True,False,not ca,False,False,ca,ca,False,False),True))
    if not ca:
        b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName("example.test")]),False)
        b=b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,ExtendedKeyUsageOID.CLIENT_AUTH]),False)
    return b.sign(signer,hashes.SHA384())
def make_crl(issuer,signer,revoked=None,expiry="2027-05-01"):
    b=(x509.CertificateRevocationListBuilder().issuer_name(name(issuer))
       .last_update(dt("2026-12-25")).next_update(dt(expiry)))
    if revoked:
        b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(revoked)
                                   .revocation_date(dt("2026-12-26")).build())
    return b.sign(signer,hashes.SHA384())

class PKI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rk=ec.generate_private_key(ec.SECP384R1())
        cls.ik=ec.generate_private_key(ec.SECP256R1())
        cls.lk=ec.generate_private_key(ec.SECP256R1())
        cls.root=issue("Root",cls.rk,"Root",cls.rk,True,1,"2030-01-01",2)
        cls.inter=issue("Issuing",cls.ik,"Root",cls.rk,True,2,"2028-01-01",0)
        cls.leaf=issue("example.test",cls.lk,"Issuing",cls.ik,False,3)
        cls.strong=issue("Strong",cls.rk,"Root",cls.rk,True,4,"2028-01-01",0)
        cls.leaf2=issue("example.test",cls.lk,"Strong",cls.rk,False,5)
        cls.rootcrl=make_crl("Root",cls.rk)
        cls.intercrl=make_crl("Issuing",cls.ik)
    def report(self,profile="chrome",date="2027-01-01",leaf=None,chain=None,roots=None,crls=None,hostname="example.test",required=False):
        rules,review=p.rules_for(BASE/"policies.json",profile)
        return p.analyze(leaf or self.leaf,[self.inter] if chain is None else chain,
            [self.root] if roots is None else roots,crls or [],dt(date),rules,profile,review,"sslserver",hostname,required)
    def test_before_cutoff(self):
        r=self.report()
        self.assertEqual(r["result"],"candidate_usable")
        self.assertEqual(r["paths"][0]["operational_deadline"],"2027-03-15T00:00:00Z")
        self.assertFalse(r["paths"][0]["policy_hits"][0]["active"])
    def test_boundary_all_browsers(self):
        for profile in p.PROFILES[1:]:
            with self.subTest(profile=profile):
                r=self.report(profile,"2027-03-15")
                self.assertEqual(r["result"],"no_usable_candidate")
                self.assertTrue(r["paths"][0]["openssl_valid"])
    def test_private_unaffected(self):
        self.assertEqual(self.report("private","2027-03-16")["result"],"candidate_usable")
    def test_leaf_p256_not_blocked(self):
        r=self.report(date="2027-03-16",leaf=self.leaf2,chain=[self.strong])
        self.assertEqual(r["result"],"candidate_usable")
        self.assertEqual(r["paths"][0]["policy_hits"],[])
    def test_root_p256_blocked(self):
        root=issue("P256 Root",self.ik,"P256 Root",self.ik,True,10,"2030-01-01",1)
        inter=issue("Strong",self.rk,"P256 Root",self.ik,True,11,"2028-01-01",0)
        r=self.report(date="2027-03-16",leaf=self.leaf2,chain=[inter],roots=[root])
        self.assertEqual(r["result"],"no_usable_candidate")
        self.assertTrue(r["paths"][0]["openssl_valid"])
    def test_expired(self):
        self.assertFalse(self.report("private","2027-07-01")["paths"][0]["openssl_valid"])
    def test_missing_intermediate(self):
        self.assertEqual(self.report(chain=[])["paths"],[])
    def test_wrong_issuer_signature(self):
        impostor=issue("Issuing",self.rk,"Root",self.rk,True,20,"2028-01-01",0)
        r=self.report(chain=[impostor])
        self.assertFalse(r["edges"][0]["signature_valid"])
        self.assertEqual(r["paths"],[])
    def test_hostname(self):
        self.assertFalse(self.report(hostname="wrong.test")["paths"][0]["openssl_valid"])
    def test_crl_ok(self):
        r=self.report(crls=[self.rootcrl,self.intercrl])
        self.assertTrue(r["paths"][0]["crl_valid"])
        self.assertTrue(r["crls"][1]["signers"][0]["signature_valid"])
    def test_crl_revoked(self):
        r=self.report(crls=[self.rootcrl,make_crl("Issuing",self.ik,3)])
        self.assertFalse(r["paths"][0]["crl_valid"])
        self.assertEqual(r["result"],"no_usable_candidate")
    def test_crl_stale(self):
        r=self.report(date="2027-02-01",crls=[self.rootcrl,make_crl("Issuing",self.ik,expiry="2027-01-15")])
        self.assertFalse(r["paths"][0]["crl_valid"])
        self.assertFalse(r["crls"][1]["fresh_at_evaluation"])
    def test_crl_wrong_signer(self):
        r=self.report(crls=[self.rootcrl,make_crl("Issuing",self.rk)])
        self.assertFalse(r["paths"][0]["crl_valid"])
        self.assertFalse(r["crls"][1]["signers"][0]["signature_valid"])
    def test_missing_required_crl(self):
        self.assertFalse(self.report(required=True)["paths"][0]["crl_valid"])
    def test_missing_one_crl(self):
        self.assertFalse(self.report(crls=[self.intercrl])["paths"][0]["crl_valid"])
    def test_alternate_paths(self):
        rk2=ec.generate_private_key(ec.SECP256R1())
        root2=issue("Other Root",rk2,"Other Root",rk2,True,21,"2030-01-01",2)
        cross=issue("Strong",self.rk,"Other Root",rk2,True,22,"2028-01-01",0)
        r=self.report(date="2027-03-16",leaf=self.leaf2,chain=[self.strong,cross],roots=[self.root,root2])
        self.assertEqual(len(r["paths"]),2)
        self.assertEqual(sum(x["usable_at_evaluation"] for x in r["paths"]),1)
    def test_custom_policy(self):
        r=p.analyze(self.leaf,[self.inter],[self.root],[],dt("2027-01-01"),
          [{"id":"internal","match":"p256-leaf","deadline":"2026-12-31","source":"internal test","status":"proposed"}],
          "private",None,"sslserver","example.test",False)
        self.assertEqual(r["result"],"no_usable_candidate")
    def test_rsa_chain(self):
        rk=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        root=issue("RSA Root",rk,"RSA Root",rk,True,31,"2030-01-01",1)
        inter=issue("RSA Issuing",rk,"RSA Root",rk,True,32,"2028-01-01",0)
        leaf=issue("example.test",self.lk,"RSA Issuing",rk,False,33)
        r=self.report(date="2027-03-16",leaf=leaf,chain=[inter],roots=[root])
        self.assertEqual(r["result"],"candidate_usable")
        self.assertEqual(r["certificates"][p.fp(root)]["public_key"]["bits"],3072)
    def test_private_client_purpose(self):
        r=p.analyze(self.leaf,[self.inter],[self.root],[],dt("2027-03-16"),[],
                    "private",None,"sslclient",None,False)
        self.assertEqual(r["result"],"candidate_usable")
    def test_path_length_violation(self):
        root=issue("Root",self.rk,"Root",self.rk,True,41,"2030-01-01",0)
        r=self.report(roots=[root])
        self.assertFalse(r["paths"][0]["openssl_valid"])
    def test_cli_and_graph(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            p.pem_write(d/"leaf.pem",[self.leaf,self.inter])
            p.pem_write(d/"root.pem",[self.root])
            cmd=[sys.executable,str(BASE/"pkiviz.py"),"--leaf",str(d/"leaf.pem"),"--trust",str(d/"root.pem"),
                 "--profile","chrome","--at","2027-01-01","--hostname","example.test","--out",str(d/"out")]
            result=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn("<svg",(d/"out/chain.svg").read_text())
            self.assertEqual(json.loads((d/"out/report.json").read_text())["result"],"candidate_usable")
            self.assertEqual(subprocess.run(cmd,capture_output=True).returncode,1)

if __name__=="__main__": unittest.main()
