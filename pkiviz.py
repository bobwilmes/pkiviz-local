#!/usr/bin/env python3
"""PKIViz — offline candidate-path analysis, not a browser emulator."""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, dsa
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

UTC = timezone.utc
HERE = Path(__file__).resolve().parent
PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
PEM_CRL = re.compile(rb"-----BEGIN X509 CRL-----.*?-----END X509 CRL-----", re.S)
PROFILES = ("private", "chrome", "firefox", "edge", "apple")
MATCHES = ("p256-ca", "p256-leaf", "rsa-ca-under-3072", "rsa-leaf-under-3072", "sha1-signature")

def parse_date(value):
    if len(value) == 10:
        value += "T00:00:00Z"
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Timestamp must include a timezone")
    return dt.astimezone(UTC)

def iso(dt):
    return dt.isoformat().replace("+00:00", "Z") if dt else None

def run(args, *, data=None, timeout=30):
    return subprocess.run(args, input=data, capture_output=True, timeout=timeout, check=False)

def load_items(path, crl=False):
    data = Path(path).read_bytes()
    pattern = PEM_CRL if crl else PEM_CERT
    pem = x509.load_pem_x509_crl if crl else x509.load_pem_x509_certificate
    der = x509.load_der_x509_crl if crl else x509.load_der_x509_certificate
    blocks = pattern.findall(data)
    return [pem(b) for b in blocks] if blocks else [der(data)]

def fp(c):
    return c.fingerprint(hashes.SHA256()).hex()

def ext(c, cls):
    try:
        return c.extensions.get_extension_for_class(cls).value
    except x509.ExtensionNotFound:
        return None

def is_ca(c):
    b = ext(c, x509.BasicConstraints)
    return bool(b and b.ca)

def key_info(c):
    try:
        k = c.public_key()
        if isinstance(k, ec.EllipticCurvePublicKey):
            return {"type":"EC", "curve":k.curve.name, "bits":k.key_size}
        if isinstance(k, (rsa.RSAPublicKey, dsa.DSAPublicKey)):
            return {"type":"RSA" if isinstance(k, rsa.RSAPublicKey) else "DSA", "bits":k.key_size}
        return {"type":type(k).__name__.lstrip("_")}
    except (UnsupportedAlgorithm, ValueError) as e:
        return {"type":"unsupported", "detail":str(e)}

def inventory(c, anchors, at):
    try:
        h = c.signature_hash_algorithm
        digest = h.name if h else None
    except UnsupportedAlgorithm:
        digest = "unsupported"
    bc = ext(c, x509.BasicConstraints)
    san = ext(c, x509.SubjectAlternativeName)
    eku = ext(c, x509.ExtendedKeyUsage)
    return {"sha256":fp(c), "subject":c.subject.rfc4514_string(),
            "issuer":c.issuer.rfc4514_string(), "serial":format(c.serial_number,"x"),
            "public_key":key_info(c), "signature_oid":c.signature_algorithm_oid.dotted_string,
            "signature_hash":digest, "ca":is_ca(c), "anchor":fp(c) in anchors,
            "path_length":bc.path_length if bc else None,
            "not_before":iso(c.not_valid_before_utc), "not_after":iso(c.not_valid_after_utc),
            "time_valid":c.not_valid_before_utc <= at <= c.not_valid_after_utc,
            "san":[str(n) for n in san] if san else [],
            "eku":[oid.dotted_string for oid in eku] if eku else []}

def signed_by(child, issuer):
    if child.issuer != issuer.subject:
        return False, "issuer name differs"
    try:
        child.verify_directly_issued_by(issuer)
        return True, "signature verified"
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm) as e:
        return False, type(e).__name__

def rules_for(path, profile):
    data = json.loads(Path(path).read_text())
    rules = data["profiles"][profile]
    if not isinstance(rules, list):
        raise ValueError("Profile rules must be a list")
    ids = set()
    for rule in rules:
        if rule["match"] not in MATCHES or rule["id"] in ids:
            raise ValueError("Unknown match or duplicate rule ID")
        ids.add(rule["id"])
        parse_date(rule["deadline"])
        if not all(isinstance(rule[k], str) and rule[k] for k in ("id","source","status")):
            raise ValueError("Rules need nonempty id/source/status")
    return rules, data.get("reviewed")

def match(rule, c, index):
    k = c["public_key"]
    ca = index > 0  # includes the explicitly selected trust anchor
    m = rule["match"]
    if m.startswith("p256"):
        return k.get("curve") in ("secp256r1","prime256v1") and (ca == m.endswith("-ca"))
    if m.startswith("rsa"):
        return k["type"] == "RSA" and k["bits"] < 3072 and (ca == ("-ca-" in m))
    return c["signature_hash"] == "sha1"

def pem_write(path, items):
    path.write_bytes(b"".join(item.public_bytes(serialization.Encoding.PEM) for item in items))

def openssl_verify(path, at, purpose, hostname, crls, require_crl):
    with tempfile.TemporaryDirectory(prefix="pkiviz-") as tmp:
        d = Path(tmp)
        pem_write(d/"leaf.pem", path[:1])
        pem_write(d/"root.pem", path[-1:])
        args = ["openssl","verify","-no-CApath","-no-CAstore","-no-CAfile",
                "-trusted",str(d/"root.pem"),"-attime",str(int(at.timestamp())),
                "-purpose",purpose,"-show_chain","-check_ss_sig"]
        if len(path)>2:
            pem_write(d/"intermediates.pem",path[1:-1])
            args += ["-untrusted",str(d/"intermediates.pem")]
        if hostname:
            import ipaddress
            try:
                ipaddress.ip_address(hostname)
                args += ["-verify_ip",hostname]
            except ValueError:
                args += ["-verify_hostname",hostname]
        if require_crl:
            if not crls:
                return False, "CRL required but none supplied"
            pem_write(d/"crls.pem",crls)
            args += ["-CRLfile",str(d/"crls.pem"),"-crl_check_all"]
        args += [str(d/"leaf.pem")]
        p = run(args)
        detail = (p.stdout+p.stderr).decode(errors="replace").replace(str(d),"<temporary>").strip()
        # Reject an OpenSSL shortcut that omitted a candidate certificate.
        depths = re.findall(r"^depth=(\d+):", detail, flags=re.M)
        if p.returncode == 0 and len(depths) != len(path):
            return False, detail+"\nCandidate length differs from OpenSSL selected chain"
        return p.returncode == 0, detail

def inspect_crls(crls, certs, at):
    result=[]
    for crl in crls:
        signers=[]
        for c in certs.values():
            if c.subject != crl.issuer:
                continue
            try:
                valid=crl.is_signature_valid(c.public_key())
            except (UnsupportedAlgorithm, ValueError, TypeError):
                valid=False
            ku=ext(c,x509.KeyUsage)
            signers.append({"sha256":fp(c),"signature_valid":valid,
                            "crl_sign_allowed":is_ca(c) and (ku is None or ku.crl_sign)})
        a,b=crl.last_update_utc,crl.next_update_utc
        result.append({"sha256":crl.fingerprint(hashes.SHA256()).hex(),
                       "issuer":crl.issuer.rfc4514_string(),"this_update":iso(a),"next_update":iso(b),
                       "fresh_at_evaluation":a<=at and b is not None and at<b,
                       "signers":signers,"entries":[{"serial":format(x.serial_number,"x"),
                       "revocation_date":iso(x.revocation_date_utc)} for x in crl]})
    return result

def analyze(leaf, supplied, roots, crls, at, rules, profile, reviewed, purpose, hostname, require_crl):
    certs={fp(c):c for c in [leaf,*supplied,*roots]}
    anchors={fp(c) for c in roots}
    start=fp(leaf)
    inv={k:inventory(c,anchors,at) for k,c in certs.items()}
    # Index by issuer DN; do not compare every pair in a large CA bundle.
    subjects={}
    for k,c in certs.items():
        subjects.setdefault(c.subject,[]).append(k)
    edges=[]
    paths=[]
    explored=0
    def walk(path):
        nonlocal explored
        explored+=1
        if explored>5000 or len(path)>20:
            raise ValueError("Candidate path search limit exceeded; narrow supplied certificate set")
        cid=path[-1]
        if cid in anchors:
            paths.append(path)
            return
        for iid in subjects.get(certs[cid].issuer,[]):
            if iid in path:
                continue
            good, reason=signed_by(certs[cid],certs[iid])
            edge={"child":cid,"issuer":iid,"signature_valid":good,"detail":reason}
            if edge not in edges:
                edges.append(edge)
            if good:
                walk(path+[iid])
    walk([start])
    reports=[]
    for path in paths:
        chain=[certs[k] for k in path]
        baseline,msg=openssl_verify(chain,at,purpose,hostname,[],False)
        rev_ok,rev_msg=(openssl_verify(chain,at,purpose,hostname,crls,True)
                       if crls or require_crl else (None,"No CRLs supplied; revocation not checked"))
        hits=[]
        for i,k in enumerate(path):
            for rule in rules:
                if match(rule,inv[k],i):
                    due=parse_date(rule["deadline"])
                    hits.append({**rule,"certificate":k,"active":at>=due})
        deadline=min([c.not_valid_after_utc for c in chain]+[parse_date(h["deadline"]) for h in hits])
        active=any(h["active"] for h in hits)
        usable=baseline and rev_ok is not False and not active
        reports.append({"path":path,"openssl_valid":baseline,"openssl_detail":msg,
                        "crl_valid":rev_ok,"crl_detail":rev_msg,"policy_hits":hits,
                        "operational_deadline":iso(deadline),"usable_at_evaluation":usable})
    # Unrelated trust-store certificates stay out of the graph/inventory.
    relevant={start}|{fp(c) for c in supplied}|{k for e in edges for k in (e["child"],e["issuer"])}|{k for p in paths for k in p}
    return {"version":"0.1.1","profile":profile,"policy_reviewed":reviewed,"evaluation":iso(at),
            "purpose":purpose,"hostname":hostname,"leaf":start,"certificates":{k:inv[k] for k in sorted(relevant)},
            "edges":edges,"paths":reports,"crls":inspect_crls(crls,certs,at),
            "result":"candidate_usable" if any(p["usable_at_evaluation"] for p in reports) else "no_usable_candidate",
            "limitations":"Explicit supplied anchors only; not a browser trust verdict; no AIA/OCSP/CT or online revocation. Deadline is a planning bound, not a guarantee."}

def dot_quote(s):
    return json.dumps(str(s),ensure_ascii=False)

def graph(report):
    lines=['digraph PKIViz {','graph [rankdir=TB, bgcolor="white", pad="0.3", labelloc=t, fontname="Helvetica", fontsize=18];',
           'node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10];',
           'edge [fontname="Helvetica", fontsize=9];',
           'label='+dot_quote("PKIViz | X.509 path analysis\n"+report["profile"]+" | "+report["evaluation"]+"\n"+report["result"].replace("_"," ")+" | "+str(len(report["paths"]))+" path(s)")+';']
    hits={h["certificate"]:h["active"] for p in report["paths"] for h in p["policy_hits"]}
    used={k for p in report["paths"] if p["usable_at_evaluation"] for k in p["path"]}
    for k,c in report["certificates"].items():
        key=c["public_key"]
        color="#fee2e2" if not c["time_valid"] or hits.get(k) else "#ffedd5" if k in hits else "#dcfce7" if k in used else "#e5e7eb"
        label="\n".join([c["subject"],"TRUST ANCHOR" if c["anchor"] else "CA" if c["ca"] else "LEAF / end entity",
                         key["type"]+" "+str(key.get("curve",key.get("bits",""))),
                         "Expires "+c["not_after"],"SHA-256 "+k[:16],
                         "Policy cutoff active" if hits.get(k) else "Policy deadline ahead" if k in hits else ""])
        lines.append(f'n{k} [label={dot_quote(label)}, fillcolor="{color}"];')
    for e in report["edges"]:
        color="#15803d" if e["signature_valid"] else "#dc2626"
        style="solid" if e["signature_valid"] else "dashed"
        lines.append(f'n{e["issuer"]} -> n{e["child"]} [color="{color}", style="{style}", label={dot_quote(e["detail"])}];')
    for crl in report["crls"]:
        cid=crl["sha256"]
        valid=any(x["signature_valid"] and x["crl_sign_allowed"] for x in crl["signers"])
        color="#dbeafe" if crl["fresh_at_evaluation"] and valid else "#fee2e2"
        label="\n".join(["CRL: "+crl["issuer"],"Next update "+str(crl["next_update"]),
                         str(len(crl["entries"]))+" revocation entries",
                         "Fresh at evaluation" if crl["fresh_at_evaluation"] else "Not fresh at evaluation"])
        lines.append(f'crl{cid} [shape=note, label={dot_quote(label)}, fillcolor="{color}"];')
        for signer in crl["signers"]:
            if signer["sha256"] in report["certificates"]:
                ok=signer["signature_valid"] and signer["crl_sign_allowed"]
                lines.append(f'n{signer["sha256"]} -> crl{cid} [style=dotted, color={"green" if ok else "red"}, label={dot_quote("CRL signature valid" if ok else "CRL signer failed")}];')
    lines.append("}")
    return "\n".join(lines)+"\n"

def capture(host, port, sigalgs):
    if not re.fullmatch(r"[A-Za-z0-9.:-]+",host) or host.startswith("-") or not 1<=port<=65535:
        raise ValueError("Invalid host or port; use ASCII hostname/IP without URL")
    endpoint=f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    args=["openssl","s_client","-connect",endpoint,"-servername",host,"-showcerts"]
    if sigalgs:
        args+=["-sigalgs",sigalgs]
    p=run(args,data=b"",timeout=20)
    blocks=PEM_CERT.findall(p.stdout)
    if p.returncode or not blocks:
        raise ValueError("TLS capture unsuccessful: "+p.stderr.decode(errors="replace")[-1000:])
    return [x509.load_pem_x509_certificate(b) for b in blocks]

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version", version="PKIViz 0.1.1")
    inp=p.add_mutually_exclusive_group(required=True)
    inp.add_argument("--leaf",help="PEM/DER leaf; first cert if PEM bundle")
    inp.add_argument("--host",help="Explicit TLS endpoint to inspect; no network by default")
    p.add_argument("--port",type=int,default=443)
    p.add_argument("--sigalgs",help="Optional OpenSSL TLS signature-algorithms list for capture")
    p.add_argument("--chain",action="append",default=[],help="Untrusted PEM bundle or DER certificate; repeatable")
    p.add_argument("--trust",action="append",required=True,help="Explicit trusted root PEM bundle or DER; repeatable")
    p.add_argument("--crl",action="append",default=[],help="PEM bundle or DER CRL; repeatable")
    p.add_argument("--require-crl",action="store_true",help="Require full-chain CRL check even if no CRL supplied")
    p.add_argument("--profile",choices=PROFILES,required=True)
    p.add_argument("--policy",default=str(HERE/"policies.json"))
    p.add_argument("--at",default=None,help="UTC date or ISO timestamp with timezone")
    p.add_argument("--purpose",choices=["sslserver","sslclient","any"],default="sslserver")
    p.add_argument("--hostname",help="Expected DNS name or IP (defaults to --host)")
    p.add_argument("--out",required=True,help="New output directory; refuses to overwrite")
    a=p.parse_args(argv)
    try:
        if a.profile!="private" and a.purpose!="sslserver":
            raise ValueError("Public browser profiles apply only to TLS server authentication")
        if a.hostname and a.purpose!="sslserver":
            raise ValueError("Hostname check requires sslserver purpose")
        if a.sigalgs and not a.host:
            raise ValueError("--sigalgs requires --host")
        out=Path(a.out)
        if out.exists():
            raise ValueError("Output directory already exists")
        at=parse_date(a.at) if a.at else datetime.now(UTC)
        rules, reviewed=rules_for(a.policy,a.profile)
        initial=capture(a.host,a.port,a.sigalgs) if a.host else load_items(a.leaf)
        if is_ca(initial[0]):
            raise ValueError("First certificate must be an end-entity certificate, not a CA")
        supplied=initial[1:]+[c for f in a.chain for c in load_items(f)]
        roots=[c for f in a.trust for c in load_items(f)]
        if any(not is_ca(c) or c.subject!=c.issuer or not signed_by(c,c)[0] for c in roots):
            raise ValueError("Trust inputs must be self-signed CA certificates; partial-chain trust is not supported")
        crls=[c for f in a.crl for c in load_items(f,True)]
        report=analyze(initial[0],supplied,roots,crls,at,rules,a.profile,reviewed,a.purpose,a.hostname or a.host,a.require_crl)
        out.mkdir(mode=0o700,parents=True,exist_ok=False)
        (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
        (out/"chain.dot").write_text(graph(report))
        r=run(["dot","-Tsvg",str(out/"chain.dot"),"-o",str(out/"chain.svg")])
        if r.returncode:
            raise ValueError("Graphviz failed: "+r.stderr.decode(errors="replace"))
        print(f'{report["result"]}: {len(report["paths"])} candidate path(s); {out}')
        for k,path in enumerate(report["paths"],1):
            print(f'  Path {k}: usable={path["usable_at_evaluation"]} deadline={path["operational_deadline"]} CRL={path["crl_valid"]}')
        return 0 if report["result"]=="candidate_usable" else 2
    except (ValueError, OSError, KeyError, TypeError, UnsupportedAlgorithm, subprocess.TimeoutExpired) as e:
        print("PKIViz error: "+str(e),file=sys.stderr)
        return 1

if __name__=="__main__":
    sys.exit(main())
