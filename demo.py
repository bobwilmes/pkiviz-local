#!/usr/bin/env python3
"""Generate a synthetic public-only certificate/CRL example; never export keys."""
import argparse
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/"tests"))
from test_pkiviz import PKI, p
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory",help="New demo directory")
a=parser.parse_args()
d=Path(a.directory)
d.mkdir(mode=0o700,parents=True,exist_ok=False)
PKI.setUpClass()
p.pem_write(d/"leaf.pem",[PKI.leaf])
p.pem_write(d/"issuing.pem",[PKI.inter])
p.pem_write(d/"root.pem",[PKI.root])
p.pem_write(d/"crls.pem",[PKI.rootcrl,PKI.intercrl])
print(f"Synthetic demonstration material in {d}; no keys saved.")
