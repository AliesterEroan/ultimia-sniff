import re, sys, os
# tables.rs path: argv[1], else $SWEMU_TABLES, else the sibling swemu checkout
# relative to this script (no machine-specific absolute path).
_default = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "swemu", "server", "src", "wire", "tables.rs")
_path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SWEMU_TABLES", _default)
src = open(_path, encoding="utf-8").read()
def grab(name):
    m = re.search(name + r"[^=]*= \[(.*?)\];", src, re.S)
    rows = re.findall(r"\[([0-9A-Fa-fx,\s]+)\]", m.group(1))
    return [[int(v.strip(),16) for v in r.split(",") if v.strip()] for r in rows]
xor_t = grab("XOR_TABLE"); aes_k = grab("AES_KEYS")
assert len(xor_t)==16 and all(len(r)==16 for r in xor_t), "xor bad"
assert len(aes_k)==16 and all(len(r)==16 for r in aes_k), "aes bad"
open("sw_tables.py","w").write(
 "XOR_TABLE = " + repr(xor_t) + "\nAES_KEYS = " + repr(aes_k) + "\n")
print("ok", len(xor_t), len(aes_k))
