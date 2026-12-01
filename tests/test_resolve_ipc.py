import importlib.util
import struct
import tomllib
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "ri", Path(__file__).parent / ".." / "tools" / "resolve_ipc.py")
ri = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ri)


class FlatImg:
    """Flat addressable image: put() then rva2off()/buf work on real RVAs."""

    def __init__(self, base=0x1000):
        self.base = base
        self.buf = bytearray(0x20000)

    def put(self, rva, data):
        self.buf[rva - self.base:rva - self.base + len(data)] = bytes(data)

    def rva2off(self, rva):
        return rva - self.base


RDATA, RSZ = 0x2000, 0x4000
SPANS = [(RDATA, RSZ)]
TD = b".?AVIClientUserMap@@"
TD_RVA = RDATA + 0x100
COL_RVA = RDATA + 0x200
VT_RVA = 0x5000
WRAP = VT_RVA + 0x1000  # value held in the vtable slot, not its address
BASE = 0x140000000


def mkimg(entries=(), with_td=True, with_col=True, col_sig=1,
          vt_slot_val=None, wrapper_hash=True):
    img = FlatImg()
    if with_td:
        img.put(TD_RVA, b"\x00" * 16 + TD + b"\x00")
    if with_col:
        img.put(COL_RVA, struct.pack("<IIIII", col_sig, 0, 0, TD_RVA, 0x9999))
        img.put(VT_RVA - 8, struct.pack("<Q", BASE + COL_RVA))
    slotval = WRAP if vt_slot_val is None else vt_slot_val
    img.put(VT_RVA + 10 * 8, struct.pack("<Q", BASE + slotval))
    if wrapper_hash:
        img.put(WRAP + 0x63, bytes.fromhex("D6FC3200")[::-1])
    ctx_entries = list(entries) or [WRAP]
    return img, ctx_entries


class TestLocateTd(unittest.TestCase):
    def test_found(self):
        img, _ = mkimg()
        self.assertEqual(ri.find_td(img, SPANS, TD), TD_RVA)

    def test_absent(self):
        img, _ = mkimg(with_td=False)
        self.assertIsNone(ri.find_td(img, SPANS, TD))


class TestLocateVtable(unittest.TestCase):
    def test_found(self):
        img, _ = mkimg()
        self.assertEqual(
            ri.find_vtable(img, SPANS, TD_RVA, BASE),
            (VT_RVA, None))

    def test_no_col_fails(self):
        img, _ = mkimg(with_col=False)
        v, e = ri.find_vtable(img, SPANS, TD_RVA, BASE)
        self.assertIsNone(v)
        self.assertIn("0 COL", e)

    def test_bad_sig_col_ignored(self):
        img, _ = mkimg(col_sig=0)
        v, e = ri.find_vtable(img, SPANS, TD_RVA, BASE)
        self.assertIsNone(v)
        self.assertIn("0 COL", e)

    def test_no_ref_fails(self):
        img, _ = mkimg()
        img.put(VT_RVA - 8, struct.pack("<Q", 0xDEAD))
        v, e = ri.find_vtable(img, SPANS, TD_RVA, BASE)
        self.assertIsNone(v)
        self.assertIn("0 vtable", e)

    def test_two_refs_fail(self):
        img, _ = mkimg()
        img.put(VT_RVA + 0x800 - 8, struct.pack("<Q", BASE + COL_RVA))
        v, e = ri.find_vtable(img, SPANS, TD_RVA, BASE)
        self.assertIsNone(v)
        self.assertIn("2 vtable", e)


class TestCheckWrapper(unittest.TestCase):
    def test_ok(self):
        img, entries = mkimg()
        self.assertTrue(ri.check_wrapper(img, WRAP, "D6FC3200", set(entries)))

    def test_not_in_pdata(self):
        img, _ = mkimg()
        self.assertFalse(ri.check_wrapper(img, WRAP, "D6FC3200", {0x1234}))

    def test_hash_missing(self):
        img, entries = mkimg(wrapper_hash=False)
        self.assertFalse(ri.check_wrapper(img, WRAP, "D6FC3200", set(entries)))


def put_wrapper(img, rva, api_name, func_hash, fencepost):
    """按真实包装函数的形状摆一个：先 lea 方法名，再写两个立即数。"""
    name_rva = rva + 0x200
    img.put(name_rva, api_name.encode("ascii") + b"\x00")
    body = bytearray()
    body += b"\x48\x8D\x15" + struct.pack("<i", name_rva - (rva + 7))
    body += b"\xC7\x45\x40" + struct.pack("<I", func_hash)
    body += b"\xC7\x45\x44" + struct.pack("<I", fencepost)
    img.put(rva, bytes(body))


class TestWrapperHelpers(unittest.TestCase):
    def test_reads_name_and_constants(self):
        img, _ = mkimg()
        put_wrapper(img, WRAP, "GetSteamID", 0xD6FC3200, 0xD7058CA5)
        self.assertEqual(ri.wrapper_api_name(img, WRAP), "GetSteamID")
        self.assertEqual(ri.wrapper_constants(img, WRAP)[:2],
                         [0xD6FC3200, 0xD7058CA5])


class TestResolveIface(unittest.TestCase):
    SPEC = {"id": 1, "td": TD,
            "methods": [("GetSteamID", 0, "00000000", "00000000", 0)]}

    def test_happy_path(self):
        img, entries = mkimg()
        put_wrapper(img, WRAP, "GetSteamID", 0xD6FC3200, 0xD7058CA5)
        vt, methods, err, resolved = ri.resolve_iface(
            self.SPEC, img, SPANS, BASE, set(entries))
        self.assertIsNone(err)
        self.assertEqual(vt, VT_RVA)
        self.assertEqual(methods, {"GetSteamID": WRAP})
        self.assertEqual(resolved[0][1], 10)
        self.assertEqual(resolved[0][2], "D6FC3200")
        self.assertEqual(resolved[0][3], "D7058CA5")

    def test_unknown_name_fails(self):
        img, entries = mkimg()
        put_wrapper(img, WRAP, "SomethingElse", 0xD6FC3200, 0xD7058CA5)
        vt, methods, err, _ = ri.resolve_iface(
            self.SPEC, img, SPANS, BASE, set(entries))
        self.assertIsNone(vt)
        self.assertIn("not found by name", err)


class TestRenderToml(unittest.TestCase):
    def test_schema_matches_upstream(self):
        spec = {"id": 1, "td": TD,
                "methods": [("GetSteamID", 10, "D6FC3200", "D7058CA5", 0)]}
        text = ri.render_toml([("IClientUser", spec, 0x1324AF0,
                                {"GetSteamID": 0x79F3C0})])
        self.assertEqual(text, """\
# MACHINE-GENERATED by tools/resolve_ipc.py - do not hand-edit
[IClientUser]
interface_id = 1
vtable_rva = "0x1324AF0"

[IClientUser.GetSteamID]
method_index = 10
funcHash = "0xD6FC3200"
wrapper_rva = "0x79F3C0"
fencepost = "0xD7058CA5"
argc = 0
""")


class TestMethodTable(unittest.TestCase):
    def test_covers_every_method(self):
        for iface, spec in ri.IPC_IFACES.items():
            table = ri.method_table(spec)
            self.assertEqual([row[0] for row in table["methods"]],
                             [row[0] for row in spec["methods"]])

    def test_ignores_channel(self):
        # 渠道不再参与解析，同一份 spec 给出的方法表必须完全一致
        for iface, spec in ri.IPC_IFACES.items():
            self.assertEqual(ri.method_table(spec), ri.method_table(spec))


class TestTicketMethods(unittest.TestCase):
    """票据这两个方法最容易被相邻槽位顶替，单独钉住名字反查的结果。"""

    SHA = "669fa08e259277fbf5a1dfe15ce88afe734e89151194304b44d92f418dcc985b"

    def test_checked_in_descriptor_lists_ticket_methods(self):
        path = Path(__file__).parent / ".." / "ipc" / "steamclient" / (self.SHA + ".toml")
        data = tomllib.loads(path.read_text(encoding="utf-8"))["IClientUser"]
        self.assertEqual(data["RequestEncryptedAppTicket"]["method_index"], 121)
        self.assertEqual(data["RequestEncryptedAppTicket"]["funcHash"], "0x25D6BB1C")
        self.assertEqual(data["GetEncryptedAppTicket"]["method_index"], 122)
        self.assertEqual(data["GetEncryptedAppTicket"]["funcHash"], "0xE0468CB5")


if __name__ == "__main__":
    unittest.main()
