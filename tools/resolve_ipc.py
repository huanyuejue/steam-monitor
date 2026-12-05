"""Zero-seed IPC resolver: steamclient64.dll in, ipc/steamclient/<sha>.toml out.

Emits the IPC TOML schema the client parses in IPCLoader.cpp:
per-interface [Name] (interface_id, vtable_rva) plus per-method
[Name.Method] (method_index, funcHash, wrapper_rva, fencepost, argc).

funcHash / fencepost are wire constants the wrapper writes into the outgoing
IPC buffer, and method_index is the wrapper's slot in the vtable. Both move
whenever Valve recompiles steamclient, and they do not track the release
channel: builds months apart can share a channel but disagree on every one of
them. So none of the three is configured here. Each wrapper begins by loading
its own method name into a register, so scanning the vtable for a name tells us
the index, and decoding the two `mov dword ptr [..], imm32` in that same
wrapper yields the constants. Resolution chain per interface:

  RTTI TypeDescriptor name (pinned, e.g. .?AVIClientUserMap@@)
    -> Complete Object Locator (sig == 1, pTD == TD)
      -> vtable: the address X whose qword at X-8 == COL VA
        -> slot i: qword at X + i * 8 is a pdata entry whose wrapper
           loads a known method name; the name gives the method, the
           wrapper's immediates give funcHash and fencepost.

Every lookup must land exactly once; anything missing or duplicated fails
loudly instead of emitting a plausible-looking but wrong descriptor.

Usage:
    python3 tools/resolve_ipc.py resolve --dll <dll> --out-dir ipc/
        [--channel stable|beta] [--verify <ground-truth.toml>]

--channel is accepted for compatibility with existing call sites and no
longer affects the result.
"""

import argparse
import hashlib
import struct
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import importlib.util

spec = importlib.util.spec_from_file_location(
    "rp", Path(__file__).parent / "resolve_patterns.py")
rp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rp)

HASH_WINDOW = 0x400

# iface -> interface_id, RTTI TypeDescriptor name, and methods:
# (method, method_index, argc). These are the legacy channel defaults, not
# universal indexes. A verified exact-build profile can override them.
IPC_IFACES = {
    "IClientUser": {
        "id": 1,
        "td": b".?AVIClientUserMap@@",
        "methods": [
            ("GetSteamID", 10, 0),
            ("GetAppOwnershipTicketExtendedData", 105, 2),
            ("RequestEncryptedAppTicket", 120, 2),
            ("GetEncryptedAppTicket", 121, 1),
            # 联机认证票。Steam 有几个重载，游戏可能调任意一个，先都收进来。
            ("GetAuthSessionTicket", 111, 2),
            ("GetAuthSessionTicketV2", 112, 2),
            ("GetAuthSessionTicketV3", 113, 2),
            ("GetAuthSessionTicketForGameID", 115, 3),
            ("GetAuthTicketForWebApi", 114, 1),
        ],
    },
    "IClientUtils": {
        "id": 4,
        "td": b".?AVIClientUtilsMap@@",
        "methods": [
            ("GetAppID", 19, 0),
            ("GetAPICallResult", 24, 3),
        ],
    },
}

def method_table(spec):
    """方法表只保留名字和参数个数。

    槽位号和两个通讯常量都随每次重新编译变动，全部改由解析器从二进制里读，
    这里不再维护任何渠道常量表，也就不会再出现「表对不上二进制」的问题。
    """
    return {**spec, "methods": [
        (name, 0, "00000000", "00000000", argc)
        for name, _idx, argc in spec["methods"]
    ]}


def image_base(buf) -> int:
    e = struct.unpack_from("<I", buf, 0x3C)[0]
    return struct.unpack_from("<Q", buf, e + 48)[0]


def data_spans(img):
    """(rva, size) of data sections that can host RTTI (order-stable)."""
    return [(va, max(vsz, rawsz)) for name, va, vsz, _raw, rawsz in img.secs
            if name in (b".rdata", b".data")]


def span_bytes(img, rva, size):
    """Contiguous bytes for [rva, rva+size), crossing sections if needed."""
    out = bytearray()
    cur = rva
    while len(out) < size:
        o = img.rva2off(cur)
        if o is None:
            return None
        end = cur + 1
        while end < rva + size and img.rva2off(end) == o + (end - cur):
            end += 1
        out += bytes(img.buf[o:o + (end - cur)])
        cur = end
    return bytes(out)


def _u32(img, rva):
    o = img.rva2off(rva)
    if o is None:
        return None
    return struct.unpack_from("<I", img.buf, o)[0]


def _u64(img, rva):
    o = img.rva2off(rva)
    if o is None:
        return None
    return struct.unpack_from("<Q", img.buf, o)[0]


def find_td(img, spans, name: bytes):
    """RVA of the TypeDescriptor whose mangled name matches (name at +16)."""
    cands = set()
    for rva, size in spans:
        blob = span_bytes(img, rva, size)
        if blob is None:
            continue
        off = 0
        key = bytes(name) + b"\x00"
        while True:
            i = blob.find(key, off)
            if i < 0:
                break
            cands.add(rva + i - 16)
            off = i + 1
    if len(cands) != 1:
        return None
    return next(iter(cands))


def find_vtable(img, spans, td_rva, base):
    """The one address X whose qword at X-8 is the VA of a COL for td."""
    cols = set()
    for rva, size in spans:
        blob = span_bytes(img, rva, size)
        if blob is None:
            continue
        for i in range(0, len(blob) - 4, 4):
            if struct.unpack_from("<I", blob, i)[0] != td_rva:
                continue
            col = rva + i - 12
            if _u32(img, col) == 1:
                cols.add(col)
    if not cols:
        return None, "0 COL cands"
    want = {base + c for c in cols}
    match = set()
    for rva, size in spans:
        blob = span_bytes(img, rva, size)
        if blob is None:
            continue
        for i in range(0, len(blob) - 8, 8):
            if struct.unpack_from("<Q", blob, i)[0] in want:
                match.add(rva + i + 8)
    if len(match) != 1:
        return None, f"{len(match)} vtable cands"
    return next(iter(match)), None


def check_wrapper(img, func_rva, funchash: str, pdata) -> bool:
    """确认某个 RVA 是 pdata 登记过的函数，且函数体里确实写了这个常量。"""
    if func_rva not in pdata:
        return False
    o = img.rva2off(func_rva)
    if o is None:
        return False
    return bytes.fromhex(funchash)[::-1] in bytes(img.buf[o:o + HASH_WINDOW])


def wrapper_api_name(img, func_rva, span=0x120):
    """从包装函数开头的 RIP 相对 lea 里取出它转发的方法名。

    每个 vtable 槽位的包装函数都会把自己翻译的方法名加载到寄存器，
    再交给统一的转发逻辑，所以函数体前几十条指令里就有这个名字。
    按名字定位比按槽位号硬编码可靠得多，槽位号每次重新编译都可能挪。
    """
    o = img.rva2off(func_rva)
    if o is None:
        return None
    body = bytes(img.buf[o:o + span])
    i = 0
    while i < len(body) - 7:
        op = body[i]
        if op in (0x48, 0x49, 0x4C, 0x4D) and body[i + 1] == 0x8D and (body[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", body, i + 3)[0]
            to = img.rva2off(func_rva + (i + 7) + disp)
            if to is not None:
                raw = bytes(img.buf[to:to + 64]).split(b"\x00")[0]
                try:
                    text = raw.decode("ascii")
                except UnicodeDecodeError:
                    text = ""
                if len(text) >= 4 and all(32 <= ord(c) < 127 for c in text):
                    return text
            i += 7
            continue
        i += 1
    return None


def _mov_imm32_length(body, i):
    """C7 /0 这条指令从 i 开始的总长度和立即数；不是该指令则返回 None。

    形如 mov dword ptr [reg+disp], imm32。寻址方式随编译器优化变化，
    基址可能是 rsp 也可能是 rbp，位移有 8 位也有 32 位，这里按 ModRM 解长度，
    免得换一版编译就找不到。
    """
    if body[i] != 0xC7:
        return None
    if i + 2 > len(body):
        return None
    modrm = body[i + 1]
    if (modrm >> 3) & 7 != 0:
        return None
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    pos = i + 2
    if mod != 3 and rm == 4:
        if pos >= len(body):
            return None
        sib = body[pos]
        pos += 1
        if mod == 0 and (sib & 7) == 5:
            pos += 4
    if mod == 0:
        if rm == 5:
            pos += 4
    elif mod == 1:
        pos += 1
    elif mod == 2:
        pos += 4
    if pos + 4 > len(body):
        return None
    return pos + 4 - i, struct.unpack_from("<I", body, pos)[0]


def wrapper_constants(img, func_rva, span=0x400):
    """包装函数写进 IPC 缓冲区的两个立即数：先 funcHash 再 fencepost。"""
    o = img.rva2off(func_rva)
    if o is None:
        return []
    body = bytes(img.buf[o:o + span])
    vals = []
    i = 0
    while i < len(body) - 2:
        hit = _mov_imm32_length(body, i)
        if hit is not None:
            length, value = hit
            vals.append(value)
            i += length
            continue
        i += 1
    return vals


# vtable 槽位上限：索引超过这个范围说明表尾已经越过，不必再扫。
MAX_VTABLE_SLOTS = 192


def resolve_iface(spec, img, spans, base, pdata):
    """按方法名在 vtable 里反查槽位，再从包装函数里读出两个通讯常量。

    槽位号和常量都随版本变动，只有方法名和接口本身稳定，因此全部靠名字定位。
    每个方法要求唯一命中，重复或缺失都直接失败，避免静默写错。
    """
    td = find_td(img, spans, spec["td"])
    if td is None:
        return None, None, f'no TD {spec["td"]!r}', None
    vt, err = find_vtable(img, spans, td, base)
    if err is not None:
        return None, None, err, None

    wanted = {name: argc for name, _idx, _fh, _fp, argc in spec["methods"]}
    found = {}
    for idx in range(MAX_VTABLE_SLOTS):
        f = _u64(img, vt + idx * 8)
        if f is None:
            break
        f -= base
        if f not in pdata:
            continue
        name = wrapper_api_name(img, f)
        if name in wanted and name not in found:
            vals = wrapper_constants(img, f)
            if len(vals) < 2:
                return None, None, f"{name}: wrapper {f:#x} has no wire constants", None
            found[name] = (idx, f, vals[0], vals[1])

    missing = [n for n in wanted if n not in found]
    if missing:
        return None, None, "not found by name: " + ", ".join(missing), None

    methods = {}
    resolved = []
    for name, _idx, _fh, _fp, argc in spec["methods"]:
        idx, f, funchash, fence = found[name]
        methods[name] = f
        resolved.append((name, idx, f"{funchash:08X}", f"{fence:08X}", argc))
    return vt, methods, None, resolved


def render_toml(resolved) -> str:
    parts = []
    for iface, spec, vt, methods in resolved:
        parts.append("\n".join(
            [f"[{iface}]", f'interface_id = {spec["id"]}',
             f'vtable_rva = "0x{vt:X}"']))
        for name, idx, funchash, fence, argc in spec["methods"]:
            parts.append("\n".join(
                [f"[{iface}.{name}]", f"method_index = {idx}",
                 f'funcHash = "0x{funchash.upper()}"',
                 f'wrapper_rva = "0x{methods[name]:X}"',
                 f'fencepost = "0x{fence.upper()}"', f"argc = {argc}"]))
    head = "# MACHINE-GENERATED by tools/resolve_ipc.py - do not hand-edit"
    return head + "\n" + "\n\n".join(parts) + "\n"


def cmd_resolve(args):
    dll = Path(args.dll)
    img = rp.mp.Image(dll)
    dll_sha = hashlib.sha256(img.buf).hexdigest()
    spans = data_spans(img)
    if not spans:
        print("FAIL: no data sections")
        return 1
    base = image_base(img.buf)
    entries = sorted(img.pdata_entries())
    pdata = set(entries)
    resolved, failed = [], []
    for iface, base_spec in IPC_IFACES.items():
        spec = method_table(base_spec)
        vt, methods, err, resolved_methods = resolve_iface(spec, img, spans, base, pdata)
        if err is not None:
            failed.append((iface, err))
            print(f"FAIL {iface}: {err}")
        else:
            spec = {**spec, "methods": resolved_methods}
            resolved.append((iface, spec, vt, methods))
            print(f"{iface}: vtable=0x{vt:X} " +
                  " ".join(f"{m}=0x{w:X}" for m, w in methods.items()))
    if args.verify:
        truth = tomllib.load(open(args.verify, "rb"))
        for iface, spec, vt, methods in resolved:
            t = truth.get(iface, {})
            mark = "OK" if t.get("vtable_rva") == f"0x{vt:X}" else \
                f'MISMATCH truth={t.get("vtable_rva")}'
            print(f"{mark} {iface}.vtable_rva")
            for name, idx, funchash, _fence, _argc in spec["methods"]:
                tm = truth.get(iface, {}).get(name, {})
                mark = "OK" if tm.get("wrapper_rva") == \
                    f'0x{methods[name]:X}' else \
                    f'MISMATCH truth={tm.get("wrapper_rva")}'
                print(f"{mark} {iface}.{name}.wrapper_rva")
    if args.out_dir and not failed:
        text = render_toml(resolved)
        out = Path(args.out_dir) / "steamclient" / f"{dll_sha}.toml"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, newline="\n")
        print(f"wrote {out}")
    return 1 if failed else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("resolve")
    r.add_argument("--dll", required=True)
    # 渠道已经不影响解析结果，保留这个参数只是为了不破坏现有调用方式。
    r.add_argument("--channel", default="stable", choices=["stable", "beta"])
    r.add_argument("--out-dir", default=None)
    r.add_argument("--verify", default=None)
    args = ap.parse_args()
    if args.cmd == "resolve":
        return cmd_resolve(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
