"""Zero-seed hook resolver: DLLs in, Pattern TOMLs out, no prior TOMLs.

Phase 1: string anchors (one distinctive .rdata string per hook, .pdata
entry = hook RVA, sig synthesized from bytes at RVA, cap 80). Phase 2:
call-graph rules off phase-1 funcs. Every rule must yield exactly one
candidate or the hook FAILs loudly (exit 1) - never guess.

Usage:
    python3 tools/resolve_patterns.py survey --dll <dll>
    python3 tools/resolve_patterns.py resolve --dll <dll> --side steamclient
        --out-dir pattern/ [--verify <ground-truth.toml>]
"""

import argparse
import bisect
import re
import struct
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import importlib.util

spec = importlib.util.spec_from_file_location(
    "mp", Path(__file__).parent / "migrate_patterns.py")
mp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mp)

SIG_CAP = 80

# .pdata 里表示「这条不是链式片段」的父记录占位值
INVALID_CHAIN = 0xFFFFFFFF

# hook name -> anchor string (referenced from exactly one func on every build).
ANCHORS = {
    "steamclient": {
        "BuildSpawnEnvBlock": "STEAM_OVERLAY_WINDOW_BLACKLIST",
        "CloseAppCloud": "hidecloudui",
        "CUtlBufferEnsureCapacity": "num >= 0",
        "GetAppDataFromAppInfo": "name_localized/%s",
        "IPCProcessMessage": "Unknown IPC command code /+/ %u.  %s",
        "OptedInMask": "GSteamEngine().IsEngineThreadRunning()",
        "PchMsgNameFromEMsg": "GetMessageFlags",
        "SpawnProcess": "SpawnProcessInternal",
    },
    "steamui": {
        "AddProtobufAsBinary": "CJSMethodArgs::AddProtobufAsBinary",
        "BuildCompleteAppOverviewChange": "BuildCompleteAppOverviewChange",
        "FillInAppOverview": "CSteamUIAppController::FillInAppOverview",
    },
}

# Source paths embed the build worker's tree. Valve rebuilds a channel from a
# different worker (e.g. steam_rel_client_hotfix_win64) without changing the
# code, so collapse the worker-specific prefix before matching.
SRC_ROOT_RE = re.compile(r"^[A-Za-z]:\\buildworker\\[^\\]+\\build\\src\\")
CS = "<SRC>\\"


def canon(s: str) -> str:
    return SRC_ROOT_RE.sub(lambda _: CS, s)


EXACT_ANCHORS = {
    # hook -> full string-ref set (exactly one func matches).
    "steamclient": {
    },
}
MULTI_ANCHORS = {
    # hook name -> strings ALL referenced by the hook (intersection is one func).
    "steamclient": {
        "OptedInMask": [CS + "clientdll\\controller.cpp",
                        "GSteamEngine().IsEngineThreadRunning()"],
    },
}


CALLEE_ANCHORS = {
    # hook -> (outer, require, forbid). outer: string or list (intersection).
    # require: callee-string prefix, None (stringless callee), or
    # ("only", [...]) (callee's whole ref set). forbid: prefix or None.
    "steamclient": {
        "PchMsgNameFromEMsg": ("GetMessageFlags", None, None),
        "CUtlBufferEnsureCapacity": (
            ("exact", [CS + "public\\tier1\\utlmemory.h", "num >= 0"]),
            ("only", [CS + "public\\tier1\\utlmemory.h"]),
            None),
    },
}

# Phase 2: call-graph rules. Each picker returns (rva, None) or (None, reason).

COLDWANT = sorted([CS + "public\\tier1\\utlrbtree.h", "IsValidIndex( elem )"])
WS_NAME = "CWebSocketConnection::BBuildAndAsyncSendFrame"
WS_MODE = "Web socket client mode not supported"
HUB_REFS = ["( &src < m_Memory.Base() ) || ( &src >= ( m_Memory.Base() + m_Size ) )",
            "CPICSJobRequestProductInfoUpdate::BParseResponseMessage"]
BD_STR = "CUserAppManager::BuildDepotDependency"
UR_STR = "User().RunFrame()"
SCB_STR = "( hSteamPipeChatDestinationNew == 0 ) || ( hSteamPipeChatDestinationNew != hSteamPipeChatDestinationPrev )"
MRU_STR = "CUpdateManager::GetMRUApps - Regenerate"
CC_STR = "CCMInterface::ConnectCompleted()"
# CUtlMemory::Grow prologue (28B, disp-free).
GROW_PREFIX = bytes.fromhex(
    "48 89 5C 24 10 57 48 83 EC 30 8B FA 48 8B D9 8B 51 08 8B 49 10 "
    "8D 04 39 3B C2 0F 8E")
# GetPackageInfo prologue (20B, disp-free).
GPI_PREFIX = bytes.fromhex(
    "48 89 5C 24 18 89 54 24 10 55 56 57 48 83 EC 20 44 8B 49 20")
# CUtlBufferEnsureCapacity prologue (identical in every published build; the
# 6980e1cd beta gained a second exact-ref-set twin with a different prologue).
CUBEC_PREFIX = bytes.fromhex(
    "48 89 5C 24 08 57 48 83 EC 30 48 8B D9 8D 7A 01 0F B6 49 1F")
# GetPipeClient 入口（24B，无相对位移）。这个函数是纯索引查找，各版本字节
# 不变；编译器会把它和相邻小函数并进同一个 pdata chunk，此时函数大小判据
# 失效，用这段入口字节兜底。
PIPECLIENT_PREFIX = bytes.fromhex(
    "85 D2 74 30 44 0F B7 CA 44 3B 49 60 73 26 48 8B 41 40 45 8B C1 4D 03 C0")


# Prologue byte pin per side/hook, applied after candidate selection.
PROLOGUE_PINS = {"steamclient": {"CUtlBufferEnsureCapacity": CUBEC_PREFIX}}


def filter_prologue(ctx, funcs, pin):
    """Candidates whose first bytes don't match the pin stay excluded."""
    ok = set()
    for f in funcs:
        o = ctx.img.rva2off(f)
        if o is not None and bytes(ctx.img.buf[o:o + len(pin)]) == pin:
            ok.add(f)
    return ok


def _only(cands, what):
    cands = list(cands)
    if len(cands) == 1:
        return cands[0], None
    return None, f"{len(cands)} {what}"


def _min_unique(scored, what):
    scored = sorted(scored, key=lambda kv: kv[1])
    if not scored:
        return None, f"0 {what}"
    if len(scored) > 1 and scored[0][1] == scored[1][1]:
        return None, f"tie {what}"
    return scored[0][0], None


def _max_unique(scored, what):
    scored = sorted(scored, key=lambda kv: kv[1], reverse=True)
    if not scored:
        return None, f"0 {what}"
    if len(scored) > 1 and scored[0][1] == scored[1][1]:
        return None, f"tie {what}"
    return scored[0][0], None


# --- steamui ---

def p2_shouldshow(ctx, F, B, cm):
    tiny = {t for t in ctx.callees(F)
            if not ctx.refs_by_func().get(t) and ctx.func_size(t) <= 0x20}
    return _only({f for f in set(ctx.callees(B)) - {F}
                  if set(ctx.callees(f)) & tiny}, "ShouldShow cands")


def p2_getappid(ctx, F, cm):
    rbf = ctx.refs_by_func()
    G = {t for t in ctx.callees(F)
         if not rbf.get(t) and not ctx.callees(t)
         and len(cm.get(t, ())) >= 100}
    cold = {f for f, strs in rbf.items() if sorted(set(strs)) == COLDWANT}
    return _only({g for g in G
                  if any(g in ctx.callees(f) for f in cold)},
                 "GetAppByID cands")


def p2_runframe(ctx, appid):
    rbf = ctx.refs_by_func()
    cold = [f for f, strs in rbf.items()
            if sorted(set(strs)) == COLDWANT and appid in ctx.callees(f)]
    if len(cold) != 1:
        return None, f"{len(cold)} RunFrameCold cands"
    i = ctx.entries.index(cold[0])
    prev = ctx.entries[i - 1]
    if ctx.func_size(prev) > 0x20:
        return None, f"RunFrame prev too big {prev:#x}"
    # 编译器用链式 pdata 把序言和冷段拆成同一个函数的多个片段时，
    # prev 不是可下钩的函数入口，要顺链回到主入口。
    return ctx.pdata_root(prev) or prev, None


def p2_rf32(ctx, F):
    img = ctx.img
    pref = ctx.prefix_index(27)
    out = set()
    for t in ctx.callees(F):
        o = img.rva2off(t)
        if not o:
            continue
        key = bytes(img.buf[o:o + 27])
        for s in pref.get(key, []):
            if s == t:
                continue
            o2 = img.rva2off(s)
            if o2 and ((img.buf[o + 27] >> 6) & 3) != \
                    ((img.buf[o2 + 27] >> 6) & 3):
                out.add(t)
                break
    return _only(out, "rf32 cands")


def p2_markapp(ctx):
    mru = ctx.referencing_funcs(MRU_STR)
    if len(mru) != 1:
        return None, f"{len(mru)} MRU referrers"
    return _only(set(ctx.callees(next(iter(mru)))), "MarkAppChange cands")


def p2_lmwp(ctx):
    slots = set(ctx.iat_slots("vstdlib", "V_IsAbsolutePath"))
    if not slots:
        return None, "no V_IsAbsolutePath slot"
    refs = set()
    for s, fs in ctx.ff15_refs(slots).items():
        refs |= fs
    rbf = ctx.refs_by_func()
    out = set()
    for f in refs:
        i = ctx.entries.index(f)
        p = ctx.entries[i - 1]
        if ctx.func_size(p) <= 0x10 and not rbf.get(f):
            out.add(p)
    return _only(out, "LoadModuleWithPath cands")


def p2_gettopmgr(ctx):
    img = ctx.img
    rbf = ctx.refs_by_func()
    cands = []
    for idx, en in enumerate(ctx.entries):
        nxt = ctx.entries[idx + 1] if idx + 1 < len(ctx.entries) else en
        if nxt - en > 0x40 or rbf.get(en):
            continue
        o = img.rva2off(en + 0x20)
        if not o:
            continue
        b = img.buf[o:o + 8]
        if len(b) == 8 and b[0] == 0x48 and b[1] == 0x8B \
                and b[2] == 0x05 and b[7] == 0xC3:
            cands.append(en)
    counts = ctx.e8_count_many({c + 0x20 for c in cands})
    hot = [c + 0x20 for c in cands if counts[c + 0x20] >= 100]
    return _only(hot, "GetTopManager cands")


# --- steamclient ---

def p2_configstore(ctx):
    rbf = ctx.refs_by_func()
    outer = ctx.referencing_funcs("unhandled EConfigStore (%u)")
    cands = set()
    for f in outer:
        csets = [rbf.get(t, []) for t in ctx.callees(f)]
        req = any(any(s.startswith("RGBA: ") for s in strs) for strs in csets)
        ban = any(s.startswith("num >= 0") for strs in csets for s in strs)
        if req and not ban:
            cands.add(f)
    if len(cands) != 2:
        return None, f"{len(cands)} ConfigStore cands"
    a, b = sorted(cands)
    sa, sb = set(ctx.callees(a)), set(ctx.callees(b))
    if sa > sb:
        return a, None
    if sb > sa:
        return b, None
    return None, "ConfigStore no superset"


def p2_bbuild(ctx):
    reff = ctx.referencing_funcs(WS_NAME)
    if len(reff) != 3:
        return None, f"{len(reff)} NAME referrers"
    tiny = set()
    for t in reff:
        p = ctx.entries[ctx.entries.index(t) - 1]
        if ctx.func_size(p) <= 0x10:
            tiny.add(p)
    return _only(tiny, "BBuild cands")


def p2_hub(ctx):
    rbf = ctx.refs_by_func()
    hubs = {f for f, strs in rbf.items()
            if HUB_REFS[0] in strs and HUB_REFS[1] in strs}
    return _only(hubs, "hub cands")


def p2_grow(ctx, hub):
    img = ctx.img
    n = len(GROW_PREFIX)
    hc = set(ctx.callees(hub))
    match = [en for en in ctx.entries
             if en in hc and img.rva2off(en)
             and bytes(img.buf[img.rva2off(en):img.rva2off(en) + n]) == GROW_PREFIX]
    return _only(match, "Grow cands")


def p2_loadpackage(ctx, hub):
    hc = sorted(ctx.callees(hub))
    if not hc:
        return None, "hub has no callees"
    return _max_unique([(c, len(ctx.callees(c))) for c in hc],
                       "LoadPackage cands")


def p2_marklicense(ctx, hub, cm):
    rbf = ctx.refs_by_func()
    return _only({c for c in ctx.callees(hub)
                  if not ctx.callees(c) and not rbf.get(c)
                  and 2 <= len(cm.get(c, ())) <= 10}, "MarkLicense cands")


def p2_readasbin(ctx, lp, cm):
    rbf = ctx.refs_by_func()
    leaves = [c for c in ctx.callees(lp)
              if not ctx.callees(c) and not rbf.get(c)]
    return _min_unique([(c, len(cm.get(c, ()))) for c in leaves],
                       "ReadAsBinary cands")


def p2_findcreate(ctx, rb, cm):
    rbf = ctx.refs_by_func()
    base = rb & ~0xFFFF

    def leaves(lo, hi):
        return [t for t in ctx.entries
                if lo <= t < hi and not rbf.get(t)
                and not ctx.callees(t) and len(cm.get(t, ())) >= 100]

    cands = leaves(base, base + 0x10000)
    if not cands:
        # KeyValues 系列函数不保证落在同一 64KB 页：ReadAsBinary 上移一页后
        # FindOrCreateKey 可能仍留在前一页，原窗口落空时回退一页再找。
        cands = leaves(base - 0x10000, base)
    return _max_unique([(t, len(cm.get(t, ()))) for t in cands],
                       "FindOrCreate cands")


def p2_pplu(ctx):
    ur = ctx.referencing_funcs(UR_STR)
    if len(ur) != 1:
        return None, f"{len(ur)} UR referrers"
    img = ctx.img
    hits = []
    for c in ctx.callees(next(iter(ur))):
        o = img.rva2off(c)
        nxt = next((x for x in ctx.entries if x > c), None)
        if o is not None and nxt is not None \
                and b"\x83\xb9" in img.buf[o:img.rva2off(nxt)]:
            hits.append(c)
    return _min_unique([(c, ctx.func_size(c)) for c in hits], "PPLU cands")


def p2_recvpkt(ctx):
    runs = [m for _, m in ctx.vtable_runs()
            if any(CC_STR in ctx.refs_by_func().get(x, []) for x in m)]
    if len(runs) != 1:
        return None, f"{len(runs)} CC arrays"
    tiny = [x for x in runs[0]
            if not ctx.refs_by_func().get(x) and ctx.func_size(x) <= 0x20]
    return _only(tiny, "RecvPkt cands")


def p2_appid(ctx):
    cands = [t for t in ctx.entries
             if not ctx.refs_by_func().get(t) and ctx.func_size(t) == 0x174]
    counts = ctx.e8_count_many({t + 0xA4 for t in cands})
    hot = [t + 0xA4 for t in cands if counts[t + 0xA4] >= 200]
    return _only(hot, "GetAppIDPipe cands")


def p2_pipeclient(ctx):
    rbf = ctx.refs_by_func()
    cands = [t for t in ctx.entries
             if not rbf.get(t) and ctx.func_size(t) == 0x150]
    counts = ctx.e8_count_many({t + 0xA0 for t in cands})
    hot = [t + 0xA0 for t in cands if counts[t + 0xA0] >= 5]
    if len(hot) == 1:
        return hot[0], None
    # 独立 entry 判据落空时，说明函数被并进了别人的 pdata chunk，
    # 退回入口字节匹配
    hits = [r for r in ctx.img.scan(list(PIPECLIENT_PREFIX))
            if not rbf.get(r)]
    return _only(hits, "GetPipeClient cands")


def p2_getoradd(ctx, ga, cm):
    return _only({c for c in ctx.callees(ga)
                  if ctx.func_size(c) <= 0x10 and len(cm.get(c, ())) >= 10},
                 "GetOrAdd cands")


def p2_builddepot(ctx):
    refs = ctx.referencing_funcs(BD_STR)
    if len(refs) != 1:
        return None, f"{len(refs)} BuildDepot referrers"
    return ctx.entries[ctx.entries.index(next(iter(refs))) - 1], None


def p2_checkapp(ctx, cm):
    refs = ctx.referencing_funcs(BD_STR)
    if len(refs) != 1:
        return None, f"{len(refs)} BuildDepot referrers"
    return _min_unique(
        [(c, len(cm.get(c, ()))) for c in ctx.callees(next(iter(refs)))],
        "CheckApp cands")


def p2_depotlicensegate(ctx, builddepot, checkapp):
    """哨兵：判断某用户对某 depot 有没有许可。

    它夹在 BuildDepotDependency 和 CheckAppOwnership 之间：被前者调用，
    自己又调用后者。BuildDepotDependency 会被编译器切成好几段独立条目，
    所以先把同一函数的片段全收集起来，再在这些片段的直接调用里找。
    """
    if builddepot is None:
        return None, "BuildDepotDependency unresolved"
    if checkapp is None:
        return None, "CheckAppOwnership unresolved"

    family_callees: set[int] = set()
    for fragment in ctx.pdata_chunks(builddepot):
        family_callees.update(ctx.direct_callees(fragment))

    candidates = {
        callee for callee in family_callees
        if callee != checkapp
        and ctx.pdata_root(callee) == callee
        and checkapp in ctx.direct_callees(callee)
    }
    return _only(candidates, "DepotLicenseGate cands")


def p2_scb(ctx):
    refs = ctx.referencing_funcs(SCB_STR)
    if len(refs) != 1:
        return None, f"{len(refs)} SCB referrers"
    return _only(set(ctx.callees(next(iter(refs)))), "SendCallback cands")


def p2_getpackageinfo(ctx):
    img = ctx.img
    n = len(GPI_PREFIX)
    match = [en for en in ctx.entries
             if img.rva2off(en)
             and bytes(img.buf[img.rva2off(en):img.rva2off(en) + n]) == GPI_PREFIX]
    return _only(match, "GetPackageInfo cands")


def fnv1a(s: str) -> int:
    h = 0x811C9DC5
    for b in s.encode():
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


class Ctx:
    def __init__(self, dll: Path):
        self.img = mp.Image(dll)
        self.entries = sorted(self.img.pdata_entries())
        self.strings = {}
        for name, va, vsz, raw, rawsz in self.img.secs:
            if name != b".rdata":
                continue
            blob = self.img.buf[raw:raw + rawsz]
            i = 0
            while i < len(blob):
                if 32 <= blob[i] < 127:
                    j = i
                    while j < len(blob) and 32 <= blob[j] < 127:
                        j += 1
                    if j - i >= 5 and (j >= len(blob) or blob[j] == 0):
                        self.strings[va + i] = blob[i:j].decode()
                    i = max(j, i + 1)
                else:
                    i += 1
        self.by_text = {}
        self.canon_text = {}
        for rva, s in self.strings.items():
            self.by_text.setdefault(s, []).append(rva)
            self.canon_text.setdefault(canon(s), []).append(rva)
        self._eset = set(self.entries)
        self._sizes = {en: nxt - en for en, nxt in
                       zip(self.entries, self.entries[1:] + [self.entries[-1]])}
        self._pdata_records: dict[int, tuple[int, int]] = self._load_pdata_records()

    def _load_pdata_records(self) -> dict[int, tuple[int, int]]:
        """把 .pdata 读成 {起始RVA: (结束RVA, 父起始RVA)}。

        编译器会把大函数的冷代码拆成独立片段，再用 UNWIND_INFO 里的链式
        记录挂回主函数。要判断两个 .pdata 条目是不是同一个函数，就得顺着
        这条链往上找。
        """
        off = self.img.rva2off(self.img.exc_rva)
        if off is None:
            return {}
        buf = self.img.buf
        out: dict[int, tuple[int, int]] = {}
        for i in range(self.img.exc_sz // 12):
            p = off + i * 12
            if p + 12 > len(buf):
                break
            begin, end, unwind = struct.unpack_from("<III", buf, p)
            parent = INVALID_CHAIN
            # 低 31 位是 UNWIND_INFO 的 RVA，最高位是异常处理器标记。
            # 带了处理器就不会是链式记录，直接跳过。
            unwind_rva = unwind & 0x7FFFFFFF
            if unwind_rva and (unwind & 0x80000000) == 0:
                uo = self.img.rva2off(unwind_rva)
                # Flags 是首字节的高 5 位，UNW_FLAG_CHAININFO 的值是 0x4。
                if uo is not None and uo + 4 <= len(buf) and (buf[uo] >> 3) & 0x4:
                    # 链式 RUNTIME_FUNCTION 排在 UnwindCode 数组后面，槽位按偶数取整。
                    cnt = buf[uo + 2]
                    co = uo + 4 + 2 * ((cnt + 1) & ~1)
                    if co + 12 <= len(buf):
                        parent = struct.unpack_from("<I", buf, co)[0]
            out[begin] = (end, parent)
        return out

    def pdata_root(self, f: int) -> int | None:
        """顺链找到这个片段所属的主函数起始地址。"""
        if f not in self._pdata_records:
            return None
        seen = set()
        cur = f
        while cur in self._pdata_records and cur not in seen:
            seen.add(cur)
            _end, parent = self._pdata_records[cur]
            if parent == INVALID_CHAIN:
                return cur
            cur = parent
        return None

    def _decode_last_insn(self, func: int):
        """反汇编一个 .pdata 区间，返回最后一条指令（用于判断这段有没有收尾）。"""
        end = self._pdata_records.get(func, (0, 0))[0]
        start = self.img.rva2off(func)
        eoff = self.img.rva2off(end)
        if start is None or eoff is None or eoff <= start:
            return None
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        except ImportError:
            raise RuntimeError(
                "capstone is required to walk .pdata fragments; install it or "
                "the call-graph rules cannot resolve") from None
        md = getattr(self, "_x64_disasm_plain", None)
        if md is None:
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            self._x64_disasm_plain = md
        last = None
        for ins in md.disasm(bytes(self.img.buf[start:eoff]), func):
            last = ins
        return last

    def pdata_chunks(self, function: int, max_chunks: int = 12) -> list[int]:
        """这个函数名下连续的 .pdata 片段。

        编译器会把一个函数切成几段独立条目（序言段、异常处理段、主体等），
        这些段之间首尾相接、没有间隙，而下一段真正独立函数也从上一段的
        末尾开始，光看地址分不出来。区别在于：被切开的段在末尾处还没收尾，
        真正的函数末尾一定落在 ret/jmp 这类收尾指令上。

        有链式记录时直接按链走，最可靠。
        """
        root = self.pdata_root(function)
        if root is None:
            return []

        chained = [e for e in self.entries if self.pdata_root(e) == root]
        if len(chained) > 1:
            return chained

        out = [root]
        cur = root
        for _ in range(max_chunks):
            end = self._pdata_records.get(cur, (0, 0))[0]
            if end not in self._eset:
                break
            last = self._decode_last_insn(cur)
            if last is not None and last.mnemonic.startswith("ret"):
                break
            if last is not None and last.mnemonic == "jmp" and last.op_str.startswith("0x"):
                try:
                    target = int(last.op_str, 16)
                except ValueError:
                    target = 0
                if target not in self._eset:
                    break
            out.append(end)
            cur = end
        return out

    def direct_callees(self, func: int) -> dict[int, int]:
        """反汇编本片段，收出指向函数入口的直接 call。"""
        start = self.img.rva2off(func)
        size = self._sizes.get(func, 0)
        if start is None or size < 5:
            return {}
        end = min(start + size, len(self.img.buf))
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_64
            from capstone.x86_const import X86_INS_CALL, X86_OP_IMM
        except ImportError:
            # 不能静默返回空：调用关系是推导的唯一依据，缺了反汇编就会退化成
            # 「0 个候选」，看起来像规则失效，实际是环境没装依赖。大声失败。
            raise RuntimeError(
                "capstone is required to walk call sites; install it or the "
                "call-graph rules cannot resolve") from None
        md = getattr(self, "_x64_disasm", None)
        if md is None:
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            md.detail = True
            self._x64_disasm = md
        out: dict[int, int] = {}
        for ins in md.disasm(bytes(self.img.buf[start:end]), func):
            if ins.id != X86_INS_CALL or len(ins.operands) != 1:
                continue
            op = ins.operands[0]
            if op.type == X86_OP_IMM and op.imm in self._eset:
                out[op.imm] = out.get(op.imm, 0) + 1
        return out

    def func_of(self, rva: int) -> int | None:
        i = bisect.bisect_right(self.entries, rva) - 1
        return self.entries[i] if i >= 0 else None

    def xref_map(self) -> dict[int, set[int]]:
        if hasattr(self, "_xrefs"):
            return self._xrefs
        img = self.img
        buf = img.buf
        lo, hi = img.traw, img.traw + img.trawsz
        tva = img.tva
        str_rvas = set(self.strings)
        hits: dict[int, set[int]] = {}
        i = lo
        n = len(buf)
        while i < hi - 7:
            b = buf[i]
            if b in (0x48, 0x4C, 0x4D) and buf[i + 1] in (0x8D, 0x8B):
                if buf[i + 2] & 0xC7 == 0x05:
                    disp = struct.unpack_from("<i", buf, i + 3)[0]
                    tgt = tva + (i - img.traw) + 7 + disp
                    if tgt in str_rvas:
                        f = self.func_of(tva + (i - img.traw))
                        if f is not None:
                            hits.setdefault(tgt, set()).add(f)
            i += 1
        self._xrefs = hits
        return hits

    def xrefs_to(self, target: int) -> list[int]:
        img = self.img
        lo, hi = img.traw, img.traw + img.trawsz
        buf = img.buf
        out = []
        for opc in (0x8D, 0x8B):
            i = lo
            while True:
                i = buf.find(bytes([opc]), i, hi)
                if i < 0:
                    break
                if i - 1 >= lo and buf[i - 1] in (0x48, 0x4C, 0x4D):
                    modrm = buf[i + 1]
                    if modrm & 0xC7 == 0x05:
                        disp = struct.unpack_from("<i", buf, i + 2)[0]
                        base = img.tva + (i - 1 - img.traw)
                        if base + 7 + disp == target:
                            out.append(base)
                i += 1
        return out

    def callees(self, func: int) -> dict[int, int]:
        img = self.img
        eset = self._eset
        start = img.rva2off(func)
        j = bisect.bisect_right(self.entries, func)
        nxt = self.entries[j] if j < len(self.entries) else None
        end = img.rva2off(nxt) if nxt else start + 0x2000
        code = img.buf[start:end]
        out: dict[int, int] = {}
        for i in range(len(code) - 5):
            if code[i] in (0xE8, 0xE9):
                tgt = func + i + 5 + struct.unpack_from("<i", code, i + 1)[0]
                if tgt in eset:
                    out[tgt] = out.get(tgt, 0) + 1
        return out

    def callers_map(self) -> dict[int, set[int]]:
        if hasattr(self, "_callers"):
            return self._callers
        img = self.img
        eset = set(self.entries)
        buf = img.buf
        lo, hi = img.traw, img.traw + img.trawsz
        out: dict[int, set[int]] = {}
        for opc in (0xE8, 0xE9):
            i = lo
            while True:
                i = buf.find(bytes([opc]), i, hi - 5)
                if i < 0:
                    break
                src = img.tva + (i - img.traw)
                tgt = src + 5 + struct.unpack_from("<i", buf, i + 1)[0]
                if tgt in eset:
                    out.setdefault(tgt, set()).add(self.func_of(src))
                i += 1
        self._callers = out
        return out

    def referencing_funcs(self, s: str) -> set[int]:
        xm = self.xref_map()
        funcs = set()
        for rva in self.canon_text.get(canon(s), []):
            funcs |= xm.get(rva, set())
        return funcs

    def func_size(self, f: int) -> int:
        return self._sizes.get(f, 0)

    def e8_srcs(self, target: int) -> set[int]:
        # Verified E8s only: re-checks each hit against the source func's
        # slice (filters stray E8 bytes in immediates/padding).
        img = self.img
        buf = img.buf
        lo, hi = img.traw, img.traw + img.trawsz
        out = set()
        i = lo
        while True:
            i = buf.find(b"\xe8", i, hi - 5)
            if i < 0:
                break
            src = img.tva + (i - img.traw)
            if src + 5 + struct.unpack_from("<i", buf, i + 1)[0] == target:
                f = self.func_of(src)
                if f is not None:
                    start = img.rva2off(f)
                    nxt = next((x for x in self.entries if x > f), None)
                    end = img.rva2off(nxt) if nxt else start + 0x2000
                    if start is not None and end is not None \
                            and start <= i < end:
                        out.add(f)
            i += 1
        return out

    def e8_count_many(self, targets: set[int]) -> dict[int, int]:
        img = self.img
        buf = img.buf
        lo, hi = img.traw, img.traw + img.trawsz
        out = {t: 0 for t in targets}
        i = lo
        while True:
            i = buf.find(b"\xe8", i, hi - 5)
            if i < 0:
                break
            src = img.tva + (i - img.traw)
            tgt = src + 5 + struct.unpack_from("<i", buf, i + 1)[0]
            if tgt in out:
                out[tgt] += 1
            i += 1
        return out

    def e8_count(self, target: int) -> int:
        return self.e8_count_many({target})[target]

    def iat_slots(self, dll_sub: str, name: str) -> list[int]:
        img = self.img
        buf = img.buf
        e = struct.unpack_from("<I", buf, 0x3C)[0]
        dd = e + 24 + 112
        imp_rva, imp_sz = struct.unpack_from("<II", buf, dd + 8 * 1)
        imp_off = img.rva2off(imp_rva)
        out = []
        for k in range(imp_sz // 20):
            oft, _, _, name_r, ft = struct.unpack_from(
                "<IIIII", buf, imp_off + k * 20)
            if name_r == 0:
                break
            dll = buf[img.rva2off(name_r):img.rva2off(name_r) + 40] \
                .split(b"\0")[0].decode()
            if dll_sub.lower() not in dll.lower():
                continue
            thunks = oft if oft else ft
            t = img.rva2off(thunks)
            idx = 0
            while True:
                (th,) = struct.unpack_from("<Q", buf, t + idx * 8)
                if th == 0:
                    break
                if not th & 0x8000000000000000:
                    a = img.rva2off(th & 0xFFFFFFFF)
                    nm = buf[a + 2:a + 60].split(b"\0")[0] \
                        .decode(errors="replace")
                    if nm == name:
                        out.append(ft + idx * 8)
                idx += 1
                if idx > 4000:
                    break
        return out

    def ff15_refs(self, slots: set[int]) -> dict[int, set[int]]:
        img = self.img
        buf = img.buf
        lo, hi = img.traw, img.traw + img.trawsz
        out: dict[int, set[int]] = {}
        i = lo
        while True:
            i = buf.find(b"\xff\x15", i, hi - 6)
            if i < 0:
                break
            disp = struct.unpack_from("<i", buf, i + 2)[0]
            tgt = img.tva + (i - img.traw) + 6 + disp
            if tgt in slots:
                f = self.func_of(img.tva + (i - img.traw))
                if f is not None:
                    out.setdefault(tgt, set()).add(f)
            i += 1
        return out

    def vtable_runs(self, minlen: int = 4) -> list[tuple[int, list[int]]]:
        if hasattr(self, "_vtruns"):
            return self._vtruns
        img = self.img
        e = struct.unpack_from("<I", img.buf, 0x3C)[0]
        ib = struct.unpack_from("<Q", img.buf, e + 24 + 24)[0]
        eset = set(self.entries)
        out = []
        for name, va, _, raw, rawsz in img.secs:
            if name != b".rdata":
                continue
            blob = img.buf[raw:raw + rawsz]
            n = len(blob) // 8
            vals = struct.unpack("<%dQ" % n, blob[:n * 8])
            i = 0
            while i < n:
                if vals[i] - ib in eset:
                    j = i
                    while j < n and vals[j] - ib in eset:
                        j += 1
                    if j - i >= minlen:
                        out.append(
                            (va + i * 8, [vals[k] - ib for k in range(i, j)]))
                    i = j
                else:
                    i += 1
        self._vtruns = out
        return out

    def prefix_index(self, n: int = 27) -> dict[bytes, list[int]]:
        key = f"_prefix{n}"
        if hasattr(self, key):
            return getattr(self, key)
        img = self.img
        out: dict[bytes, list[int]] = {}
        for en in self.entries:
            o = img.rva2off(en)
            if o:
                out.setdefault(bytes(img.buf[o:o + n]), []).append(en)
        setattr(self, key, out)
        return out

    def refs_by_func(self) -> dict[int, list[str]]:
        if hasattr(self, "_rbf"):
            return self._rbf
        xm = self.xref_map()
        out: dict[int, list[str]] = {}
        for rva, s in self.strings.items():
            for f in xm.get(rva, set()):
                out.setdefault(f, []).append(canon(s))
        self._rbf = out
        return out


def synth_sig(ctx: Ctx, rva: int) -> str | None:
    img = ctx.img
    off = img.rva2off(rva)
    if off is None:
        return None
    raw = img.buf[off:off + SIG_CAP]
    toks = [f"{b:02X}" for b in raw[:24]]
    while len(toks) < SIG_CAP:
        hits = img.scan(mp.parse_sig(" ".join(toks)))
        if len(hits) == 1 and hits[0] == rva:
            return " ".join(toks)
        toks.append(f"{raw[len(toks)]:02X}")
    return None


def resolve(ctx: Ctx, side: str):
    found, failed = {}, []
    multi = MULTI_ANCHORS.get(side, {})
    callee = CALLEE_ANCHORS.get(side, {})
    exact = EXACT_ANCHORS.get(side, {})
    rbf = ctx.refs_by_func()
    for name, anchor in ANCHORS[side].items():
        if name in exact:
            want = sorted(exact[name])
            funcs = {f for f, strs in rbf.items()
                     if sorted(set(strs)) == want}
        elif name in multi:
            funcs = None
            for s in multi[name]:
                f = ctx.referencing_funcs(s)
                funcs = f if funcs is None else funcs & f
        elif name in callee:
            outer, require, forbid = callee[name]
            if isinstance(outer, list):
                cands = None
                for s in outer:
                    f = ctx.referencing_funcs(s)
                    cands = f if cands is None else cands & f
            elif isinstance(outer, tuple) and outer[0] == "exact":
                want = sorted(outer[1])
                cands = {f for f, strs in rbf.items()
                         if sorted(set(strs)) == want}
            else:
                cands = ctx.referencing_funcs(outer)
            ok = set()
            for f in cands:
                callee_sets = [rbf.get(tgt, []) for tgt in ctx.callees(f)]

                def req_met(strs):
                    if isinstance(require, tuple) and require[0] == "only":
                        return sorted(strs) == sorted(require[1])
                    if require is None:
                        return not strs
                    return any(s.startswith(require) for s in strs)

                req = any(req_met(strs) for strs in callee_sets)
                ban = (any(s.startswith(forbid)
                           for strs in callee_sets for s in strs)
                       if forbid is not None else False)
                if req and not ban:
                    ok.add(f)
            funcs = ok
        else:
            funcs = ctx.referencing_funcs(anchor)
        pin = PROLOGUE_PINS.get(side, {}).get(name)
        if pin is not None:
            funcs = filter_prologue(ctx, funcs, pin)
        if len(funcs) != 1:
            failed.append((name, f"{len(funcs)} referencing funcs"))
            continue
        rva = next(iter(funcs))
        sig = synth_sig(ctx, rva)
        if sig is None:
            failed.append((name, "sig not unique within cap"))
            continue
        found[name] = (rva, sig)

    def emit(name, rva, err):
        if err is not None or rva is None:
            failed.append((name, err or "no candidate"))
            return
        sig = synth_sig(ctx, rva)
        if sig is None:
            failed.append((name, "sig not unique within cap"))
            return
        found[name] = (rva, sig)

    if side == "steamui":
        F = found.get("FillInAppOverview", (None,))[0]
        B = found.get("BuildCompleteAppOverviewChange", (None,))[0]
        cm = ctx.callers_map()
        if F is not None and B is not None:
            emit("ShouldShowAppInLibrary", *p2_shouldshow(ctx, F, B, cm))
            rva, err = p2_getappid(ctx, F, cm)
            emit("GetAppByID", rva, err)
            if rva is not None:
                emit("CSteamUIAppControllerRunFrame", *p2_runframe(ctx, rva))
            emit("RepeatedFieldUint32_Add", *p2_rf32(ctx, F))
        else:
            failed.append(("phase2-sui", "FillIn/BuildComplete unresolved"))
        emit("MarkAppChange", *p2_markapp(ctx))
        emit("LoadModuleWithPath", *p2_lmwp(ctx))
        emit("GetTopManager", *p2_gettopmgr(ctx))
    elif side == "steamclient":
        cm = ctx.callers_map()
        rva, err = p2_configstore(ctx)
        emit("ConfigStoreGetBinary", rva, err)
        emit("LoadDepotDecryptionKey", rva, err)
        emit("BBuildAndAsyncSendFrame", *p2_bbuild(ctx))
        hub, err = p2_hub(ctx)
        if hub is None:
            failed.append(("LoadPackage", f"hub: {err}"))
            failed.append(("MarkLicenseAsChanged", f"hub: {err}"))
        else:
            emit("CUtlMemoryGrow", *p2_grow(ctx, hub))
            lp, lperr = p2_loadpackage(ctx, hub)
            emit("LoadPackage", lp, lperr)
            emit("MarkLicenseAsChanged", *p2_marklicense(ctx, hub, cm))
            if lp is not None:
                rb, rberr = p2_readasbin(ctx, lp, cm)
                emit("KeyValues_ReadAsBinary", rb, rberr)
                if rb is not None:
                    emit("KeyValues_FindOrCreateKey",
                         *p2_findcreate(ctx, rb, cm))
        emit("ProcessPendingLicenseUpdates", *p2_pplu(ctx))
        emit("RecvPkt", *p2_recvpkt(ctx))
        emit("GetAppIDForCurrentPipe", *p2_appid(ctx))
        emit("GetPipeClient", *p2_pipeclient(ctx))
        ga = found.get("GetAppDataFromAppInfo", (None,))[0]
        if ga is None:
            failed.append(("GetOrAddAppData", "GetAppData anchor unresolved"))
        else:
            emit("GetOrAddAppData", *p2_getoradd(ctx, ga, cm))
        bd, bderr = p2_builddepot(ctx)
        if bd is None:
            failed.append(("BuildDepotDependency", bderr))
            failed.append(("CheckAppOwnership", f"bd: {bderr}"))
            failed.append(("DepotLicenseGate", f"bd: {bderr}"))
        else:
            emit("BuildDepotDependency", bd, None)
            ca, caerr = p2_checkapp(ctx, cm)
            emit("CheckAppOwnership", ca, caerr)
            emit("DepotLicenseGate", *p2_depotlicensegate(ctx, bd, ca))
        emit("SendCallbackToPipe", *p2_scb(ctx))
        emit("GetPackageInfo", *p2_getpackageinfo(ctx))
    return found, failed


def cmd_survey(args):
    ctx = Ctx(Path(args.dll))
    xm = ctx.xref_map()
    refs_by_func: dict[int, list[str]] = {}
    refcount: dict[str, int] = {}
    for rva, s in ctx.strings.items():
        funcs = xm.get(rva, set())
        for f in funcs:
            refs_by_func.setdefault(f, []).append(s)
        refcount[s] = len(funcs)
    want = None
    if args.func:
        want = {int(x, 16) for x in args.func.split(",")}
    for f in sorted(refs_by_func):
        if want is not None and f not in want:
            continue
        print(f"0x{f:X}: {len(refs_by_func[f])} refs")
        for s in sorted(refs_by_func[f]):
            print(f"    [{refcount[s]}] {s[:100]}")
        if args.callees:
            print(f"  callees of 0x{f:X}:")
            for tgt, n in sorted(ctx.callees(f).items()):
                tag = ",".join(sorted(
                    s[:40] for s in refs_by_func.get(tgt, []))[:3])
                print(f"    0x{tgt:X} x{n} [{tag}]")


def reject_chained_fragments(ctx, found, failed):
    """输出前拦下链式 pdata 片段：它也是合法的函数开始，但序言不在片段里。"""
    for name, (rva, _sig) in list(found.items()):
        root = ctx.pdata_root(rva)
        if root is not None and root != rva:
            failed.append((name, f"chained pdata fragment {rva:#x}, root is {root:#x}"))
            del found[name]


def cmd_resolve(args):
    from hashlib import sha256
    dll = Path(args.dll)
    ctx = Ctx(dll)
    found, failed = resolve(ctx, args.side)
    reject_chained_fragments(ctx, found, failed)
    truth = {}
    if args.verify:
        truth = {e["name"]: int(e["rva"], 16)
                 for e in tomllib.load(open(args.verify, "rb")).values()}
    for name, (rva, sig) in sorted(found.items()):
        mark = ""
        if truth:
            mark = "OK " if truth.get(name) == rva else \
                f"MISMATCH truth={truth.get(name):#x} " if truth.get(name) else "EXTRA "
        print(f"{mark}{name}: 0x{rva:X} siglen={len(sig.split())}")
    for name, why in failed:
        print(f"FAIL {name}: {why}")
    if args.out_dir and not failed:
        sha = sha256(dll.read_bytes()).hexdigest()
        lines = ["# MACHINE-GENERATED by tools/resolve_patterns.py - do not hand-edit\n"]
        for name, (rva, sig) in sorted(found.items()):
            lines += [f"[0x{fnv1a(name):08X}]", f'name = "{name}"',
                      f'rva = "0x{rva:X}"', f'sig = "{sig}"', ""]
        out = Path(args.out_dir) / args.side / f"{sha}.toml"
        out.parent.mkdir(parents=True, exist_ok=True)
        # 固定用 LF，别让 Windows 上的默认换行转换把整个文件改一遍
        out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
        print(f"wrote {out}")
    return 1 if failed else 0


def _require_capstone() -> None:
    """调用图规则全靠反汇编走 E8，缺了它整条链路都推不出来。

    这里一次性检查并给出可执行的提示，避免跑到一半才在某个条目上炸掉。
    """
    try:
        import capstone  # noqa: F401
    except ImportError:
        sys.exit(
            "error: capstone is required (call-graph rules disassemble to find "
            "call sites).\n       install it with: pip install capstone")


def main() -> int:
    _require_capstone()
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("survey")
    s.add_argument("--dll", required=True)
    s.add_argument("--func", default=None,
                   help="comma-separated func RVAs to dump (default: all)")
    s.add_argument("--callees", action="store_true",
                   help="also dump E8 callees of dumped funcs")
    r = sub.add_parser("resolve")
    r.add_argument("--dll", required=True)
    r.add_argument("--side", required=True, choices=["steamclient", "steamui"])
    r.add_argument("--out-dir", default=None)
    r.add_argument("--verify", default=None)
    args = ap.parse_args()
    if args.cmd == "survey":
        cmd_survey(args)
        return 0
    return cmd_resolve(args)


if __name__ == "__main__":
    sys.exit(main())
