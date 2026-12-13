# Segment-scoped single-letter rename driver (Allman style: ^} ends a function).
# Replaces a token ONLY in code regions (comments/strings blanked); reports
# every rename and every collision so prose citations can be fixed manually.
import os
import re
import sys

ROOT = os.path.abspath(".")
DRY = "--dry" in sys.argv


def blank(src):
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == '/' and i + 1 < n and src[i + 1] == '/':
            j = src.find('\n', i)
            j = n if j < 0 else j
            out.append(' ' * (j - i))
            i = j
        elif c == '/' and i + 1 < n and src[i + 1] == '*':
            j = src.find('*/', i)
            j = n if j < 0 else j + 2
            out.append(''.join(ch if ch == '\n' else ' ' for ch in src[i:j]))
            i = j
        elif c in '"\'':
            q = c
            j = i + 1
            while j < n:
                if src[j] == '\\':
                    j += 2
                    continue
                if src[j] == q:
                    j += 1
                    break
                if src[j] == '\n':
                    break
                j += 1
            seg = src[i:j]
            out.append(seg[0] + ''.join(ch if ch == '\n' else ' '
                                        for ch in seg[1:]))
            i = j
        else:
            out.append(c)
            i += 1
    return ''.join(out)


IDENT = lambda tok: re.compile(r'(?<![A-Za-z0-9_$.>])' + tok +
                               r'(?![A-Za-z0-9_$])')


class File:
    def __init__(self, path):
        self.path = path
        with open(path, encoding="utf-8", newline='') as f:
            content = f.read()
        self.nl = '\r\n' if '\r\n' in content else '\n'
        content = content.replace('\r\n', '\n')
        self.rawlines = content.split('\n')
        self.cleanlines = blank(content).split('\n')

    def save(self):
        with open(self.path, 'w', encoding='utf-8', newline=self.nl) as g:
            g.write('\n'.join(self.rawlines))

    def segments(self):
        segs = []
        start = 0
        for i, ln in enumerate(self.rawlines):
            if ln.startswith('}'):
                segs.append((start, i))
                start = i + 1
        if start < len(self.rawlines):
            segs.append((start, len(self.rawlines) - 1))
        return segs

    def sub_code(self, lo, hi, tok, new):
        hits = 0
        pat = IDENT(tok)
        for i in range(lo, hi + 1):
            cm = self.cleanlines[i]
            raw = self.rawlines[i]
            matches = list(pat.finditer(cm))
            if not matches:
                continue
            # splice replacements into raw at identical offsets
            out = []
            pos = 0
            for m in matches:
                assert raw[m.start()] == cm[m.start()], (self.path, i + 1)
                out.append(raw[pos:m.start()])
                out.append(new)
                pos = m.end()
            out.append(raw[pos:])
            self.rawlines[i] = ''.join(out)
            self.cleanlines[i] = blank(self.rawlines[i])
            hits += len(matches)
        return hits


FILES = {}


def F(p):
    if p not in FILES:
        FILES[p] = File(os.path.join(ROOT, p))
    return FILES[p]


def count_ident(text, tok):
    return len(IDENT(re.escape(tok)).findall(blank(text)))


RULES = []


def R(f, tok, new, decl=None, kind='seg'):
    RULES.append((f, tok, new, re.compile(decl) if decl else None, kind,
                  None))


def Rrng(f, tok, new, decl, lo, hi):
    RULES.append((f, tok, new, re.compile(decl), 'seg', (lo, hi)))


# ---- library sources ----
R('sources/tormin/protocol/tor-spec/ntor.c', 't', 'tag', r'tm_buf\s+\*?\s*\bt\b')
R('sources/tormin/protocol/rend-spec/rend.c', 's', 'i', r'for\s*\(\s*int\s+\bs\b')
R('sources/tormin/protocol/rend-spec/rend_intro.c', 'm', 'scratch',
  r'tm_buf\s+\*?\s*\bm\b')
R('sources/tormin/protocol/rend-spec/rend_client.c', 't', 'tmp', r'int\s+\bt\b\s*=')
R('sources/tormin/protocol/ext-spec/socks.c', 'd', 'meth', r'uint8_t\s+\bd\b\s*;')
R('sources/tormin/protocol/dir-spec/authcerts.c', 't', 'i', r'for\s*\(\s*int\s+\bt\b')
R('sources/tormin/protocol/dir-spec/authcerts.c', 't', 'ai', r'for\s*\(\s*int\s+\bt\b')
R('sources/tormin/protocol/dir-spec/bootstrap.c', 't', 'i', r'for\s*\(\s*int\s+\bt\b')
R('sources/tormin-cli/backends/crypto/openssl.c', 'g', 'ctx',
  r'struct\s+(?:const\s+)?(?:md_h|aes_h)\s*\*\s*\bg\b')

# ---- tests ----
R('tests/test.h', 'd', 'dir', r'static\s+char\s+\bd\b')

R('tests/integ/it_mocknet.c', 'a', 'args', r'socks_arg\s*\*\s*\ba\b')
R('tests/integ/it_mocknet.c', 'b', 'boot', r'tm_bootstrap\s+\*?\s*\bb\b')
R('tests/integ/it_mocknet.c', 'c', 'client', r'tm_client\s*\*\s*\bc\b')
R('tests/integ/it_mocknet.c', 'm', 'mock', r'tm_mocknet\s*\*\s*\bm\b')
R('tests/integ/it_mocknet.c', 'r', 'rc', r'int\s+\br\b')
R('tests/integ/it_mocknet.c', 's', 'socks', None, 'member')
R('tests/integ/it_mocknet.c', 'l', 'listener', None, 'member')

R('tests/live/lt_live.c', 'l', 'len', r'size_t\s+\bl\b\s*=\s*strlen')
R('tests/live/lt_live.c', 'e', 'cut', r'char\s*\*\s*\be\b\s*=\s*tm_memmem')
R('tests/live/lt_live.c', 'a', 'addr', r'uint8_t\s*\*\s*\ba\b')
R('tests/live/lt_live.c', 'b', 'buf', r'tm_buf\s+\bb\b')
R('tests/live/lt_live.c', 't', 'i', r'for\s*\(\s*int\s+\bt\b')

R('tests/live/lt_onion.c', 't', 'client', r'tormin\s*\*\s*\bt\b')
R('tests/live/lt_onion.c', 's', 'stream', r'tormin_stream\s*\*\s*\bs\b')
R('tests/live/lt_onion.c', 'o', 'onion', r'tormin_onion\s*\*\s*\bo\b')
R('tests/live/lt_onion.c', 'w', 'written', r'int\s+\bw\b')

R('tests/support/mocknet_build.c', 'b', 'buf', r'tm_buf\s+\*?\s*\bb\b')
R('tests/support/mocknet_build.c', 's', 'b64', r'char\s*\*\s*\bs\b\s*=\s*tm_b64_enc')
R('tests/support/mocknet_build.c', 'l', 'len', r'(?:size_t|int)\s+\bl\b')
Rrng('tests/support/mocknet_build.c', 'r', 'relay',
     r'mock_relay_keys\s*\*\s*\br\b', 95, 123)
Rrng('tests/support/mocknet_build.c', 'r', 'relay',
     r'mock_relay_keys\s*\*\s*\br\b', 203, 254)
Rrng('tests/support/mocknet_build.c', 'r', 'relay',
     r'mock_relay_keys\s*\*\s*\br\b', 137, 167)
Rrng('tests/support/mocknet_build.c', 'r', 'rc', r'int\s+\br\b', 260, 292)
Rrng('tests/support/mocknet_build.c', 'r', 'rc', r'int\s+\br\b', 293, 347)
R('tests/support/mocknet_build.c', 'd', 'b64', r'tm_buf\s+\bd\b')
R('tests/support/mocknet_build.c', 'k', 'scratch', r'tm_buf\s+\bk\b')
R('tests/support/mocknet_build.c', 'g', 'cal', r'struct\s+tm\s+\bg\b')
R('tests/support/mocknet_build.c', 'h', 'hex', r'char\s*\*\s*\bh\b\s*=\s*tm_hex_enc')

R('tests/support/mocknet_run.c', 'R', 'relay', r'm_relay\s*\*\s*R\b')
R('tests/support/mocknet_run.c', 'K', 'circ', r'mcirc\s*\*\s*K\b')
R('tests/support/mocknet_run.c', 'T', 'target', r'm_relay\s*\*\s*T\b')
R('tests/support/mocknet_run.c', 'G', 'gp_mock', None, 'glob')
R('tests/support/mocknet_run.c', 'd', 'data', r'const\s+uint8_t\s*\*\s*d\b')
R('tests/support/mocknet_run.c', 'h', 'hd', r'const\s+uint8_t\s*\*\s*h\b\s*=\s*cell')
R('tests/support/mocknet_run.c', 'q', 'cur', r'const\s+char\s*\*\s*q\b\s*=\s*path')
R('tests/support/mocknet_run.c', 'z', 'addr', r'const\s+char\s*\*\s*z\b\s*=\s*path')
R('tests/support/mocknet_run.c', 'w', 'written', r'int\s+\bw\b\s*=\s*send')
R('tests/support/mocknet_run.c', 'x', 'ctx', r'static\s+tm_tlsctx\s*\*\s*x')
R('tests/support/mocknet_run.c', 'm', 'chan', r'mchan\s*\*\s*m\b')
R('tests/support/mocknet_run.c', 'm', 'mock', r'tm_mocknet\s*\*\s*m\b')
R('tests/support/mocknet_run.c', 'a', 'rc', r'int\s+a\s*=\s*tm_accept_nb')
R('tests/support/mocknet_run.c', 'a', 'addr', r'uint32_t\s+a\s*;')
R('tests/support/mocknet_run.c', 'b', 'buf', r'tm_buf\s+b\s*;')
R('tests/support/mocknet_run.c', 'l', 'len', r'size_t\s+l\s*=\s*mocknet_microdesc')
R('tests/support/mocknet_run.c', 'p', 'cur', r'const\s+uint8_t\s*\*\s*p\s*=')
R('tests/support/mocknet_run.c', 's', 'slot', r'struct\s+mock_hs_slot\s*\*\s*s\s*=')
R('tests/support/mocknet_run.c', 's', 'hslot',
  r'struct\s+mock_hs_slot\s*\*\s*s\s*=')
R('tests/support/mocknet_run.c', 's', 'sock', r'SOCKET\s+s\s*=')
R('tests/support/mocknet_run.c', 'r', 'rc', r'int\s+r\s*;')
R('tests/support/mocknet_run.c', 'r', 'rfds', r'fd_set\s+r\s*;')

R('tests/unit/test_cell.c', 's', 'buf', r'tm_buf\s+s\s*;')
R('tests/unit/test_cell.c', 'c', 'cell', r'tm_cell\s+c\s*;')
R('tests/unit/test_cell.c', 'r', 'rc', r'int\s+r\s*=\s*tm_cell_read')

R('tests/unit/test_channel.c', 'l', 'listener', r'tm_sock\s+l\s*;')
R('tests/unit/test_channel.c', 'v', 'addr', r'uint32_t\s+v\s*=\s*0')
R('tests/unit/test_channel.c', 'r', 'rc', r'int\s+r\s*=\s*tm_chan_next_cell')

R('tests/unit/test_circuit.c', 'd', 'data', r'const\s+uint8_t\s*\*\s*d\s*;')
R('tests/unit/test_circuit.c', 'm', 'h', r'tm_md\s*\*\s*m\s*;')
R('tests/unit/test_circuit.c', 'r', 'rc', r'int\s+r\s*=\s*0')
R('tests/unit/test_circuit.c', 'B', 'cell_b', r'tm_buf\s+A,\s*B\b')
R('tests/unit/test_circuit.c', 'A', 'cell_a', r'tm_buf\s+A\b')
R('tests/unit/test_circuit.c', 'z', 'za', r'uint8_t\s+\*?\s*z\[509\]')

R('tests/unit/test_consensus.c', 'c', 'cons', r'tm_consensus\s+c\s*;')
R('tests/unit/test_consensus.c', 'c', 'consensus', r'tm_consensus\s+c\s*;')

R('tests/unit/test_onion.c', 'b', 'buf', r'tm_buf\s*\*\s*\bb\b\s*[,)]')
R('tests/unit/test_consensus.c', 'a', 'auth', r'tm_authkeys\s+a\s*;')
R('tests/unit/test_consensus.c', 'd', 'dig', r'tm_buf\s+d\s*;')
R('tests/unit/test_consensus.c', 'q', 'pos', r'char\s*\*\s+q\s*[=;]')
R('tests/unit/test_consensus.c', 'v', 'valid', r'int\s+v\s*=\s*0')

R('tests/unit/test_crypto.c', 'h', 'hex', r'char\s*\*?\s*h\s*;')
R('tests/unit/test_crypto.c', 'm', 'mode', r'int\s+m\s*=\s*EVP_KDF')

R('tests/unit/test_onion.c', 'o', 'off', r'size_t\s+o\s*=\s*0')
R('tests/unit/test_onion.c', 'l', 'olen', r'unsigned\s+l\s*=\s*0')
R('tests/unit/test_onion.c', 's', 'b64', r'char\s*\*\s*s\s*=\s*tm_b64_enc')
R('tests/unit/test_onion.c', 's', 'text', r'const\s+char\s*\*\s*\bs\b\s*\)')
R('tests/unit/test_onion.c', 's', 'svc', r'hs_service\s*\*?\s*\bs\b')
R('tests/unit/test_onion.c', 's', 'service', r'hs_service\s+\bs\b\s*;')
R('tests/unit/test_onion.c', 'b', 'buf', r'tm_buf\s+b\s*;')
R('tests/unit/test_onion.c', 'b', 'boot', r'tm_bootstrap\s+b\s*;')
R('tests/unit/test_onion.c', 'c', 'cli', r'tm_hsclient\s*\*\s*c\s*;')
R('tests/unit/test_onion.c', 'd', 'desc', r'tm_hs_desc\s+d\s*;')
R('tests/unit/test_onion.c', 'm', 'mock', r'tm_mocknet\s*\*\s*m\s*;')
R('tests/unit/test_onion.c', 'r', 'relay', r'tm_cons_relay\s*\*\s*r\s*=')

R('tests/unit/test_pathsel.c', 'C', 'g_cons', None, 'glob')
R('tests/unit/test_pathsel.c', 'r', 'relay', r'tm_cons_relay\s*\*\s*r\s*=')

R('tests/unit/test_policy.c', 'p', 'pol', r'tm_policy\s+p\s*;')

R('tests/unit/test_rend.c', 'c', 'cons', r'tm_consensus\s+c\s*;')
R('tests/unit/test_rend.c', 'c', 'cons', r'tm_consensus\s*\*\s*\bc\b')
R('tests/unit/test_rend.c', 'd', 'desc', r'tm_hs_desc\s+d\s*;')
R('tests/unit/test_rend.c', 'd', 'dig', r'tm_buf\s+d\s*;')
R('tests/unit/test_rend.c', 'b', 'buf', r'tm_buf\s*\*\s*\bb\b\s*[,;)]')
R('tests/unit/test_rend.c', 's', 'text', r'const\s+char\s*\*\s*\bs\b\s*\)')
R('tests/unit/test_rend.c', 'l', 'len', r'size_t\s+l\s*=\s*strlen')
R('tests/unit/test_rend.c', 'o', 'off', r'size_t\s+o\s*=\s*0')
R('tests/unit/test_rend.c', 'r', 'range', r'tm_port_range\s*\*\s*r\s*[=;]')

R('tests/unit/test_util.c', 'x', 'buf', r'tm_buf\s+x\s*;')
R('tests/unit/test_util.c', 'v', 'value', r'uint64_t\s+v\s*;')
R('tests/unit/test_util.c', 'p', 'pos', r'const\s+char\s*\*\s*p\s*[=;]')
R('tests/unit/test_util.c', 'e', 'enc', r'char\s*\*\s*e\s*=\s*tm_b64_enc')
R('tests/unit/test_util.c', 'e', 'b64', r'char\s*\*\s*e\s*=\s*tm_b64_enc')
R('tests/unit/test_util.c', 'h', 'hex', r'char\s*\*?\s*h\s*;')
R('tests/unit/test_util.c', 'b', 'bytes', r'uint8_t\s+b\s*\[\s*8\s*\]')
R('tests/unit/test_util.c', 'r', 'range', r'tm_port_range\s*\*\s*r\s*;')
R('tests/unit/test_util.c', 'v', 'cases', None, 'glob')

R('tests/support/mocknet_backend.h', 'r', 'relays', None, 'member')
R('tests/support/mocknet_backend.h', 'r', 'relay', r'mock_relay_keys\s*\*\s*r\b')

# tools
R('tools/diag/hsdump.c', 'b', 'line', r'char\s*\*\s+b\s*=\s*buf')
R('tools/diag/hsdump.c', 'k', 'bytes', r'uint8_t\s*\*\s*k\b')
R('tools/diag/hsdump.c', 'd', 'desc', r'tm_hs_desc\s+d\s*;')
R('tools/diag/hsdump.c', 'q', 'i', r'for\s*\(\s*(?:int|size_t)\s+q\b')
R('tools/diag/hsdump.c', 'y', 'i', r'for\s*\(\s*int\s+y\s*=\s*0;\s*y\s*<\s*32\s*;')
R('tools/diag/hsdump.c', 'y', 'j',
  r'for\s*\(\s*int\s+y\s*=\s*0;\s*y\s*<\s*32\s*&&\s*svc')

R('tools/smoke/smoke.c', 'a', 'key_a', r'EVP_PKEY\s*\*\s+a\s*=')
R('tools/smoke/smoke.c', 'b', 'key_b', r'\*\s*b\s*=\s*NULL')
R('tools/smoke/smoke.c', 'e', 'key', r'EVP_PKEY\s*\*\s*e\s*=\s*NULL')

R('tools/smoke/edprobe.c', 'l', 'len', r'size_t\s+l\s*;')
R('tools/smoke/edprobe.c', 'r', 'rc', r'int\s+r\s*=\s*EVP_')
R('tools/smoke/edprobe.c', 'r', 'rc', r'\br\s*=\s*EVP_')

# also propagate the mocknet_backend.h member rename into its consumers
for consumer in ('tests/support/mocknet_build.c', 'tests/support/mocknet_run.c',
                 'tests/integ/it_mocknet.c', 'tests/unit/test_onion.c',
                 'tests/live/lt_onion.c'):
    R(consumer, 'r', 'relays', None, 'member')


def run():
    report = []
    for (f, tok, new, decl, kind, rng) in RULES:
        if kind == 'glob':
            continue
        ff = F(f)
        if rng is not None:
            spans = [(rng[0] - 1, rng[1] - 1)]
        else:
            spans = ff.segments()
        for (lo, hi) in spans:
            block_clean = '\n'.join(ff.cleanlines[lo:hi + 1])
            if kind == 'member':
                has = (re.search(r'(?<=[.>])' + tok + r'(?![A-Za-z0-9_$])',
                                 block_clean) or
                       re.search(r'^\s*[A-Za-z_][\w ]*\*?\s*\b' + tok +
                                 r'\b\s*(\[[^\]]*\])?\s*;\s*$', block_clean,
                                 re.M))
                if not has:
                    continue
            else:
                if not decl:
                    continue
                found = any(decl.search(cl) and IDENT(tok).search(cl)
                            for cl in block_clean.split('\n'))
                if not found:
                    continue
            if IDENT(re.escape(new)).search('\n'.join(
                    cl for cl in block_clean.split('\n')
                    if not cl.lstrip().startswith('#'))):
                report.append(f"COLLIDE {f} [{tok}->{new}] lines {lo+1}-{hi+1} "
                              f"SKIPPED (decl present)")
                continue
            if kind == 'member':
                hits = member_rename(ff, lo, hi, tok, new, report, f)
                continue
            hits = ff.sub_code(lo, hi, tok, new)
            if hits:
                report.append(f"SEG     {f} [{tok}->{new}] "
                              f"lines {lo+1}-{hi+1} x{hits}")
    for (f, tok, new, decl, kind, rng) in RULES:
        if kind != 'glob':
            continue
        ff = F(f)
        whole = '\n'.join(cl for cl in ff.cleanlines
                          if not cl.lstrip().startswith('#'))
        if IDENT(re.escape(new)).search(whole):
            report.append(f"COLLIDE {f} [{tok}->{new}] GLOBAL — SKIPPED")
            continue
        hits = ff.sub_code(0, len(ff.rawlines) - 1, tok, new)
        report.append(f"GLOBAL  {f} [{tok}->{new}] x{hits}")
    if not DRY:
        for ff in FILES.values():
            ff.save()
    print('\n'.join(report))
    print(f"files touched: {len(FILES)}  (dry={DRY})")


def member_rename(ff, lo, hi, tok, new, report, f):
    # rename only member accesses .tok / ->tok and the field declaration line
    hits = 0
    acc = re.compile(r'(?<=[.>])' + tok + r'(?![A-Za-z0-9_$])')
    dec = re.compile(r'^(\s*[A-Za-z_][\w ]*\*?\s*)\b' + tok +
                     r'\b(\s*(\[[^\]]*\])?\s*;)', re.M)
    for i in range(lo, hi + 1):
        cm = ff.cleanlines[i]
        raw = ff.rawlines[i]
        # declaration form (inside struct body): whole-line match
        m2 = dec.search(cm)
        if m2 and i - lo < hi:  # heuristic; verified per-line below
            pass
        out = []
        pos = 0
        changed = False
        for m in acc.finditer(cm):
            out.append(raw[pos:m.start()])
            out.append(new)
            pos = m.end()
            changed = True
            hits += 1
        if changed:
            out.append(raw[pos:])
            ff.rawlines[i] = ''.join(out)
            ff.cleanlines[i] = blank(ff.rawlines[i])
        # field declaration: type ... name; at start of line, name==tok
        dm = re.match(r'^(\s*(?:const\s+)?[A-Za-z_][\w ]*\*?\s*)(?<![A-Za-z0-9_])'
                      + tok + r'(\b\s*(?:\[[^\]]*\])?\s*;)', ff.rawlines[i])
        if dm:
            ff.rawlines[i] = dm.group(1) + new + dm.group(2)
            ff.cleanlines[i] = blank(ff.rawlines[i])
            hits += 1
    if hits:
        report.append(f"MEMBER  {f} [{tok}->{new}] lines {lo+1}-{hi+1} x{hits}")
    return hits


if __name__ == '__main__':
    run()
