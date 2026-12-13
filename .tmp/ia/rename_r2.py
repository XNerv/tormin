# Round-2 rename driver (generic-prompt audit): reuses the rename.py engine,
# rules cleared and replaced with the residuals the round-1 patterns missed.
import sys

DRYARG = '--dry' in sys.argv
sys.argv = ['rename_r2.py'] + (['--dry'] if DRYARG else [])

import rename
from rename import R, Rrng, RULES, FILES

RULES.clear()
FILES.clear()

# ---- missed decl forms (multi-decl lines / params ending in , or )) ----
# mocknet_build: c = consensus-text accumulator (GLOSSARY cons);
# p = byte mover (GLOSSARY src).
R('tests/support/mocknet_build.c', 'c', 'cons', r'tm_buf\s+\bc\b\s*;')
R('tests/support/mocknet_build.c', 'p', 'src',
  r'const\s+uint8_t\s*\*\s*\bp\b\s*,')
# it_mocknet: thread-arg void * p (project word: arg, cf. relay_thread).
R('tests/integ/it_mocknet.c', 'p', 'arg', r'void\s*\*\s*\bp\b\s*\)')
# lt_live: trim(char * s) -> GLOSSARY text (input text).
R('tests/live/lt_live.c', 's', 'text', r'char\s*\*\s*\bs\b\s*\)')
# lt_onion: b = pointer to the HTTP body after the headers.
R('tests/live/lt_onion.c', 'b', 'body',
  r'char\s*\*sep\s*=\s*NULL,\s*\*b\b')
# test_circuit: r/rc = the tm_relay_decode *recognized output (relaymsg.h:75).
R('tests/unit/test_circuit.c', 'r', 'recognized', r',\s*\br\b\s*=\s*0\s*,')
R('tests/unit/test_circuit.c', 'rc', 'recognized', r'int\s+rc\s*=\s*0\s*;')
R('tests/unit/test_circuit.c', 'z', 'za', r'uint8_t\s+\w+\[509\],\s*z\[509\]')
# test_crypto: unhex param h (hex string); o = digest got; e = expected want
# (word already used in test_onion); p = OSSL_PARAM array; a = tm_aes handle.
R('tests/unit/test_crypto.c', 'h', 'hex', r'const\s+char\s*\*\s*\bh\b\s*,')
R('tests/unit/test_crypto.c', 'o', 'got', r'uint8_t\s+\bo\s*\[')
R('tests/unit/test_crypto.c', 'e', 'want', r'\be\s*\[\s*20\s*\]')
R('tests/unit/test_crypto.c', 'p', 'params', r'OSSL_PARAM\s+\bp\s*\[')
R('tests/unit/test_crypto.c', 'a', 'aes', r'tm_aes\s*\*\s*\ba\b\s*;')
# test_ntor: r = the relay's response buffer (EXTENDED/CREATED body).
R('tests/unit/test_ntor.c', 'r', 'resp', r'tm_buf\s+[\w, ]*\br\b\s*[,;]')
R('tests/unit/test_ntor.c', 'r2', 'resp2', r'tm_buf\s+[\w, ]*\br2\b')
# test_onion: hs_be8 (o[8],v); hs_object p byte mover; e2e a/b = seal/open halves.
R('tests/unit/test_onion.c', 'o', 'out', r'uint8_t\s+\bo\s*\[\s*8\s*\]')
R('tests/unit/test_onion.c', 'v', 'value', r'uint64_t\s+\bv\b\s*\)')
R('tests/unit/test_onion.c', 'p', 'src', r'const\s+uint8_t\s*\*\s*\bp\b\s*,')
R('tests/unit/test_onion.c', 'a', 'sealer', r'tm_hs_e2e\s+\ba\b,')
R('tests/unit/test_onion.c', 'b', 'opener', r'tm_hs_e2e\s+sealer,\s*\bb\b')
# test_rend: base32 table A; encoder cursor o; scratch tm_buf b; url b64 b/e.
R('tests/unit/test_rend.c', 'A', 'alpha', r'char\s+A\s*\[\s*\]')
R('tests/unit/test_rend.c', 'o', 'off', r',\s*\bo\b\s*=\s*0\s*;')
R('tests/unit/test_rend.c', 'b', 'scratch', r'tm_buf\s+\bb\b,')
R('tests/unit/test_rend.c', 'b', 'b64', r'char\s+url\[128\],\s*\*b\s*;')
R('tests/unit/test_rend.c', 'e', 'b64', r'char\s+line\[128\],\s*\*e\s*=')
# tools: OSSL_PARAM p array (hkdfprobe); hexdump payload p (smoke).
R('tools/smoke/hkdfprobe.c', 'p', 'params', r'OSSL_PARAM\s+\bp\s*\[')
R('tools/smoke/smoke.c', 'p', 'bytes',
  r'const\s+unsigned\s+char\s*\*\s*\bp\b\s*,')

rename.run()
