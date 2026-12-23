"""Seedmate's own vectors for the warnings the psbt_faker corpus does not reach
(its OP_RETURN burns stop earlier, at FEE UNKNOWN).

Writes malicious/OWN-*.psbt for "abandon x11 about": one P2WPKH input at
m/84'/0'/0'/0/0, witness UTXO only, optional change at m/84'/0'/0'/1/0.
Run from this folder; test_malicious.c reads them through malicious_truth.txt.
"""
import contextlib, io, runpy, struct

with contextlib.redirect_stdout(io.StringIO()):
    g = runpy.run_path('sign_abandon.py')
H, seed, derive = g['H'], g['seed'], g['derive']
point_mul, ser_pub, hash160, sha256 = g['point_mul'], g['ser_pub'], g['hash160'], g['sha256']
varint, kv, keypath, read_varint = g['varint'], g['kv'], g['keypath'], g['read_varint']

FP = bytes.fromhex('73c5da0a')
ACCOUNT = [84 | H, 0 | H, 0 | H]
EXTERNAL = bytes.fromhex('0014751e76e8199196d454941c45d1b3a323f1433bd6')
OP_RETURN = b'\x6a\x04test'

TESTNET_ACCOUNT = [84 | H, 1 | H, 0 | H]
EXTERNAL_TB = bytes.fromhex('0014751e76e8199196d454941c45d1b3a323f1433bd6')     # The same script: tb1q... on testnet

def key(chain, index, account=ACCOUNT):
    return ser_pub(point_mul(derive(seed, account + [chain, index])))

def p2wpkh(pub):
    return b'\x00\x14' + hash160(pub)

def funding(spk, amount, tag):
    """A previous transaction paying amount to spk at output 0, and its txid:
    the device signs segwit v0 and legacy inputs only with it (audit IND-H7)"""
    prev = (struct.pack('<I', 2) + b'\x01' + sha256(tag) + struct.pack('<I', 0) + b'\x00' +
            struct.pack('<I', 0xffffffff) + b'\x01' +
            struct.pack('<Q', amount) + varint(len(spk)) + spk + struct.pack('<I', 0))
    return prev, sha256(sha256(prev))

def psbt(amount_in, outs, change=None, change_index=0, account=ACCOUNT, change_account=None, with_prev=True, in_index=0,
         in_chain=0, duplicate=False, sequence=0xfffffffd, locktime=0):
    """outs: list of (script, amount); change: amount of an output of ours;
    with_prev=False leaves out the previous tx (WITNESS_UTXO only); in_chain
    the branch of the input; duplicate=True spends the same outpoint twice"""
    change_account = change_account or account
    pub_in, pub_ch = key(in_chain, in_index, account), key(1, change_index, change_account)
    all_outs = list(outs) + ([(p2wpkh(pub_ch), change)] if change is not None else [])
    spk = p2wpkh(pub_in)
    prev, txid = funding(spk, amount_in, b'own vector')
    n_in = 2 if duplicate else 1
    one = txid + struct.pack('<I', 0) + b'\x00' + struct.pack('<I', sequence)
    tx = (struct.pack('<I', 2) + varint(n_in) + one * n_in + varint(len(all_outs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in all_outs) + struct.pack('<I', locktime))
    inp = (kv(b'\x00', prev) if with_prev else b'') + kv(b'\x01', struct.pack('<Q', amount_in) + varint(len(spk)) + spk)
    inp += kv(b'\x06' + pub_in, keypath(FP, *account, in_chain, in_index))
    if duplicate: inp = inp + b'\x00' + inp
    maps = b''
    for i in range(len(outs)):
        maps += b'\x00'
    if change is not None:
        maps += kv(b'\x02' + pub_ch, keypath(FP, *change_account, 1, change_index)) + b'\x00'
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + maps

def legacy_witness_only():
    """A P2PKH input at m/44'/0'/0'/0/0 with only a witness UTXO: a legacy
    signature does not commit to the amount, so without the previous tx the
    amount (and the fee) is a claim; the legacy mode must refuse it"""
    acc = [44 | H, 0 | H, 0 | H]
    pub = ser_pub(point_mul(derive(seed, acc + [0, 0])))
    spk = b'\x76\xa9\x14' + hash160(pub) + b'\x88\xac'
    tx = (struct.pack('<I', 2) + b'\x01' + sha256(b'own legacy') + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + b'\x01' +
          struct.pack('<Q', 199000) + varint(len(EXTERNAL)) + EXTERNAL + struct.pack('<I', 0))
    inp = kv(b'\x01', struct.pack('<Q', 200000) + varint(len(spk)) + spk)
    inp += kv(b'\x06' + pub, keypath(FP, *acc, 0, 0))
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + b'\x00'

def legacy_prev_tx_bad_vout():
    """Audit R1: a P2PKH input whose previous tx is there and hashes to the
    outpoint, but has no output at that index, so the amount and the script
    come from a WITNESS_UTXO, which can claim any amount. Such an
    outpoint does not exist on chain; the device must still not call the
    amount verified, and the legacy mode must refuse it"""
    acc = [44 | H, 0 | H, 0 | H]
    pub = ser_pub(point_mul(derive(seed, acc + [0, 0])))
    spk = b'\x76\xa9\x14' + hash160(pub) + b'\x88\xac'
    prev = (struct.pack('<I', 2) + b'\x01' + sha256(b'own legacy funding') + struct.pack('<I', 0) + b'\x00' +
            struct.pack('<I', 0xffffffff) + b'\x01' +
            struct.pack('<Q', 5000000) + varint(len(spk)) + spk + struct.pack('<I', 0))
    txid = sha256(sha256(prev))
    tx = (struct.pack('<I', 2) + b'\x01' + txid + struct.pack('<I', 5) + b'\x00' +       # vout 5: not there
          struct.pack('<I', 0xfffffffd) + b'\x01' +
          struct.pack('<Q', 199000) + varint(len(EXTERNAL)) + EXTERNAL + struct.pack('<I', 0))
    inp = kv(b'\x00', prev)
    inp += kv(b'\x01', struct.pack('<Q', 200000) + varint(len(spk)) + spk)
    inp += kv(b'\x06' + pub, keypath(FP, *acc, 0, 0))
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + b'\x00'

# --- Taproot (BIP86 key path), for the rules the corpus has no vector for ---
point_add, N, P = g['point_add'], g['N'], g['P']
TR_ACC = [86 | H, 0 | H, 0 | H]

def tagged(tag, data):
    t = sha256(tag.encode())
    return sha256(t + t + data)

def tr_script(pub33, merkle_root=b''):
    """P2TR of the key tweaked as BIP341: with no merkle root it is the BIP86
    output key, the only one the device signs for"""
    x = int.from_bytes(pub33[1:], 'big')
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if y % 2: y = P - y
    t = int.from_bytes(tagged('TapTweak', pub33[1:] + merkle_root), 'big')
    assert t < N
    return b'\x51\x20' + point_add((x, y), point_mul(t))[0].to_bytes(32, 'big')

def taproot(in_leaves=0, in_root=b'', change_root=b'', sighash=None, key_sig=False, plain_derivation=False):
    """One P2TR input at m/86'/0'/0'/0/0 (200,000 sats), 100,000 out and
    99,000 of change at m/86'/0'/0'/1/0, each with one thing wrong"""
    pub_in = ser_pub(point_mul(derive(seed, TR_ACC + [0, 0])))
    pub_ch = ser_pub(point_mul(derive(seed, TR_ACC + [1, 0])))
    spk_in, spk_ch = tr_script(pub_in, in_root), tr_script(pub_ch, change_root)
    outs = [(EXTERNAL, 100000), (spk_ch, 99000)]
    tx = (struct.pack('<I', 2) + b'\x01' + sha256(b'own taproot') + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + varint(len(outs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in outs) + struct.pack('<I', 0))
    inp = kv(b'\x01', struct.pack('<Q', 200000) + varint(len(spk_in)) + spk_in)
    if sighash is not None: inp += kv(b'\x03', struct.pack('<I', sighash))
    if plain_derivation:
        inp += kv(b'\x06' + pub_in, keypath(FP, *TR_ACC, 0, 0))             # As a segwit v0 wallet would
    else:
        leaves = varint(in_leaves) + b''.join(sha256(b'leaf %d' % i) for i in range(in_leaves))
        inp += kv(b'\x16' + pub_in[1:], leaves + keypath(FP, *TR_ACC, 0, 0))
    if key_sig: inp += kv(b'\x13', bytes(64))
    inp += kv(b'\x17', pub_in[1:])
    if in_root: inp += kv(b'\x18', in_root)
    out = kv(b'\x05', pub_ch[1:]) + kv(b'\x07' + pub_ch[1:], b'\x00' + keypath(FP, *TR_ACC, 1, 0))
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + b'\x00' + out + b'\x00'

# --- Our key of the other mode (audit S3) ---
# The corpus' 2 of 3 wallet, the one test_malicious.c loads in its descriptor
# modes (MS_DESCRIPTOR): our key and two cosigners, derived here from the xpubs
import hashlib, hmac
MS = [48 | H, 0 | H, 0 | H, 2 | H]
MS_XPUBS = [
    ('73c5da0a', 'xpub6DkFAXWQ2dHxq2vatrt9qyA3bXYU4ToWQwCHbf5XB2mSTexcHZCeKS1VZYcPoBd5X8yVcbXFHJR9R8UCVpt82VX1VhR28mCyxUFL4r6KFrf'),
    ('28645006', 'xpub6DnEBNkSJKBYQmsbhS1sP9cNdtU5c9PLFGCjTJmxicxc13WB8zNNGQazabQpyFAGW5bV9tMko4uBxDxjUKL6dSAcx1tEbgEHtgSqyRsekh6'),
    ('3f635a63', 'xpub6FHZCoNb3tg3o1GAJQxSwgFNF8mLRtTk2GgkF7n5rwzoxBhUEdFWa8cyZRHqytAzKZWsKz8627cQEMCCfR5GDSv6yXegqirpgDUX41Pxybr'),
]
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

def xpub_parts(text):
    n = 0
    for ch in text:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes(82, 'big')
    assert sha256(sha256(raw[:-4]))[:4] == raw[-4:]
    return raw[13:45], raw[45:78]               # Chain code, public key

def lift(pub):
    x = int.from_bytes(pub[1:], 'big')
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    return (x, y if y % 2 == pub[0] % 2 else P - y)

def ckd_pub(chain_code, pub, index):
    i = hmac.new(chain_code, pub + struct.pack('>I', index), hashlib.sha512).digest()
    return i[32:], ser_pub(point_add(lift(pub), point_mul(int.from_bytes(i[:32], 'big'))))

def ms_pub(xpub, chain, index):
    c, k = xpub_parts(xpub)
    c, k = ckd_pub(c, k, chain)
    return ckd_pub(c, k, index)[1]

def ms_ws(chain, index):
    """sortedmulti(2, the three keys) at chain/index"""
    pubs = sorted(ms_pub(x, chain, index) for _, x in MS_XPUBS)
    return b'\x52' + b''.join(b'\x21' + p for p in pubs) + b'\x53\xae'

def ms_derivations(chain, index, field):
    return b''.join(kv(field + ms_pub(x, chain, index), keypath(bytes.fromhex(fp), *MS, chain, index))
                    for fp, x in MS_XPUBS)

def p2wsh(ws):
    return b'\x00\x20' + sha256(ws)

def other_mode(ms_input):
    """ms_input: a wallet input (receive 0) whose change goes to our single sig
    key m/84'/0'/0'/1/0; otherwise a single sig input (m/84'/0'/0'/0/0) whose
    change goes to the wallet's change 1/3. Either way the coins stay with this
    seed but leave the wallet being signed: not change"""
    if ms_input:
        ws = ms_ws(0, 0)
        spk_in = p2wsh(ws)
        prev, txid = funding(spk_in, 100000, b'own other mode')
        inp = kv(b'\x00', prev)
        inp += kv(b'\x01', struct.pack('<Q', 100000) + varint(len(spk_in)) + spk_in) + kv(b'\x05', ws)
        inp += ms_derivations(0, 0, b'\x06')
        pub_ch = key(1, 0)
        spk_ch = p2wpkh(pub_ch)
        out = kv(b'\x02' + pub_ch, keypath(FP, *ACCOUNT, 1, 0))
        sent, change = 50000, 49000
    else:
        pub_in = key(0, 0)
        spk_in = p2wpkh(pub_in)
        prev, txid = funding(spk_in, 200000, b'own other mode')
        inp = kv(b'\x00', prev)
        inp += kv(b'\x01', struct.pack('<Q', 200000) + varint(len(spk_in)) + spk_in)
        inp += kv(b'\x06' + pub_in, keypath(FP, *ACCOUNT, 0, 0))
        ws = ms_ws(1, 3)
        spk_ch = p2wsh(ws)
        out = kv(b'\x01', ws) + ms_derivations(1, 3, b'\x02')
        sent, change = 100000, 99000
    outs = [(EXTERNAL, sent), (spk_ch, change)]
    tx = (struct.pack('<I', 2) + b'\x01' + txid + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + varint(len(outs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in outs) + struct.pack('<I', 0))
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + b'\x00' + out + b'\x00'

# Our key in the wallet is the one this seed derives
assert ms_pub(MS_XPUBS[0][1], 0, 0) == ser_pub(point_mul(derive(seed, MS + [0, 0])))

def three_warnings():
    """A wallet input (receive 0, with its previous tx) paying an address, an
    OP_RETURN with an amount, our single sig key and the wallet's change 1/3,
    with a high fee: in multisig without the descriptor the confirmation shows
    CHANGE NOT VERIFIED, BURNS BTC and TO YOUR SINGLE SIG, the most warnings a
    PSBT can give at once, and all of them above the button grid (audit IND-H17)"""
    ws = ms_ws(0, 0)
    spk_in = p2wsh(ws)
    prev, txid = funding(spk_in, 1000000, b'own three warnings')
    inp = kv(b'\x00', prev) + kv(b'\x01', struct.pack('<Q', 1000000) + varint(len(spk_in)) + spk_in)
    inp += kv(b'\x05', ws) + ms_derivations(0, 0, b'\x06')
    pub_single = key(1, 0)
    ws_ch = ms_ws(1, 3)
    outs = [(EXTERNAL, 100000), (OP_RETURN, 10000), (p2wpkh(pub_single), 100000), (p2wsh(ws_ch), 500000)]
    tx = (struct.pack('<I', 2) + b'\x01' + txid + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + varint(len(outs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in outs) + struct.pack('<I', 0))
    maps = b'\x00' + b'\x00'
    maps += kv(b'\x02' + pub_single, keypath(FP, *ACCOUNT, 1, 0)) + b'\x00'
    maps += kv(b'\x01', ws_ch) + ms_derivations(1, 3, b'\x02') + b'\x00'
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + maps

def fingerprint_only():
    """The P2WPKH spend of psbt() with change whose derivation is our fingerprint alone"""
    data = psbt(200000, [(EXTERNAL, 100000)], change=99000)
    pub_ch = key(1, 0)
    full = kv(b'' + pub_ch, keypath(FP, *ACCOUNT, 1, 0))
    assert data.count(full) == 1
    return data.replace(full, kv(b'' + pub_ch, FP))


# --- Limits found by the mutation tests of 2026-12-15 ---
def ms_change_index(index):
    """A wallet input (receive 0) with the wallet's change at 1/index: over
    PSBT_CHANGE_LOOKAHEAD (100) past the highest input index it is HIGH CHANGE INDEX"""
    ws = ms_ws(0, 0)
    spk_in = p2wsh(ws)
    prev, txid = funding(spk_in, 1000000, b'own ms change index')
    inp = kv(b'\x00', prev) + kv(b'\x01', struct.pack('<Q', 1000000) + varint(len(spk_in)) + spk_in)
    inp += kv(b'\x05', ws) + ms_derivations(0, 0, b'\x06')
    ws_ch = ms_ws(1, index)
    outs = [(EXTERNAL, 500000), (p2wsh(ws_ch), 499000)]
    tx = (struct.pack('<I', 2) + b'\x01' + txid + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + varint(len(outs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in outs) + struct.pack('<I', 0))
    maps = b'\x00' + kv(b'\x01', ws_ch) + ms_derivations(1, index, b'\x02') + b'\x00'
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + maps

def ms_branches(inputs, chain, index):
    """Wallet inputs at each (chain, index) of a list, the wallet's own output at chain/index"""
    ins, body = b'', b''
    for k, (c, i) in enumerate(inputs):
        ws = ms_ws(c, i)
        spk = p2wsh(ws)
        prev, txid = funding(spk, 500000, b'own ms branches %d' % k)
        ins += kv(b'\x00', prev) + kv(b'\x01', struct.pack('<Q', 500000) + varint(len(spk)) + spk)
        ins += kv(b'\x05', ws) + ms_derivations(c, i, b'\x06') + b'\x00'
        body += txid + struct.pack('<I', 0) + b'\x00' + struct.pack('<I', 0xfffffffd)
    ws = ms_ws(chain, index)
    outs = [(EXTERNAL, 500000), (p2wsh(ws), 499000)]
    tx = (struct.pack('<I', 2) + varint(len(inputs)) + body + varint(len(outs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in outs) + struct.pack('<I', 0))
    return (b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + ins + b'\x00' +
            kv(b'\x01', ws) + ms_derivations(chain, index, b'\x02') + b'\x00')

def with_input_fields(data, extra):
    """psbt() data with 'extra' key-value pairs added at the end of its input map"""
    i = 5
    def skip_map(i):
        while data[i] != 0:
            kl, i = read_varint(data, i); i += kl
            vl, i = read_varint(data, i); i += vl
        return i
    i = skip_map(i)                                     # Global map, ends at its 0x00
    j = skip_map(i + 1)                                 # Input map
    return data[:j] + extra + data[j:]

def input_fields(count):
    """psbt() with unknown fields added so that its input map has 'count' entries (it has 3)"""
    data = psbt(200000, [(EXTERNAL, 100000)], change=99000)
    return with_input_fields(data, b''.join(kv(b'\x30' + bytes([k]), b'x') for k in range(count - 3)))

def p2sh_input():
    """Our key of m/84'/0'/0'/0/0 spending a plain P2SH (not nested segwit): a script type that is never signed"""
    pub = key(0, 0)
    redeem = b'\x21' + pub + b'\xac'                       # <key> OP_CHECKSIG
    spk = b'\xa9\x14' + hash160(redeem) + b'\x87'
    prev, txid = funding(spk, 200000, b'own p2sh')
    tx = (struct.pack('<I', 2) + b'\x01' + txid + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + b'\x01' + struct.pack('<Q', 190000) + varint(len(EXTERNAL)) + EXTERNAL +
          struct.pack('<I', 0))
    inp = kv(b'\x00', prev) + kv(b'\x04', redeem) + kv(b'\x06' + pub, keypath(FP, *ACCOUNT, 0, 0))
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + b'\x00'


# --- Second round of the mutation tests (2026-12-15) ---
FOREIGN_FP = bytes.fromhex('deadbeef')

def one_input(spk, pub=None, fp=FP, path=(), redeem=None, ws=None, tag=b'own one input'):
    """One input paying spk (with its previous tx and WITNESS_UTXO), the
    derivation of pub at fp/path, an optional redeem or witness script, and
    one output to an outside address"""
    prev, txid = funding(spk, 200000, tag)
    tx = (struct.pack('<I', 2) + b'\x01' + txid + struct.pack('<I', 0) + b'\x00' +
          struct.pack('<I', 0xfffffffd) + b'\x01' + struct.pack('<Q', 199000) + varint(len(EXTERNAL)) + EXTERNAL +
          struct.pack('<I', 0))
    inp = kv(b'\x00', prev) + kv(b'\x01', struct.pack('<Q', 200000) + varint(len(spk)) + spk)
    if redeem is not None:
        inp += kv(b'\x04', redeem)
    if ws is not None:
        inp += kv(b'\x05', ws)
    if pub is not None:
        inp += kv(b'\x06' + pub, keypath(fp, *path))
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + inp + b'\x00' + b'\x00'

def p2sh(redeem):
    return b'\xa9\x14' + hash160(redeem) + b'\x87'

def path_pub(path):
    return ser_pub(point_mul(derive(seed, list(path))))

OUR = ACCOUNT + [0, 0]
OTHER_PUB = ser_pub(point_mul(12345))


def two_inputs(change_index):
    """Inputs of ours at receive 50 then 0, change at change_index: the highest input index
    (50), not the last one, sets where HIGH CHANGE INDEX starts"""
    ins, txids = [], []
    for k, idx in enumerate((50, 0)):
        pub = key(0, idx)
        spk = p2wpkh(pub)
        prev, txid = funding(spk, 500000, b'own two inputs %d' % k)
        ins.append(kv(b'\x00', prev) + kv(b'\x01', struct.pack('<Q', 500000) + varint(len(spk)) + spk) +
                   kv(b'\x06' + pub, keypath(FP, *ACCOUNT, 0, idx)))
        txids.append(txid)
    pub_ch = key(1, change_index)
    outs = [(EXTERNAL, 500000), (p2wpkh(pub_ch), 499000)]
    tx = (struct.pack('<I', 2) + b'\x02' + b''.join(t + struct.pack('<I', 0) + b'\x00' + struct.pack('<I', 0xfffffffd) for t in txids) +
          varint(len(outs)) + b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in outs) + struct.pack('<I', 0))
    maps = b'\x00' + kv(b'\x02' + pub_ch, keypath(FP, *ACCOUNT, 1, change_index)) + b'\x00'
    return b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + b''.join(i + b'\x00' for i in ins) + maps

def several(inputs, sent, ours):
    """Inputs of ours, a list of (chain, index, amount, sequence), each with its
    previous tx; sent goes out and ours, (chain, index, amount), comes back"""
    ins, body = b'', b''
    for k, (chain, idx, amount, seq) in enumerate(inputs):
        pub = key(chain, idx)
        spk = p2wpkh(pub)
        prev, txid = funding(spk, amount, b'own several inputs %d' % k)
        ins += (kv(b'\x00', prev) + kv(b'\x01', struct.pack('<Q', amount) + varint(len(spk)) + spk) +
                kv(b'\x06' + pub, keypath(FP, *ACCOUNT, chain, idx)) + b'\x00')
        body += txid + struct.pack('<I', 0) + b'\x00' + struct.pack('<I', seq)
    pub = key(ours[0], ours[1])
    outs = [(EXTERNAL, sent), (p2wpkh(pub), ours[2])]
    tx = (struct.pack('<I', 2) + varint(len(inputs)) + body + varint(len(outs)) +
          b''.join(struct.pack('<Q', a) + varint(len(s)) + s for s, a in outs) + struct.pack('<I', 0))
    return (b'psbt\xff' + kv(b'\x00', tx) + b'\x00' + ins + b'\x00' +
            kv(b'\x02' + pub, keypath(FP, *ACCOUNT, ours[0], ours[1])) + b'\x00')

def branches(chain, index):
    """Ours at receive 240 and change 3 spent, something of ours at chain/index"""
    return several([(0, 240, 500000, 0xfffffffd), (1, 3, 500000, 0xfffffffd)], 500000, (chain, index, 499000))

ROOT = sha256(b'a script tree')

VECTORS = {
    # An amount in an OP_RETURN is burned; an empty one is only data
    'OWN-op_return_burn': psbt(200000, [(OP_RETURN, 50000), (EXTERNAL, 149000)]),
    'OWN-op_return_zero': psbt(200000, [(OP_RETURN, 0), (EXTERNAL, 199000)]),
    # 1/4 of what is sent: the limit does not warn, one sat more does
    'OWN-fee_quarter_limit': psbt(1000000, [(EXTERNAL, 100000)], change=875000),
    'OWN-fee_quarter_over': psbt(1000000, [(EXTERNAL, 100000)], change=874999),
    # All back to us: 1/10 of the inputs warns, one sat less does not
    'OWN-fee_tenth_limit': psbt(1000000, [], change=900000),
    'OWN-fee_tenth_under': psbt(1000000, [], change=900001),
    # The input is at index 0: change up to 100 is normal, 101 is flagged
    'OWN-change_index_limit': psbt(1000000, [(EXTERNAL, 500000)], change=499000, change_index=100),
    'OWN-change_index_over': psbt(1000000, [(EXTERNAL, 500000)], change=499000, change_index=101),
    # Legacy input without its previous tx: refused in the legacy mode
    'OWN-legacy_no_prev_tx': legacy_witness_only(),
    # ...nor with a previous tx that has no such output (audit R1)
    'OWN-legacy_prev_tx_bad_vout': legacy_prev_tx_bad_vout(),
    # Taproot: the control signs; a key used in script leaves, an input or a
    # change whose output key commits to a script tree, another sighash type,
    # a signature already there and a derivation of the segwit v0 form do not
    'OWN-taproot_key_path': taproot(),
    'OWN-taproot_leaf_hash': taproot(in_leaves=1),
    'OWN-taproot_input_script_tree': taproot(in_root=ROOT),
    'OWN-taproot_change_script_tree': taproot(change_root=ROOT),
    'OWN-taproot_sighash_none': taproot(sighash=0x02),
    'OWN-taproot_sighash_acp': taproot(sighash=0x81),
    'OWN-taproot_sighash_all': taproot(sighash=0x01),
    'OWN-taproot_key_sig_present': taproot(key_sig=True),
    'OWN-taproot_plain_derivation': taproot(plain_derivation=True),
    # Testnet (coin type 1'): signed with change only in the testnet mode;
    # input and change of different networks are refused in every mode
    'OWN-testnet_p2wpkh': psbt(200000, [(EXTERNAL_TB, 100000)], change=99000, account=TESTNET_ACCOUNT),
    'OWN-testnet_change_mainnet': psbt(200000, [(EXTERNAL_TB, 100000)], change=99000, account=TESTNET_ACCOUNT,
                                       change_account=ACCOUNT),
    # Our key of the other mode is not change: multisig change to our single
    # sig key, and single sig change to the multisig wallet (audit S3)
    'OWN-ms_change_to_single': other_mode(True),
    'OWN-single_change_to_ms': other_mode(False),
    # Our key at another account: the device names it, up to the 255 CONFIG
    # offers; one of 10 digits overflowed the text of the reason (audit IND-H5)
    'OWN-account_5': psbt(200000, [(EXTERNAL, 100000)], change=99000, account=[84 | H, 0 | H, 5 | H]),
    'OWN-account_huge': psbt(200000, [(EXTERNAL, 100000)], change=99000, account=[84 | H, 0 | H, 0x7FFFFFFF | H]),
    # A change derivation of our fingerprint without a path, legal in BIP174:
    # nothing may be read past it (audit IND-H5)
    'OWN-fingerprint_only_path': fingerprint_only(),
    # A segwit v0 input without its previous tx: its amount could be a lie
    # across two signings (CVE-2020-14199), refused (audit IND-H7)
    'OWN-segwit_no_prev_tx': psbt(200000, [(EXTERNAL, 100000)], change=99000, with_prev=False),
    # The most warnings at once, all above the grid (audit IND-H17)
    'OWN-three_warnings': three_warnings(),
    # Limits found by the mutation tests of 2026-12-15
    'OWN-op_return_one_sat': psbt(200000, [(OP_RETURN, 1), (EXTERNAL, 198999)]),
    'OWN-ms_change_index_limit': ms_change_index(100),
    'OWN-ms_change_index_over': ms_change_index(101),
    'OWN-sighash_all_explicit': with_input_fields(psbt(200000, [(EXTERNAL, 100000)], change=99000), kv(b'\x03', struct.pack('<I', 1))),
    'OWN-sighash_default_segwit': with_input_fields(psbt(200000, [(EXTERNAL, 100000)], change=99000), kv(b'\x03', struct.pack('<I', 0))),
    'OWN-input_63_fields': input_fields(63),
    'OWN-input_64_fields': input_fields(64),
    'OWN-account_255': psbt(200000, [(EXTERNAL, 100000)], change=99000, account=[84 | H, 0 | H, 255 | H]),
    'OWN-account_256': psbt(200000, [(EXTERNAL, 100000)], change=99000, account=[84 | H, 0 | H, 256 | H]),
    'OWN-p2sh_not_nested': p2sh_input(),
    # Second round of the mutation tests: plain P2SH against nested segwit with another key
    'OWN-p2sh_wpkh_other_key': one_input(p2sh(b'\x00\x14' + hash160(OTHER_PUB)), key(0, 0), FP, OUR, redeem=b'\x00\x14' + hash160(OTHER_PUB)),
    'OWN-p2sh_wsh_redeem': one_input(p2sh(b'\x00\x20' + sha256(b'ws')), key(0, 0), FP, OUR, redeem=b'\x00\x20' + sha256(b'ws')),
    'OWN-p2sh_no_redeem': one_input(p2sh(b'\x51'), key(0, 0), FP, OUR),
    'OWN-p2sh_redeem_00_15': one_input(p2sh(b'\x00\x15' + bytes(20)), key(0, 0), FP, OUR, redeem=b'\x00\x15' + bytes(20)),
    'OWN-p2sh_redeem_51_20': one_input(p2sh(b'\x51\x20' + bytes(32)), key(0, 0), FP, OUR, redeem=b'\x51\x20' + bytes(32)),
    # Inputs of others, of each type the device signs (nothing to sign) and of one it never signs
    'OWN-foreign_p2wpkh': one_input(p2wpkh(OTHER_PUB), OTHER_PUB, FOREIGN_FP, OUR),
    'OWN-foreign_p2wsh': one_input(p2wsh(b'\x51'), OTHER_PUB, FOREIGN_FP, OUR),
    'OWN-foreign_p2sh': one_input(p2sh(b'\x51'), OTHER_PUB, FOREIGN_FP, OUR),
    'OWN-foreign_p2tr': one_input(b'\x51\x20' + OTHER_PUB[1:], OTHER_PUB, FOREIGN_FP, OUR),
    'OWN-foreign_p2pkh': one_input(b'\x76\xa9\x14' + hash160(OTHER_PUB) + b'\x88\xac', OTHER_PUB, FOREIGN_FP, OUR),
    'OWN-foreign_bare_multisig': one_input(b'\x51\x21' + OTHER_PUB + b'\x51\xae', OTHER_PUB, FOREIGN_FP, OUR),
    'OWN-our_fp_other_path': one_input(p2wpkh(path_pub([0 | H, 1])), path_pub([0 | H, 1]), FP, [0 | H, 1]),
    # Change index after an input at index 50: 150 is the limit, 151 over it
    'OWN-change_index_after_50_limit': psbt(1000000, [(EXTERNAL, 500000)], change=499000, change_index=150, in_index=50),
    'OWN-change_index_after_50_over': psbt(1000000, [(EXTERNAL, 500000)], change=499000, change_index=151, in_index=50),
    # AI audit 2026-12-20, F-003: a change of ours spent at index 5 sets the
    # limit, 105, whatever the receive index; F-008: one outpoint spent twice
    'OWN-change_after_change_limit': psbt(1000000, [(EXTERNAL, 500000)], change=499000, change_index=105, in_index=5, in_chain=1),
    'OWN-change_after_change_over': psbt(1000000, [(EXTERNAL, 500000)], change=499000, change_index=106, in_index=5, in_chain=1),
    'OWN-change_index_cap': psbt(1000000, [(EXTERNAL, 500000)], change=499000, change_index=1000000, in_index=999950),
    'OWN-duplicate_input': psbt(500000, [(EXTERNAL, 500000)], change=499000, duplicate=True),
    # F-002: signable, with what the confirmation says: a BIP68 lock of 144
    # blocks, one of 10 x 512 s, a nLockTime of 2027-01-01 (a date), and the
    # height 870000 most wallets would set (information only)
    'OWN-relative_lock_blocks': psbt(1000000, [(EXTERNAL, 500000)], change=499000, sequence=144),
    'OWN-relative_lock_time': psbt(1000000, [(EXTERNAL, 500000)], change=499000, sequence=0x00400000 | 10),
    'OWN-locktime_date': psbt(1000000, [(EXTERNAL, 500000)], change=499000, locktime=1798761600),
    'OWN-locktime_height': psbt(1000000, [(EXTERNAL, 500000)], change=499000, locktime=870000),
    # Our key at paths that only look like BIP84 or BIP48: not signed, a type never signed
    'OWN-path_chain_2': one_input(p2wpkh(path_pub(ACCOUNT + [2, 0])), path_pub(ACCOUNT + [2, 0]), FP, ACCOUNT + [2, 0]),
    'OWN-path_index_hardened': one_input(p2wpkh(path_pub(ACCOUNT + [0, 0 | H])), path_pub(ACCOUNT + [0, 0 | H]), FP, ACCOUNT + [0, 0 | H]),
    'OWN-path_purpose_soft': one_input(p2wpkh(path_pub([84, 0 | H, 0 | H, 0, 0])), path_pub([84, 0 | H, 0 | H, 0, 0]), FP, [84, 0 | H, 0 | H, 0, 0]),
    'OWN-ms_path_change_2': one_input(p2wsh(b'\x51\x21' + path_pub(MS + [2, 0]) + b'\x51\xae'), path_pub(MS + [2, 0]), FP, MS + [2, 0],
                                      ws=b'\x51\x21' + path_pub(MS + [2, 0]) + b'\x51\xae'),
    'OWN-ms_path_index_hardened': one_input(p2wsh(b'\x51\x21' + path_pub(MS + [0, 0 | H]) + b'\x51\xae'), path_pub(MS + [0, 0 | H]), FP,
                                            MS + [0, 0 | H], ws=b'\x51\x21' + path_pub(MS + [0, 0 | H]) + b'\x51\xae'),
    'OWN-ms_path_account_soft': one_input(p2wsh(b'\x51\x21' + path_pub([48 | H, 0 | H, 0, 2 | H, 0, 0]) + b'\x51\xae'),
                                          path_pub([48 | H, 0 | H, 0, 2 | H, 0, 0]), FP, [48 | H, 0 | H, 0, 2 | H, 0, 0],
                                          ws=b'\x51\x21' + path_pub([48 | H, 0 | H, 0, 2 | H, 0, 0]) + b'\x51\xae'),
    'OWN-ms_path_script_3': one_input(p2wsh(b'\x51\x21' + path_pub([48 | H, 0 | H, 0 | H, 3 | H, 0, 0]) + b'\x51\xae'),
                                      path_pub([48 | H, 0 | H, 0 | H, 3 | H, 0, 0]), FP, [48 | H, 0 | H, 0 | H, 3 | H, 0, 0],
                                      ws=b'\x51\x21' + path_pub([48 | H, 0 | H, 0 | H, 3 | H, 0, 0]) + b'\x51\xae'),
    # The nested multisig wallet of the tests (gen_ms_nested.py): in native multisig it names NESTED SEGWIT
    'OWN-ms_nested_wallet': open('abandon nested multisig.psbt', 'rb').read(),
    'OWN-two_inputs_change_140': two_inputs(140),
    # Audit of 2026-12-22, OP-01: the longest lock of the inputs is the one that
    # counts, not the first; a single block is "1 BLOCK"
    'OWN-relative_lock_longest': several([(0, 0, 500000, 1), (0, 1, 500000, 65535)], 500000, (1, 0, 499000)),
    'OWN-relative_lock_mixed': several([(0, 0, 500000, 100), (0, 1, 500000, 0x00400000 | 200)], 500000, (1, 0, 499000)),
    'OWN-relative_lock_one': psbt(1000000, [(EXTERNAL, 500000)], change=499000, sequence=1),
    # OP-09: an output of ours is compared with our inputs on its own branch
    'OWN-branch_receive_250': branches(0, 250),
    'OWN-branch_receive_limit': branches(0, 340),
    'OWN-branch_receive_over': branches(0, 341),
    'OWN-branch_change_limit': branches(1, 103),
    'OWN-branch_change_over': branches(1, 104),
    # The highest of a branch is not the last read, and the branch is not the index
    # (its parity is the opposite here); found by the mutation tests of 2026-12-22
    'OWN-branch_highest_first': several([(0, 250, 500000, 0xfffffffd), (0, 5, 500000, 0xfffffffd)], 500000, (0, 350, 499000)),
    'OWN-branch_parity': several([(1, 300, 500000, 0xfffffffd), (0, 5, 500000, 0xfffffffd)], 500000, (1, 400, 499000)),
    'OWN-ms_branch_parity': ms_branches([(1, 300), (0, 5)], 1, 400),
    # OP-04: over 1,000 sat/vB is a high fee whatever the amounts (141 vB: 141,000
    # sats is the limit); 0.09 BTC of 1 BTC, and 5 BTC of 100, which had no rate
    'OWN-fee_rate_limit': psbt(10000000, [(EXTERNAL, 5000000)], change=4859000),
    'OWN-fee_rate_over': psbt(10000000, [(EXTERNAL, 5000000)], change=4858999),
    'OWN-fee_nine_per_cent': psbt(100000000, [(EXTERNAL, 80000000)], change=11000000),
    'OWN-fee_five_btc': psbt(10000000000, [(EXTERNAL, 5000000000)], change=4500000000),
}

for name, data in VECTORS.items():
    open('malicious/%s.psbt' % name, 'wb').write(data)
print(len(VECTORS), 'vectors written')
