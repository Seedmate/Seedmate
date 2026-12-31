// Requirements (SRS): SR-ENT-003, SR-ENT-004, SR-ENT-005, SR-ENT-006, SR-ENT-007, SR-ENT-010, SR-ENT-012, SR-ENT-013, SR-XOR-003, SR-OBF-001, SR-OBF-003, SR-CRD-001, SR-CRD-004, SR-SSS-006, SR-BAK-011, SR-VLT-009
// Runs the core script of the backup HTML page (Seedmate_HTML_backup,
// <script id="seedmate-core">, no DOM) against what the firmware computes
// (backup_vectors.json from gen_backup_vectors.exe), plus BIP39 / SHA-256
// references and the page's own round trips.
//
//   node check_page.js [index.html] [shamir vectors .txt]
//
// The page defaults to the clone next to the firmware repository,
// C:\Seedmate\HTMLbackup\index.html (../../../../HTMLbackup from here).
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const crypto = require('crypto');

const pagePath = process.argv[2] || path.join(__dirname, '../../../../HTMLbackup/index.html');
const html = fs.readFileSync(pagePath, 'utf8');
function script(id) {
    const m = new RegExp('<script id="' + id + '">([\\s\\S]*?)</script>').exec(html);
    if (!m) throw new Error('no <script id="' + id + '"> in ' + pagePath);
    return m[1];
}
const ctx = {};
vm.createContext(ctx);
vm.runInContext(script('qrcode') + '\n' + script('seedmate-core') + '\nthis.SM = SM; this.QRCode = QRCode;', ctx);
const SM = ctx.SM, QR = ctx.QRCode;
const V = JSON.parse(fs.readFileSync(path.join(__dirname, 'backup_vectors.json'), 'utf8'));

let fails = 0, checks = 0;
function eq(got, want, what) {
    checks++;
    if (got !== want) {
        fails++;
        if (fails <= 20) console.log('FAIL ' + what + '\n  got  ' + got + '\n  want ' + want);
    }
}
const hex = SM.toHex, unhex = SM.fromHex;

// ---- the word list is the official one, and SHA-256 matches Node's
eq(crypto.createHash('sha256').update(SM.WORDS.join('\n') + '\n').digest('hex'),
   '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda', 'BIP39 English list');
for (let n = 0; n < 300; n++) {
    const b = crypto.randomBytes(n);
    eq(hex(SM.sha256(b)), crypto.createHash('sha256').update(b).digest('hex'), 'sha256 of ' + n + ' bytes');
}

// ---- BIP39 reference vectors (trezor/python-mnemonic)
const BIP39 = [
    ['00000000000000000000000000000000', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'],
    ['7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f', 'legal winner thank year wave sausage worth useful legal winner thank yellow'],
    ['80808080808080808080808080808080', 'letter advice cage absurd amount doctor acoustic avoid letter advice cage above'],
    ['ffffffffffffffffffffffffffffffff', 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong'],
    ['0000000000000000000000000000000000000000000000000000000000000000', 'abandon '.repeat(23) + 'art'],
    ['7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f', 'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title'],
    ['ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 'zoo '.repeat(23) + 'vote'],
    ['9e885d952ad362caeb4efe34a8e91bd2', 'ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic'],
    ['68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c', 'hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length'],
];
for (const [e, words] of BIP39) {
    eq(SM.mnemonic(unhex(e)).words.join(' '), words, 'mnemonic of ' + e);
    const p = SM.parseMnemonic(words, true);
    eq(p.error ? p.error : hex(p.entropy), e, 'parse ' + words.slice(0, 20));
    const four = words.split(' ').map(w => w.slice(0, 4)).join(' ');
    const q = SM.parseMnemonic(four, true);
    eq(q.error ? q.error : hex(q.entropy), e, 'parse 4 letter prefixes');
}
eq(!!SM.parseMnemonic('abandon '.repeat(12).trim(), true).error, true, 'wrong checksum refused');
eq(hex(SM.parseMnemonic('abandon '.repeat(12).trim(), false).entropy), '0'.repeat(32), 'checksum computed again');

// ---- obfuscation
const inverse = { left: 'right', right: 'left', add: 'sub', sub: 'add' };
for (const v of V.obfuscation) {
    const e = unhex(v.in);
    let got, back;
    if (v.op === 'not') { got = SM.obfNot(e); back = SM.obfNot(got); }
    else if (v.op === 'swap') { got = SM.obfSwap(e); back = SM.obfSwap(got); }
    else if (v.op === 'shift') { got = SM.obfShift(e, v.n, v.dir === 'right'); back = SM.obfShift(got, v.n, v.dir !== 'right'); }
    else if (v.op === 'addsub') { got = SM.obfAddSub(e, v.n, v.dir === 'sub'); back = SM.obfAddSub(got, v.n, inverse[v.dir] === 'sub'); }
    else if (v.op === 'wordxor') { got = SM.obfWordXor(e, v.word); back = SM.obfWordXor(got, v.word); }
    const what = v.op + (v.dir ? ' ' + v.dir : '') + (v.n !== undefined ? ' ' + v.n : '') + (v.word !== undefined ? ' ' + v.word : '') + ' of ' + v.in;
    eq(hex(got), v.out, what);
    eq(hex(back), v.in, 'undo ' + what);
}

// ---- cards: the same order as MNEMONIC TO CARDS, and back
for (const v of V.cards) {
    const e = SM.cardsEncode(unhex(v.in));
    eq(e.seq.join(','), v.seq.join(','), 'card order of ' + v.in);
    eq(e.decks, v.decks, 'decks of ' + v.in);
    const names = v.seq.map(SM.cardName).join(' ');
    const p = SM.parseCards(names);
    eq(p.error || p.cards.join(','), v.seq.join(','), 'card names read back');
    const d = SM.cardsDecode(v.seq);
    eq(d.error || hex(d.entropy), v.in, 'cards back to ' + v.in);
}
eq(SM.parseCards('10h th T♥ a♠').cards.join(','), '35,35,35,39', 'card spellings');
eq(!!SM.parseCards('10h 1h').error, true, 'not a card refused');

// ---- POKER CARDS, raw dice, STRING HASH
for (const v of V.poker) {
    const r = SM.pokerEntropy(v.cards, v.bytes);
    eq(r.error || hex(r.entropy), v.out, 'poker cards ' + v.cards.length);
    eq(!!SM.pokerEntropy(v.cards.concat([0]), v.bytes).error, true, 'one card too many refused');
    eq(!!SM.pokerEntropy(v.cards.slice(0, -1), v.bytes).error, true, 'one card short refused');
}
for (const v of V.dice) {
    const r = SM.diceEntropy(v.rolls, v.bytes);
    eq(r.error || hex(r.entropy), v.out, 'dice ' + v.rolls.length + ' rolls');
    eq(!!SM.diceEntropy(v.rolls + '1', v.bytes).error, true, 'one roll too many refused');
}
for (const v of V.dicehash) {
    eq(hex(SM.diceHash(v.rolls, v.keystone, v.bytes)), v.out, 'dice hash ' + v.rolls.length + (v.keystone ? ' keystone' : ''));
}

// ---- RANDOM WORD PICK, STOPWATCH (also with its last value unknown, as the
// device leaves it) and TRIPLE MNEMONIC
for (const v of V.wordpick) {
    const r = SM.parseMnemonic(v.words.map(i => SM.WORDS[i]).join(' '), false);
    eq(r.error || hex(r.entropy), v.out, 'word pick, ' + v.words.length + ' words');
}
eq(SM.mnemonic(unhex(V.wordpick[0].out)).words[11], 'wrap', 'abandon x11 zoo');
eq(SM.mnemonic(unhex(V.wordpick[1].out)).words[23], 'trouble', 'abandon x23 zoo');
for (const v of V.stopwatch) {
    const p = SM.parseSamples(v.samples), s = p.samples;
    eq(s.length, v.bytes, 'one value per 8 bits');
    eq(hex(SM.stopwatch(s, v.bytes)), v.out, 'stopwatch of ' + s.length + ' values');
    eq(SM.stopwatchLast(s.slice(0, -1), unhex(v.out)), s[s.length - 1], 'last value found');
    const wrong = s.slice(0, -1);
    wrong[3] ^= 1;
    eq(SM.stopwatchLast(wrong, unhex(v.out)), -1, 'a wrong value is not explained by another last one');
}
eq(SM.parseSamples('2632ada6 34CC').samples.join(','), '9778,44454,13516', 'values as they are on screen');
eq(!!SM.parseSamples('2632 ADA').error, true, 'three digits refused');
eq(!!SM.parseSamples('263G').error, true, 'not hexadecimal refused');
for (const v of V.triple) {
    const t = SM.triple(unhex(v.in));
    eq(hex(t.all) + hex(t.first) + hex(t.second), v.all + v.first + v.second, 'triple of ' + v.in);
    const w = SM.mnemonic(t.all).words.join(' ');
    eq(SM.mnemonic(t.first).words.concat(SM.mnemonic(t.second).words).join(' '), w, 'the two halves are the 24 words');
}
// The case of device test SEED-02
eq(SM.mnemonic(SM.triple(new Uint8Array(32)).second).words.join(' '), 'abandon '.repeat(10) + 'able gloom', 'SEED-02, words 13 to 24');

// ---- Shamir: the same shares as the firmware for the same coefficients, and
// every subset of k shares gives the secret back
function subsets(n, k) {
    const out = [], cur = [];
    (function rec(s) {
        if (cur.length === k) { out.push(cur.slice()); return; }
        for (let i = s; i <= n; i++) { cur.push(i); rec(i + 1); cur.pop(); }
    })(1);
    return out;
}
for (const v of V.shamir) {
    const shares = SM.sssSplit(unhex(v.secret), v.k, v.n, v.coeffs.map(unhex));
    eq(shares.map(hex).join(','), v.shares.join(','), 'Shamir ' + v.k + ' of ' + v.n + ' of ' + v.secret);
    for (const s of subsets(v.n, v.k)) {
        const r = SM.sssCombine(s.map(x => ({ x: x, y: unhex(v.shares[x - 1]) })));
        eq(hex(r), v.secret, 'merge of shares ' + s.join(','));
    }
}

// ---- SHA-512, encrypted seeds (KEF), the seed slots and the vault of a card written
// by the firmware's code
for (let n = 0; n < 300; n++) {
    const b = crypto.randomBytes(n);
    eq(hex(SM.sha512(b)), crypto.createHash('sha512').update(b).digest('hex'), 'sha512 of ' + n + ' bytes');
}
function kefOpen(text, key) {
    const e = SM.kefParse(text);
    if (e.error) return e.error;
    const job = SM.kefJob(e, key);
    while (!job.run(7777)) { /* in slices, as the page does */ }
    const p = SM.kefOpen(e, job.out);
    return p ? hex(p) : 'not decrypted';
}
for (const v of V.kef) {
    const e = SM.kefParse(v.text);
    eq([e.id, e.version, e.iterations, e.words].join(), [v.id, v.version, v.iterations, v.out.length * 3 / 8].join(), 'KEF, what is in clear');
    eq(kefOpen(v.text, v.key), v.out, 'KEF version ' + v.version);
    eq(kefOpen(' ' + v.text.slice(0, 20) + '\n' + v.text.slice(20).toLowerCase(), v.key), v.out, 'KEF, line ends and lower case');
    eq(kefOpen(v.text, v.key + ' '), 'not decrypted', 'KEF, a space more in the key');
    const last = v.text.slice(-1) === '0' ? '1' : '0';
    eq(kefOpen(v.text.slice(0, -1) + last, v.key), 'not decrypted', 'KEF, damaged');
    eq(!!SM.kefParse(v.text.slice(0, -3)).error, true, 'KEF, cut');
}
for (const t of ['', 'abandon about', '0', '000000000000000000000003', '\u00e9']) eq(!!SM.kefParse(t).error, true, 'not KEF: ' + t);

function makeCard(skip) {
    const img = new Uint8Array(2048 * 512);
    for (const s of V.card) if (!skip || !skip(s.sector)) img.set(unhex(s.data), s.sector * 512);
    return img;
}
const ABANDON = 'abandon '.repeat(11) + 'about';
const about = ABANDON.split(' ');
eq(crypto.createHash('sha512').update('x').digest('hex'), hex(SM.sha512(Buffer.from('x'))), 'sha512');
// The key against Node's own PBKDF2 and HMAC, a passphrase with accents included (NFKD)
function nodeVaultKey(words, pass) {
    const H = (k, d) => crypto.createHmac('sha512', k).update(d).digest();
    let I = H('Bitcoin seed', crypto.pbkdf2Sync(words, 'mnemonic' + pass.normalize('NFKD'), 2048, 64, 'sha512'));
    const n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
    let k = I.subarray(0, 32), c = I.subarray(32);
    for (const i of [83696968, 128169, 32, 8377]) {
        const b = Buffer.alloc(37);
        k.copy(b, 1); b.writeUInt32BE(i + 0x80000000, 33);
        I = H(c, b);
        k = Buffer.from(((BigInt('0x' + I.toString('hex', 0, 32)) + BigInt('0x' + k.toString('hex'))) % n).toString(16).padStart(64, '0'), 'hex');
        c = I.subarray(32);
    }
    return H('bip-entropy-from-k', k).subarray(0, 32).toString('hex');
}
for (const pass of ['', 'TREZOR', ' a  b ', 'contrase\u00f1a \u{1F511}', 'x'.repeat(200)]) eq(hex(SM.vaultKey(about, pass)), nodeVaultKey(ABANDON, pass), 'vault key, passphrase ' + pass);
for (let i = 0; i < 40; i++) {
    const w = SM.mnemonic(new Uint8Array(crypto.randomBytes(i & 1 ? 16 : 32))).words;
    eq(hex(SM.vaultKey(w, 'p' + i)), nodeVaultKey(w.join(' '), 'p' + i), 'vault key of a random seed');
}

const entriesOf = (img, pass) => SM.vaultEntries(img, SM.readCard(img), SM.vaultKey(about, pass));
const passes = [...new Set(V.vault.map(v => v.passphrase))];
function wanted(pass) {
    return V.vault.filter(v => v.passphrase === pass).map(v => [v.type, v.title, v.text].join('|')).sort().join('\n');
}
const listed = list => list.map(e => [e.type, e.title, e.error || e.text].join('|')).sort().join('\n');
{
    const img = makeCard(), c = SM.readCard(img);
    eq([c.marker, c.files, c.vault, c.whole].join(), 'true,false,ok,true', 'the card');
    eq(c.slots.map(s => s.slot).join(), V.slots.map(s => s.slot).sort((a, b) => a - b).join(), 'the slots found');
    for (const v of V.slots) {
        const s = c.slots.find(x => x.slot === v.slot);
        eq(s.share, v.share, 'share ID of slot ' + v.slot);
        eq(v.key ? kefOpen(s.kef, v.key) : hex(s.entropy), v.out, 'seed of slot ' + v.slot);
    }
    for (const p of passes) {
        const list = entriesOf(img, p);
        eq(listed(list), wanted(p), 'vault, passphrase "' + p + '"');
        eq(list.map(e => e.title.toUpperCase()).join('|'), list.map(e => e.title.toUpperCase()).sort().join('|'), 'by title');
    }
    eq(entriesOf(img, 'another').length, 0, 'another passphrase opens nothing');
    // Another file size, and what a damaged card gives
    const big = new Uint8Array(img.length + 5000); big.set(img);
    eq(listed(entriesOf(big, '')), wanted(''), 'an image of the whole card');
    eq(SM.readCard(img.subarray(0, 300000)).whole, false, 'a short image');
    eq(SM.readCard(new Uint8Array(0)).slots.length, 0, 'an empty file');
    const d = makeCard(); d[501 * 512 + 40] ^= 1;
    eq(SM.readCard(d).vault, 'copy', 'damaged header');
    eq(listed(entriesOf(d, '')), wanted(''), 'read by the copy of the header');
    d[500 * 512 + 40] ^= 1;
    eq(SM.readCard(d).vault, 'damaged', 'both headers damaged');
    eq(listed(entriesOf(d, '')), wanted(''), 'every record tried');
    // A record left by a deleted entry is not in the map: not listed
    const u = makeCard(), free = 2046, rec = V.card.find(s => s.sector === 503);
    u.set(unhex(rec.data), free * 512);
    eq(SM.readCard(u).records.includes(free), false, 'a record out of the map');
    // One bit changed anywhere in a record: it does not open; a record moved neither
    const n0 = entriesOf(img, '').length;
    const first = entriesOf(img, '')[0].sector;
    for (const at of [4, 7, 8, 19, 20, 300, 495, 496, 511]) {
        const x = makeCard(); x[first * 512 + at] ^= 0x10;
        eq(entriesOf(x, '').length, n0 - 1, 'a record with byte ' + at + ' changed');
    }
    const two = makeCard(sector => sector === V.card.filter(s => s.data.startsWith('56520122')).map(s => s.sector)[0]);
    eq(entriesOf(two, '').filter(e => e.error).length, 1, 'the second record of a descriptor missing');
    // The seed slot checks: one bit changed is not a seed (or another key byte)
    for (const v of V.slots.filter(s => !s.key)) for (const at of [0, 31, 64, 65, 67, 100, 511]) {
        const x = makeCard(); x[(v.slot - 1) * 512 + at] ^= 0x04;
        eq(SM.readCard(x).slots.some(s => s.slot === v.slot), false, 'slot ' + v.slot + ' with byte ' + at + ' changed');
    }
    const junk = new Uint8Array(crypto.randomBytes(2048 * 512));
    eq(SM.readCard(junk).slots.length + SM.readCard(junk).vault, '0none', 'random data');
}
for (const v of V.wallets) {
    eq(SM.descriptor(unhex(v.packed)).text, v.text, 'descriptor');
    const o = SM.descriptor(unhex(v.old)), body = o.text.split('#')[0];
    eq(o.noData, true, 'format 1');
    eq(SM.descChecksum(body), o.text.split('#')[1], 'its checksum');
    eq(body.replace(/[xt]pub\w+/g, ''), v.text.split('#')[0].replace(/[xt]pub\w+/g, ''), 'format 1, all but the xpubs');
    eq(SM.descriptor(unhex(v.packed).slice(0, -1)), null, 'a wallet cut');
}

// ---- optional: shares written down from the earlier page (a text file of
// "Origin mnemonic" and "Share ID: n" lines); every subset of k gives the origin
function checkShareFile(file) {
    const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).map(l => l.trim());
    let origin = null, k = 0, shares = [], runs = 0;
    const finish = () => {
        if (!origin || !shares.length) return;
        runs++;
        for (const s of subsets(shares.length, k)) {
            const r = SM.sssCombine(s.map(i => ({ x: shares[i - 1].x, y: shares[i - 1].y })));
            eq(SM.mnemonic(r).words.join(' '), origin, 'share file, merge of ' + s.join(','));
        }
        shares = [];
    };
    for (let i = 0; i < lines.length; i++) {
        let m;
        if (/^(origin|master) mnemonic/i.test(lines[i])) {
            finish();
            const words = lines[i + 1];
            origin = SM.mnemonic(SM.parseMnemonic(words, true).entropy).words.join(' ');
        } else if ((m = /^Split k=(\d+) n=(\d+)/.exec(lines[i]))) {
            finish();
            k = +m[1];
        } else if ((m = /^Share ID: (\d+)/.exec(lines[i]))) {
            let j = i + 1;
            while (!/^[a-z]+( [a-z]+){11,}$/.test(lines[j])) j++;
            const p = SM.parseMnemonic(lines[j], true);
            eq(!!p.error, false, 'share file, share ' + m[1] + ' is a valid mnemonic');
            shares.push({ x: +m[1], y: p.entropy });
        }
    }
    finish();
    console.log('share file: ' + runs + ' splits checked');
}
if (process.argv[3]) checkShareFile(process.argv[3]);

// ---- the SeedQR and Compact SeedQR fit the versions the device uses
for (const v of V.cards) {
    const e = unhex(v.in), small = e.length === 16;
    const std = SM.mnemonic(e).indexes.map(i => ('000' + i).slice(-4)).join('');
    const m1 = new QR.Model(small ? 2 : 3, small ? QR.Level.Q : QR.Level.M);
    m1.addData(std, 'auto'); m1.make();
    eq(m1.getModuleCount(), small ? 25 : 29, 'SeedQR size');
    const m2 = new QR.Model(small ? 1 : 2, QR.Level.L);
    m2.addData(Array.from(e, b => String.fromCharCode(b)).join(''), 'byte'); m2.make();
    eq(m2.getModuleCount(), small ? 21 : 25, 'Compact SeedQR size');
}

console.log(checks + ' checks, ' + fails + ' failed');
process.exit(fails ? 1 : 0);
