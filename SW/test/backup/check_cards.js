// Requirements (SRS): SR-BAK-011, SR-VLT-009
// Opens with the backup tool page the seed cards that the whole firmware wrote in
// the simulator (../sim/build_sim.bat leaves them in ../sim/out/), the same ones
// and with the same expected content as check_vault.py and check_kef.py, plus the
// descriptors as the files they were imported from.
//
//   node check_cards.js [index.html]
//
// Without the images (the simulator battery not run on this computer) it says so
// and checks nothing.
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const html = fs.readFileSync(process.argv[2] || path.join(__dirname, '../../../../HTMLbackup/index.html'), 'utf8');
const ctx = {};
vm.createContext(ctx);
vm.runInContext(/<script id="seedmate-core">([\s\S]*?)<\/script>/.exec(html)[1] + '\nthis.SM = SM;', ctx);
const SM = ctx.SM, dir = path.join(__dirname, '../sim/out');
const words = ('abandon '.repeat(11) + 'about').split(' ');
const key = SM.vaultKey(words, '');
const zero12 = '0'.repeat(32), zero24 = '0'.repeat(64);

// Image, the state of the vault, its entries (title, or title=text), slots checked:
// slot: [entropy, share ID, key]
const CARDS = [
    ['sd_card.img', 'ok', ['ab'], {}],
    ['sd_card_entries.img', 'ok', ['ab', 'b', 'c', 'd=PASSWORD: acid'], {}],
    ['sd_card_edited.img', 'ok', ['ab', 'c', 'd'], {}],
    ['sd_card_desc.img', 'ok', ['ab', 'MULTISIG 2 OF 3 8450'], {}],
    ['sd_card_ms7.img', 'ok', ['ab', 'MULTISIG 4 OF 7 99C2'], {}],
    ['sd_card_ms7_del.img', 'ok', ['ab'], {}],
    ['sd_card_sdsc.img', 'ok', ['ab'], {}],
    ['sd_card_kef.img', 'ok', ['ab'], { 3: [zero12, 0, 'a'] }],
    ['sd_card_24.img', 'ok', null, { 6: [zero24, 0, 'a'] }],
    ['sd_card_map.img', 'damaged', ['ab'], {}],
    ['sd_card_wiped.img', 'none', [], {}],
    ['fat_card.img', 'none', [], {}],
];
let fails = 0, checks = 0, missing = 0;
function eq(got, want, what) {
    checks++;
    if (got !== want) { fails++; console.log('FAIL ' + what + '\n  got  ' + got + '\n  want ' + want); }
}
for (const [name, state, titles, slots] of CARDS) {
    const file = path.join(dir, name);
    if (!fs.existsSync(file)) { missing++; continue; }
    const img = new Uint8Array(fs.readFileSync(file)).subarray(0, 2048 * 512), card = SM.readCard(img);
    const list = SM.vaultEntries(img, card, key);
    eq(card.vault, state, name + ', vault');
    eq(list.filter(e => e.error).length, 0, name + ', damaged entries');
    if (titles) {
        eq(list.map(e => e.title).sort().join(), titles.map(t => t.split('=')[0]).sort().join(), name + ', entries');
        for (const t of titles.filter(x => x.includes('='))) {
            eq(list.find(e => e.title === t.split('=')[0]).text, t.slice(t.indexOf('=') + 1), name + ', text of ' + t);
        }
    }
    for (const [n, [entropy, share, k]] of Object.entries(slots)) {
        const s = card.slots.find(x => x.slot === +n);
        eq(!!s && !!s.kef && s.share === share, true, name + ', slot ' + n);
        if (!s || !s.kef) continue;
        const e = SM.kefParse(s.kef), job = SM.kefJob(e, k);
        job.run(1e9);
        eq(SM.toHex(SM.kefOpen(e, job.out) || []), entropy, name + ', seed of slot ' + n);
    }
}
// The 4 of 7 wallet in two records is the line of the file it was imported from
if (fs.existsSync(path.join(dir, 'sd_card_ms7.img')) && fs.existsSync(path.join(__dirname, 'out/MS7.TXT'))) {
    const img = new Uint8Array(fs.readFileSync(path.join(dir, 'sd_card_ms7.img')));
    const e = SM.vaultEntries(img, SM.readCard(img), key).find(x => x.id === 16);
    eq(e.text.split('#')[0], fs.readFileSync(path.join(__dirname, 'out/MS7.TXT'), 'utf8').trim(), 'the 4 of 7 descriptor');
}
console.log(checks + ' checks, ' + fails + ' failed (cards written by the firmware in the simulator' +
            (missing ? '; ' + missing + ' images missing: run ../sim/build_sim.bat first' : '') + ')');
process.exit(fails ? 1 : 0);
