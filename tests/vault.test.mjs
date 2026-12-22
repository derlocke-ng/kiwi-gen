// The vault tab with the real crypto, in two "tabs" that share one localStorage. Run: node --test tests/vault.test.mjs
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { webcrypto } from 'node:crypto';

const KEY = 'kiwi-gen-vault';
const source = name => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8');
// 600,000 rounds protect a real vault; here they only cost time
const crypto_js = source('kiwi-crypto.js').replace('PBKDF2_ITERATIONS = 600000', 'PBKDF2_ITERATIONS = 1000');

class Node {
  constructor() { this.children = []; this.dataset = {}; this.value = ''; this.textContent = ''; this.files = []; this.on = {}; this.className = ''; }
  get classList() { return { toggle() {}, add() {}, contains: c => this.className.split(' ').includes(c) }; }
  get childElementCount() { return this.children.length; }
  get parentElement() { return this.parent ??= new Node(); }
  append(...n) { this.children.push(...n); }
  replaceChildren(...n) { this.children = n; }
  querySelectorAll() { return []; }
  remove() {}
  addEventListener(type, f) { (this.on[type] ??= []).push(f); }
}

function browser() {
  const data = new Map(), tabs = [];
  let chain = Promise.resolve();
  const locks = { request: (_name, work) => { const mine = chain.then(work); chain = mine.catch(() => {}); return mine; } };
  const open = async () => {
    const ids = {}, win = new Node(), doc = new Node(), tab = { notes: [], downloads: [], full: false };
    const $ = id => ids[id] ??= new Node();
    Object.assign(doc, { createElement: () => new Node(), getElementById: $, body: new Node(), querySelector: () => null });
    const localStorage = {
      getItem: k => data.get(k) ?? null,
      setItem(k, v) { if (tab.full) throw new Error('quota'); data.set(k, v); for (const t of tabs) if (t !== tab) t.fire('storage', { key: k }); },
      removeItem(k) { data.delete(k); for (const t of tabs) if (t !== tab) t.fire('storage', { key: k }); },
    };
    const context = vm.createContext({
      document: doc, window: win, localStorage, navigator: { locks }, crypto: webcrypto, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
      structuredClone, console, btoa, atob, setTimeout, Blob, URL, confirm: () => true, switchMode() {}, $,
      showNotification: (m, type) => tab.notes.push([type, m]), downloadFile: (_n, c) => tab.downloads.push(c),
      el: (_t, c, x) => Object.assign(new Node(), { className: c || '', textContent: x ?? '' }),
      busy: async (_b, f) => { try { await f(); } catch (e) { tab.notes.push(['error', e.message]); } },
    });
    win.crypto = webcrypto;
    vm.runInContext(`${crypto_js}\n;globalThis.Kiwi = Kiwi;`, context);
    vm.runInContext(`${source('vault.js')}\n;globalThis.Vault = Vault;`, context);
    tab.fire = (type, e) => { for (const f of win.on[type] || []) f(e); };
    for (const f of doc.on.DOMContentLoaded) f();
    Object.assign(tab, {
      $, Kiwi: context.Kiwi, Vault: context.Vault,
      click: async id => { for (const f of $(id).on.click) await f({ target: $(id) }); await new Promise(r => setTimeout(r, 20)); },
      create: async p => { $('vault-new-password').value = $('vault-new-password2').value = p; await tab.click('vaultCreate'); },
      unlock: async p => { $('vault-password').value = p; await tab.click('vaultUnlock'); },
      change: p => { $('vault-change-password').value = $('vault-change-password2').value = p; return tab.click('vaultChangePassword'); },
      add: name => tab.Vault.store(async () => ({ id: name, kind: 'note', name, notes: '' })),
      errors: () => tab.notes.filter(n => n[0] === 'error').map(n => n[1]),
    });
    tabs.push(tab);
    return tab;
  };
  const names = async (text, password) => (await (await open()).Kiwi.openVault(text, password)).data.items.map(i => i.name).sort().join(' ');
  return { data, open, stored: p => names(data.get(KEY), p), names };
}

test('locking while the password changes keeps the vault and its password', async () => {
  const b = browser(), a = await b.open();
  await a.create('old password'); await a.add('one'); await a.add('two');
  const before = b.data.get(KEY);
  const changing = a.change('new password');
  await a.click('vaultLock');
  await changing;
  assert.equal(b.data.get(KEY), before);
  assert.equal(a.Vault.isUnlocked(), false);
  assert.equal(await b.stored('old password'), 'one two');
});

test('a changed password keeps every item', async () => {
  const b = browser(), a = await b.open();
  await a.create('old password'); await a.add('one');
  await a.change('new password');
  assert.equal(await b.stored('new password'), 'one');
  await assert.rejects(b.stored('old password'));
  await a.add('two');
  assert.equal(await b.stored('new password'), 'one two');
});

test('an export writes nothing and holds what the other tab added', async () => {
  const b = browser(), a = await b.open(), c = await b.open();
  await a.create('old password'); await c.unlock('old password');
  await a.add('new key');
  const before = b.data.get(KEY);
  await c.click('vaultExport');
  assert.equal(b.data.get(KEY), before);
  assert.equal(await b.names(c.downloads[0], 'old password'), 'new key');
});

test('two tabs that add at the same time keep both', async () => {
  const b = browser(), a = await b.open(), c = await b.open();
  await a.create('old password'); await c.unlock('old password');
  await Promise.all([a.add('a1'), c.add('c1'), a.add('a2'), c.add('c2')]);
  assert.equal(await b.stored('old password'), 'a1 a2 c1 c2');
});

test('a tab with the old password says so, writes nothing and still exports its own', async () => {
  const b = browser(), a = await b.open(), c = await b.open();
  await a.create('old password'); await a.add('one'); await c.unlock('old password');
  await a.change('new password');
  const before = b.data.get(KEY);
  await assert.rejects(c.add('late'), /another tab/);
  assert.equal(b.data.get(KEY), before);
  await c.click('vaultExport');
  assert.equal(await b.names(c.downloads[0], 'old password'), 'one');
});

test('creating a vault never replaces one that another tab made', async () => {
  const b = browser(), a = await b.open(), c = await b.open();
  // c is still working out its key when a's vault is stored
  const derive = c.Kiwi.createVaultSession;
  let go;
  const held = new Promise(r => { go = r; });
  c.Kiwi.createVaultSession = async p => { await held; return derive(p); };
  const late = c.create('second password');
  await a.create('first password'); await a.add('one');
  go(); await late;
  await c.create('second password');
  assert.equal(await b.stored('first password'), 'one');
  assert.equal(c.errors().length, 2);
});

test('a key made while the vault is locked is reported as not saved', async () => {
  const b = browser(), a = await b.open();
  await a.create('old password');
  const saved = a.Vault.store(async () => { await a.click('vaultLock'); return { id: 'x', kind: 'note', name: 'x' }; });
  assert.equal(await saved, false);
  assert.equal(await b.stored('old password'), '');
});

test('a full browser storage keeps the items here until they are exported', async () => {
  const b = browser(), a = await b.open();
  await a.create('old password'); await a.add('one');
  a.full = true;
  await a.add('two');
  assert.match(a.errors().at(-1), /Could not save/);
  assert.match(a.$('vault-status').textContent, /^2 items.*not saved/);
  await a.click('vaultExport');
  assert.equal(await b.names(a.downloads[0], 'old password'), 'one two');
  assert.equal(await b.stored('old password'), 'one');
});

test('a locked vault leaves nothing of it in the page', async () => {
  const b = browser(), a = await b.open();
  await a.create('old password'); await a.add('one');
  assert.ok(a.$('vault-list').children.length);
  await a.click('vaultLock');
  assert.equal(a.$('vault-list').children.length, 0);
});
