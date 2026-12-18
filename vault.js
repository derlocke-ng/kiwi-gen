// Kiwi Key Generator - encrypted vault: storage, state and the Vault tab.
// The vault lives in localStorage as an encrypted blob (see Kiwi.sealVault); it is only ever
// decrypted in memory while unlocked.

const Vault = (() => {
  const STORAGE_KEY = 'kiwi-gen-vault';
  let session = null; // { key, salt, iterations } while unlocked
  let items = [];
  let seen = null;    // the stored blob that `items` are from; another one there: another tab wrote it
  let unsaved = false; // `items` hold something the browser refused to store
  let turn = Promise.resolve();
  let renders = 0;
  const summaries = new Map(); // item id -> summary, computed lazily

  const LOCKED = 'The vault was locked meanwhile: nothing was changed.';
  const CHANGED = 'The vault in this browser was replaced, deleted or got another password in another tab. ' +
    'Nothing was saved. Export this one if you need it, then lock and unlock.';

  // localStorage can be unavailable (private windows, blocked storage); the vault then only lives in memory.
  const storage = {
    get() { try { return localStorage.getItem(STORAGE_KEY); } catch { return null; } },
    set(value) { try { localStorage.setItem(STORAGE_KEY, value); return true; } catch { return false; } },
    remove() { try { localStorage.removeItem(STORAGE_KEY); } catch { /* nothing stored */ } },
  };

  const exists = () => !!storage.get();
  const isUnlocked = () => !!session;

  // One writer at a time, in all tabs where the browser can (Web Locks), else in this one.
  function alone(work) {
    const run = () => (navigator.locks
      ? navigator.locks.request(STORAGE_KEY, work).catch(e => { if (e.name === 'SecurityError') return work(); throw e; })
      : work());
    const mine = turn.then(run, run);
    turn = mine.catch(() => {});
    return mine;
  }

  // The items as they are now: this tab's, or the newer ones another tab stored. null: those cannot be read with this key.
  async function current(mine) {
    const stored = storage.get();
    if (stored === seen) return { stored, list: items };
    const data = stored && !unsaved ? await Kiwi.rereadVault(mine, stored) : null;
    return data && { stored, list: data.items || [] };
  }

  // Every change of an open vault: `change` gets the newest items and returns the new ones. Nothing is stored and nothing
  // changes here when the vault was locked or another tab wrote meanwhile. `next`: the session to go on with (a new password).
  function commit(change, mine = session, next = mine) {
    return alone(async () => {
      if (!mine || session !== mine) throw new Error(LOCKED);
      const now = await current(mine);
      if (!now) throw new Error(CHANGED);
      const list = change(structuredClone(now.list));
      const sealed = await Kiwi.sealVault(next, { version: 1, items: list });
      if (session !== mine) throw new Error(LOCKED);
      if (storage.get() !== now.stored) throw new Error(CHANGED);
      take(next, list, storage.set(sealed) ? sealed : now.stored, sealed);
    });
  }

  function take(newSession, list, stored, sealed) {
    session = newSession;
    items = list;
    seen = stored;
    unsaved = stored !== sealed;
    summaries.clear();
    if (unsaved) showNotification('Could not save to browser storage. Export the vault to keep your changes.', 'error');
    render();
  }

  // A vault that takes the place of the one in this browser (`before`: what was stored when that was decided).
  async function replaceStored(newSession, list, before) {
    const sealed = await Kiwi.sealVault(newSession, { version: 1, items: list });
    await alone(async () => {
      if (storage.get() !== before) { render(); throw new Error('Another tab changed the vault in this browser meanwhile: nothing was replaced.'); }
      take(newSession, list, storage.set(sealed) ? sealed : before, sealed);
    });
  }

  // Another tab wrote: show its items here too.
  async function follow() {
    const mine = session;
    if (!mine) return render();
    const now = await current(mine);
    if (session !== mine) return;
    if (!now) return showNotification(CHANGED, 'error');
    items = now.list;
    seen = now.stored;
    summaries.clear();
    render();
  }

  function readPasswords(id1, id2) {
    const password = $(id1).value;
    if (password !== $(id2).value) throw new Error('The passwords do not match.');
    return password;
  }

  async function create() {
    if (exists()) { render(); throw new Error('There is a vault in this browser already: unlock it.'); }
    const fresh = await Kiwi.createVaultSession(readPasswords('vault-new-password', 'vault-new-password2'));
    await replaceStored(fresh, [], null);
    $('vault-new-password').value = $('vault-new-password2').value = '';
    showNotification('Vault created. New keys and certificates will be saved to it.', 'success');
  }

  async function unlock() {
    const stored = storage.get();
    if (!stored) throw new Error('No vault is stored in this browser.');
    const opened = await Kiwi.openVault(stored, $('vault-password').value);
    if (storage.get() !== stored) throw new Error('Another tab changed the vault meanwhile: unlock it again.');
    $('vault-password').value = '';
    take(opened.session, opened.data.items || [], stored, stored);
    showNotification(`Vault unlocked (${items.length} items)`, 'success');
  }

  // Opening a file while locked replaces the stored vault; use "Add" to merge into an unlocked one.
  async function openFile() {
    const file = $('vault-open-file').files[0];
    if (!file) throw new Error('Choose a vault file.');
    const before = storage.get();
    if (before && !confirm('Replace the vault stored in this browser with this file?')) return;
    const opened = await Kiwi.openVault(await file.text(), $('vault-open-password').value);
    await replaceStored(opened.session, opened.data.items || [], before);
    $('vault-open-password').value = '';
    $('vault-open-file').value = '';
    showNotification(`Vault opened (${items.length} items)`, 'success');
  }

  function lock() {
    session = null;
    items = [];
    seen = null;
    unsaved = false;
    summaries.clear();
    $('vault-list').replaceChildren(); // opened items show private keys: not left in the page
    render();
    showNotification('Vault locked', 'info');
  }

  function forget() {
    if (!confirm('Delete the vault stored in this browser? This cannot be undone. Export it first if you want to keep it.')) return;
    storage.remove();
    lock();
  }

  // Only reads: the newest items, or this tab's own when those in the browser cannot be read with this password.
  async function exportFile() {
    const mine = session;
    if (!mine) throw new Error(LOCKED);
    const now = await current(mine);
    const sealed = await Kiwi.sealVault(mine, { version: 1, items: now ? now.list : items });
    if (session !== mine) throw new Error(LOCKED);
    if (!now) showNotification('Exported what this tab has. The vault in this browser is another one now.', 'info');
    downloadFile(`kiwi-vault-${new Date().toISOString().slice(0, 10)}.kiwi.json`, sealed);
  }

  async function changePassword() {
    const mine = session;
    const fresh = await Kiwi.createVaultSession(readPasswords('vault-change-password', 'vault-change-password2'));
    await commit(list => list, mine, fresh);
    $('vault-change-password').value = $('vault-change-password2').value = '';
    showNotification('Master password changed. Exported copies keep their old password.', 'success');
  }

  // The number of items that were new to the vault.
  async function add(newItems, mine) {
    let count = 0;
    await commit(list => {
      const known = new Set(list.map(i => i.id));
      const fresh = newItems.filter(i => !known.has(i.id));
      count = fresh.length;
      return [...list, ...fresh];
    }, mine);
    return count;
  }

  async function importExisting() {
    const mine = session;
    const text = $('vault-import-text').value;
    const file = $('vault-import-file').files[0];
    const passphrase = $('vault-import-passphrase').value;
    let input = text;
    if (!text.trim()) {
      if (!file) throw new Error('Paste something or choose a file.');
      input = new Uint8Array(await file.arrayBuffer());
      const asText = new TextDecoder().decode(input);
      if (Kiwi.isVaultFile(asText)) {
        const other = await Kiwi.openVault(asText, passphrase);
        const count = await add(other.data.items || [], mine);
        clearImportForm();
        showNotification(`Merged ${count} new items from the vault file`, 'success');
        return;
      }
    }
    const found = await Kiwi.importItems(input, passphrase);
    await add(found, mine);
    clearImportForm();
    showNotification(`Added ${found.length} item${found.length === 1 ? '' : 's'} to the vault`, 'success');
  }

  function clearImportForm() {
    $('vault-import-text').value = $('vault-import-passphrase').value = $('vault-import-file').value = '';
  }

  // Called by the generator tabs. Returns true when the item went into the vault.
  async function store(makeItem) {
    const mine = session;
    if (!mine) return false;
    const item = await makeItem();
    if (session !== mine) return false; // locked meanwhile: the caller says that it is not saved
    await add([item], mine);
    return true;
  }

  const savedNote = saved => saved ? ' and saved to the vault' : exists() ? ' (vault locked, not saved)' : '';

  async function summary(item) {
    if (!summaries.has(item.id)) {
      summaries.set(item.id, await Kiwi.summarizeItem(item).catch(e => ({ label: 'Unreadable item', description: e.message })));
    }
    return summaries.get(item.id);
  }

  // ---------------------------------------------------------------- rendering

  const KIND_ORDER = { 'Root CA': 0, 'Intermediate CA': 1, 'SSH CA': 2 };

  async function render() {
    const unlocked = isUnlocked();
    const mine = ++renders;
    $('vault-locked').hidden = unlocked;
    $('vault-unlocked').hidden = !unlocked;
    $('vault-create').hidden = exists();
    $('vault-unlock').hidden = !exists();
    $('vaultForget').hidden = !exists();
    $('vault-open-title').textContent = exists() ? 'Or open a different vault file (replaces this one)' : 'Or open a vault file';

    const rows = unlocked ? await Promise.all(items.map(async item => ({ item, s: await summary(item) }))) : [];
    if (mine !== renders) return; // locked or changed while this was worked out: a newer one draws
    rows.sort((a, b) => (KIND_ORDER[a.s.label] ?? 9) - (KIND_ORDER[b.s.label] ?? 9) || a.item.name.localeCompare(b.item.name));
    renderPickers(rows);
    if (!unlocked) return;

    const expiring = rows.filter(r => r.s.expires && r.s.expires - Date.now() < 30 * 86400000).length;
    $('vault-status').textContent = `${items.length} item${items.length === 1 ? '' : 's'}` +
      (expiring ? ` · ${expiring} expired or expiring within 30 days` : '') +
      (storage.get() && !unsaved ? ' · saved in this browser' : ' · not saved in this browser, export to keep it');

    const query = $('vault-search').value.trim().toLowerCase();
    const list = $('vault-list');
    const open = new Set([...list.querySelectorAll('.vault-item.open')].map(n => n.dataset.id));
    const shown = rows.filter(({ item, s }) =>
      !query || [item.name, item.notes, s.label, s.description].join(' ').toLowerCase().includes(query));
    list.replaceChildren(...shown.map(({ item, s }) => renderItem(item, s, open.has(item.id))));
    if (!shown.length) {
      list.append(el('p', 'output-placeholder', items.length ? 'Nothing matches.' : 'The vault is empty. Create keys or certificates in the other tabs, or add existing ones above.'));
    }
  }

  function expiryBadge(expires) {
    if (!expires) return null;
    const days = Math.floor((expires - Date.now()) / 86400000);
    if (days < 0) return el('span', 'badge badge-bad', 'Expired');
    if (days < 30) return el('span', 'badge badge-warn', `Expires in ${days} day${days === 1 ? '' : 's'}`);
    return el('span', 'badge', `Until ${expires.toLocaleDateString()}`);
  }

  function renderItem(item, s, isOpen) {
    const node = el('div', 'vault-item' + (isOpen ? ' open' : ''));
    node.dataset.id = item.id;

    const head = el('div', 'vault-item-head');
    const main = el('div', 'vault-item-main');
    const title = el('div', 'vault-item-title');
    title.append(el('strong', null, item.name), el('span', 'badge', s.label));
    if (s.hasPrivateKey) title.append(el('span', 'badge', 'private key'));
    const badge = expiryBadge(s.expires);
    if (badge) title.append(badge);
    main.append(title, el('div', 'vault-item-desc', s.description || ''));

    const actions = el('div', 'file-actions');
    const toggle = button(isOpen ? 'Close' : 'Open', 'btn-copy');
    const remove = button('Delete', 'btn-download btn-danger');
    actions.append(toggle, remove);
    head.append(main, actions);

    const details = el('div', 'vault-item-details');
    details.hidden = !isOpen;
    node.append(head, details);

    toggle.addEventListener('click', () => {
      const opening = details.hidden;
      details.hidden = !opening;
      node.classList.toggle('open', opening);
      toggle.textContent = opening ? 'Close' : 'Open';
      if (opening && !details.childElementCount) busy(toggle, () => renderDetails(item, s, details)).then(() => { toggle.textContent = 'Close'; });
    });
    remove.addEventListener('click', () => busy(remove, async () => {
      if (!confirm(`Delete "${item.name}" from the vault?${s.hasPrivateKey ? ' Its private key will be gone unless you exported it.' : ''}`)) return;
      await commit(list => list.filter(i => i.id !== item.id));
      showNotification(`Deleted "${item.name}"`, 'info');
    }));
    if (isOpen) busy(toggle, () => renderDetails(item, s, details)).then(() => { toggle.textContent = 'Close'; });
    return node;
  }

  async function renderDetails(item, s, container) {
    const form = el('div', 'form-container');

    const nameGroup = el('div', 'form-group');
    const nameInput = el('input');
    nameInput.value = item.name;
    nameGroup.append(el('label', null, 'Name'), nameInput);

    const notesGroup = el('div', 'form-group');
    const notes = el('textarea');
    notes.rows = 2;
    notes.value = item.notes || '';
    notes.placeholder = 'Where it is deployed, who owns it, …';
    notesGroup.append(el('label', null, 'Notes'), notes);

    const buttons = el('div', 'file-actions');
    const save = button('Save changes', 'btn-secondary');
    save.addEventListener('click', () => busy(save, async () => {
      const name = nameInput.value.trim();
      if (!name) throw new Error('The name cannot be empty.');
      await commit(list => {
        const target = list.find(i => i.id === item.id);
        if (!target) throw new Error(`"${item.name}" was deleted in another tab.`);
        Object.assign(target, { name, notes: notes.value });
        return list;
      });
      showNotification('Saved', 'success');
    }));
    buttons.append(save);
    if (s.isCA && s.hasPrivateKey) {
      const use = button(item.kind === 'x509' ? 'Use as TLS CA' : 'Use as SSH CA', 'btn-secondary');
      use.addEventListener('click', () => busy(use, () => useAsCA(item)));
      buttons.append(use);
    }

    const passGroup = el('div', 'form-group');
    const pass = el('input');
    pass.type = 'password';
    pass.autocomplete = 'new-password';
    pass.placeholder = 'Leave empty for unencrypted downloads';
    passGroup.append(el('label', null, item.kind === 'x509' && s.hasPrivateKey
      ? 'Passphrase for downloaded keys (also adds a .p12 bundle)' : 'Passphrase for downloaded keys'), pass);

    const output = el('div');
    const showFiles = async () => {
      const d = await Kiwi.itemDetails(item, pass.value);
      output.replaceChildren(renderOutput(s.label, s.description.split(' · ')[0], d.rows, d.files));
    };
    pass.addEventListener('change', () => busy(save, showFiles));

    form.append(nameGroup, notesGroup, buttons);
    if (item.kind !== 'ssh-cert' && s.hasPrivateKey) form.append(passGroup);
    container.replaceChildren(form, output);
    await showFiles();
  }

  async function useAsCA(item) {
    const value = await Kiwi.caFromItem(item);
    if (item.kind === 'x509') {
      setCA(value);
      showCA('CA from the Vault', 'Stored in the vault', null);
      switchMode('ssl-mode');
    } else {
      setSshCA(value, value);
      showSshCA('SSH CA from the Vault', value, 'Stored in the vault', null);
      switchMode('sshcert-mode');
    }
    showNotification(`Using "${item.name}" as CA`, 'success');
  }

  // Dropdowns in the generator tabs that pick CAs and public keys from the vault.
  function renderPickers(rows) {
    const fill = (select, label, entries) => {
      select.replaceChildren(el('option', null, label), ...entries.map(({ item, s }) => {
        const option = el('option', null, `${item.name} (${s.label})`);
        option.value = item.id;
        return option;
      }));
      (select.classList.contains('vault-picker') ? select : select.parentElement).hidden = !entries.length;
    };
    const tlsCAs = rows.filter(r => r.item.kind === 'x509' && r.s.isCA && r.s.hasPrivateKey);
    const keys = rows.filter(r => r.item.kind === 'key');
    fill($('ca-vault'), 'Choose a CA…', tlsCAs);
    fill($('sshca-vault'), 'Choose a key…', keys.filter(r => r.s.hasPrivateKey));
    fill($('sshcert-vault-key'), 'Pick a public key from the vault…', keys);
  }

  function pickedItem(select) {
    const item = items.find(i => i.id === select.value);
    select.selectedIndex = 0;
    return item;
  }

  function button(text, className) {
    const b = el('button', className, text);
    b.type = 'button';
    return b;
  }

  document.addEventListener('DOMContentLoaded', () => {
    const actions = {
      vaultCreate: create, vaultUnlock: unlock, vaultOpenFile: openFile, vaultForget: forget,
      vaultExport: exportFile, vaultLock: lock, vaultImport: importExisting, vaultChangePassword: changePassword,
    };
    for (const [id, action] of Object.entries(actions)) $(id).addEventListener('click', e => busy(e.target, action));
    $('vault-password').addEventListener('keydown', e => { if (e.key === 'Enter') $('vaultUnlock').click(); });
    $('vault-search').addEventListener('input', () => render());
    $('ca-vault').addEventListener('change', e => { const item = pickedItem(e.target); if (item) busy($('createCA'), () => useAsCA(item)); });
    $('sshca-vault').addEventListener('change', e => { const item = pickedItem(e.target); if (item) busy($('createSshCA'), () => useAsCA(item)); });
    $('sshcert-vault-key').addEventListener('change', e => {
      const item = pickedItem(e.target);
      if (item) $('sshcert-pubkey').value = item.publicKey.trim();
    });
    window.addEventListener('storage', e => { if (e.key === STORAGE_KEY || e.key === null) follow(); });
    if (exists()) switchMode('vault-mode');
    render();
  });

  return { store, savedNote, isUnlocked };
})();
