import { api, Backup, EditItem, errText, ItemDetail, ItemSummary, Kind, Row, Status, SyncProgress, VaultView } from './ipc';
import { clear, h, icon, iconButton, Icons, toast } from './dom';
import { confirmDialog, generatorDialog, promptDialog, repromptDialog, settingsDialog } from './dialogs';
import { renderEditor } from './editor';

type Filter =
  | { t: 'all' }
  | { t: 'favorites' }
  | { t: 'trash' }
  | { t: 'kind'; kind: number }
  | { t: 'folder'; id: string | null }
  | { t: 'org'; id: string };

const KIND_INFO: Record<number, { label: string; plural: string; icon: string }> = {
  [Kind.Login]: { label: 'Login', plural: 'Logins', icon: Icons.globe },
  [Kind.Card]: { label: 'Card', plural: 'Cards', icon: Icons.card },
  [Kind.Identity]: { label: 'Identity', plural: 'Identities', icon: Icons.user },
  [Kind.Note]: { label: 'Secure note', plural: 'Secure notes', icon: Icons.note },
  [Kind.SshKey]: { label: 'SSH key', plural: 'SSH keys', icon: Icons.terminal },
};

const ROW_H = 54;

function hue(s: string) {
  let x = 0;
  for (let i = 0; i < s.length; i++) x = (x * 31 + s.charCodeAt(i)) >>> 0;
  return x % 360;
}

function avatar(item: { name: string; kind: number }) {
  if (item.kind !== Kind.Login) return h('div', { class: 'avatar kind' }, icon(KIND_INFO[item.kind]?.icon ?? Icons.note));
  const a = h('div', { class: 'avatar' }, (item.name.trim()[0] ?? '?').toUpperCase());
  a.style.setProperty('--h', String(hue(item.name)));
  return a;
}

function formatDate(iso?: string | null) {
  if (!iso) return '';
  const d = new Date(iso);
  return isNaN(+d) ? '' : d.toLocaleString();
}

/** The last backup in words. */
export function describeBackup(b: Backup): string {
  if (b.error) return `Not backed up. ${b.error}`;
  const time = new Date(b.at * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const skipped = b.skipped ? `, except ${b.skipped.toLocaleString()} item${b.skipped === 1 ? '' : 's'}` : '';
  return `Backed up at ${time}${skipped}`;
}

const seconds = (ms: number) => `${(ms / 1000).toLocaleString(undefined, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} s`;

/** How long each server's download and upload took, a line each. */
export function describeTransfers(b: Backup): string[] {
  return b.servers.map((t) => {
    const down = t.unchanged ? 'unchanged' : t.downloadMs == null ? 'download failed' : `download ${seconds(t.downloadMs)}`;
    const up = t.uploadMs || t.uploaded ? `upload ${seconds(t.uploadMs)} (${t.uploaded.toLocaleString()})` : 'nothing to upload';
    return `${t.host}: ${down}, ${up}`;
  });
}

const size = (bytes: number) => (bytes < 1024 * 1024 ? `${Math.round(bytes / 1024)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`);

/** A sync step in words; `fraction` is left out when the amount of work is unknown. */
function describeSync(p: Exclude<SyncProgress, { stage: 'partial' }>): { label: string; detail: string; fraction?: number } {
  switch (p.stage) {
    case 'requesting':
      return { label: 'Contacting server…', detail: '' };
    case 'unchanged':
      return { label: 'Up to date', detail: '' };
    case 'downloading':
      return {
        label: 'Downloading vault…',
        detail: p.total ? `${size(p.received)} of ${size(p.total)}` : size(p.received),
        fraction: p.total ? p.received / p.total : undefined,
      };
    case 'decrypting':
      return {
        label: 'Decrypting items…',
        detail: `${p.done.toLocaleString()} of ${p.total.toLocaleString()}`,
        fraction: p.total ? p.done / p.total : 1,
      };
    case 'mirroring':
      return {
        label: 'Backing up…',
        detail: `${p.done.toLocaleString()} of ${p.total.toLocaleString()}`,
        fraction: p.total ? p.done / p.total : 1,
      };
  }
}

export function renderVault(root: HTMLElement, status: Status, reroute: () => void): () => void {
  let view: VaultView = { items: [], folders: [], organizations: [], lastSync: 0, warnings: [] };
  let filter: Filter = { t: 'all' };
  let query = '';
  let filtered: ItemSummary[] = [];
  let selected: string | null = null;
  let detailTimer = 0;
  let syncing = false;
  // Set once this screen is gone, so a sync still running then stays quiet
  let closed = false;
  let progress: Exclude<SyncProgress, { stage: 'partial' }> | null = null;
  let syncError = '';

  // ---------- layout ----------
  const sidebar = h('nav', { class: 'sidebar', 'aria-label': 'Filters' });
  const search = h('input', { type: 'search', class: 'search', placeholder: 'Search vault', 'aria-label': 'Search vault', spellcheck: 'false' });
  const syncBtn = iconButton(Icons.refresh, 'Sync now', () => doSync());
  const listHead = h(
    'div',
    { class: 'list-head' },
    h('div', { class: 'search-wrap' }, icon(Icons.search, 'icon search-icon'), search),
    iconButton(Icons.plus, 'New item', () => newItem(), 'accent'),
  );
  const spacer = h('div', { class: 'list-spacer' });
  const scroller = h('div', { class: 'list-scroll', role: 'listbox', 'aria-label': 'Items', tabindex: '0' }, spacer);
  const listInfo = h('div', { class: 'list-info muted small' });
  // Takes the place of the list until the first sync has brought the items.
  const syncLabel = h('div', { role: 'status' });
  const syncBar = h('progress', { class: 'sync-bar', 'aria-label': 'Sync progress' });
  const syncDetail = h('div', { class: 'muted small' });
  const syncPanel = h('div', { class: 'list-empty sync-panel' }, syncLabel, syncBar, syncDetail);
  // Stays until the next backup, unlike a toast
  const backupInfo = h('div', { class: 'backup-info small', role: 'status' });
  const transferInfo = h('div', { class: 'transfers small muted' });
  const listFoot = h('div', { class: 'list-foot' }, h('div', { class: 'list-status' }, listInfo, backupInfo, transferInfo), syncBtn);
  const list = h('section', { class: 'list' }, listHead, scroller, listFoot);
  const detail = h('section', { class: 'detail' });
  clear(root, h('div', { class: 'app' }, sidebar, list, detail));

  // ---------- data ----------
  const matches = (i: ItemSummary): boolean => {
    switch (filter.t) {
      case 'trash':
        if (!i.deleted) return false;
        break;
      case 'favorites':
        if (i.deleted || !i.favorite) return false;
        break;
      case 'kind':
        if (i.deleted || i.kind !== filter.kind) return false;
        break;
      case 'folder':
        if (i.deleted || (i.folderId ?? null) !== filter.id) return false;
        break;
      case 'org':
        if (i.deleted || i.organizationId !== filter.id) return false;
        break;
      default:
        if (i.deleted) return false;
    }
    if (!query) return true;
    const hay = `${i.name}\n${i.subtitle}\n${i.uris.join('\n')}`.toLowerCase();
    return query.split(/\s+/).every((t) => hay.includes(t));
  };

  const renderInfo = () => {
    if (progress) {
      const p = describeSync(progress);
      listInfo.textContent = p.detail ? `${p.label} ${p.detail}` : p.label;
    } else {
      listInfo.textContent = `${filtered.length} item${filtered.length === 1 ? '' : 's'}`;
    }
    // While a sync runs, its progress says more than the last result
    const text = !progress && view.backup ? describeBackup(view.backup) : '';
    if (backupInfo.textContent !== text) backupInfo.textContent = text;
    backupInfo.title = text;
    backupInfo.classList.toggle('error', !!view.backup?.error);
    const times = !progress && view.backup ? describeTransfers(view.backup) : [];
    transferInfo.replaceChildren(...times.map((t) => h('div', null, t)));
  };

  const renderProgress = () => {
    renderInfo();
    if (!progress) return;
    const p = describeSync(progress);
    // Only touch the live region when the step changes, not on every count
    if (syncLabel.textContent !== p.label) syncLabel.textContent = p.label;
    syncDetail.textContent = p.detail;
    if (p.fraction === undefined) syncBar.removeAttribute('value');
    else syncBar.value = p.fraction;
  };

  const refilter = () => {
    filtered = view.items.filter(matches);
    renderInfo();
    renderRows();
  };

  const setView = (v: VaultView) => {
    view = v;
    if (v.warnings.length) toast(v.warnings.join(' · '), 'error');
    renderSidebar();
    refilter();
    if (selected && !view.items.some((i) => i.id === selected)) showEmpty();
  };

  // ---------- sidebar ----------
  const navItem = (label: string, ico: string, f: Filter, count?: number) => {
    const active = JSON.stringify(f) === JSON.stringify(filter);
    return h(
      'button',
      {
        type: 'button',
        class: `nav-item${active ? ' active' : ''}`,
        'aria-current': active ? 'true' : undefined,
        onclick: () => {
          filter = f;
          renderSidebar();
          refilter();
          scroller.scrollTop = 0;
        },
      },
      icon(ico),
      h('span', { class: 'nav-label' }, label),
      count !== undefined && h('span', { class: 'count' }, count),
    );
  };

  const renderSidebar = () => {
    const live = view.items.filter((i) => !i.deleted);
    const byKind = (k: number) => live.filter((i) => i.kind === k).length;
    const kinds = Object.entries(KIND_INFO)
      .map(([k, info]) => ({ k: Number(k), info, n: byKind(Number(k)) }))
      .filter((x) => x.n > 0 || x.k === Kind.Login || x.k === Kind.Note);
    clear(
      sidebar,
      h('div', { class: 'side-brand' }, icon(Icons.shield), 'Litewarden'),
      h(
        'div',
        { class: 'nav-group' },
        navItem('All items', Icons.grid, { t: 'all' }, live.length),
        navItem('Favorites', Icons.star, { t: 'favorites' }, live.filter((i) => i.favorite).length),
      ),
      h('div', { class: 'nav-title' }, 'Types'),
      h('div', { class: 'nav-group' }, kinds.map((x) => navItem(x.info.plural, x.info.icon, { t: 'kind', kind: x.k }, x.n))),
      view.folders.length > 0 && h('div', { class: 'nav-title' }, 'Folders'),
      view.folders.length > 0 &&
        h(
          'div',
          { class: 'nav-group' },
          view.folders.map((f) => navItem(f.name, Icons.folder, { t: 'folder', id: f.id })),
          navItem('No folder', Icons.folder, { t: 'folder', id: null }),
        ),
      view.organizations.length > 0 && h('div', { class: 'nav-title' }, 'Organizations'),
      view.organizations.length > 0 &&
        h('div', { class: 'nav-group' }, view.organizations.map((o) => navItem(o.name, Icons.building, { t: 'org', id: o.id }))),
      h('div', { class: 'nav-group trash' }, navItem('Trash', Icons.trash, { t: 'trash' })),
      h(
        'div',
        { class: 'side-foot' },
        iconButton(Icons.key, 'Password generator', () => generatorDialog()),
        iconButton(Icons.gear, 'Settings', () => settingsDialog(status, reroute, view.backup)),
        iconButton(Icons.lock, 'Lock (Ctrl+L)', () => lockNow()),
      ),
    );
  };

  // ---------- virtual list ----------
  let rafPending = false;
  const renderRows = () => {
    spacer.style.height = `${filtered.length * ROW_H}px`;
    const top = scroller.scrollTop;
    const height = scroller.clientHeight || 600;
    const start = Math.max(0, Math.floor(top / ROW_H) - 4);
    const end = Math.min(filtered.length, Math.ceil((top + height) / ROW_H) + 4);
    const rows: HTMLElement[] = [];
    for (let i = start; i < end; i++) {
      const it = filtered[i];
      const row = h(
        'div',
        {
          class: `row${it.id === selected ? ' selected' : ''}`,
          role: 'option',
          'aria-selected': it.id === selected ? 'true' : 'false',
          onclick: () => select(it.id),
        },
        avatar(it),
        h(
          'div',
          { class: 'row-text' },
          h('div', { class: 'row-name' }, it.name, it.favorite && icon(Icons.star, 'icon fav'), it.organizationId && icon(Icons.building, 'icon org')),
          h('div', { class: 'row-sub' }, it.subtitle || it.uris[0] || ''),
        ),
      );
      row.style.transform = `translateY(${i * ROW_H}px)`;
      rows.push(row);
    }
    spacer.replaceChildren(...rows);
    if (!filtered.length) {
      // Nothing synced yet: an empty list would look like an empty vault
      const first = !view.lastSync;
      const message = first && syncError ? `Sync failed: ${syncError}` : query ? 'No matching items' : 'No items';
      spacer.replaceChildren(first && syncing ? syncPanel : h('div', { class: 'list-empty muted' }, message));
    }
  };
  scroller.addEventListener('scroll', () => {
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(() => {
      rafPending = false;
      renderRows();
    });
  });
  const ro = new ResizeObserver(() => renderRows());
  ro.observe(scroller);

  search.addEventListener('input', () => {
    query = search.value.trim().toLowerCase();
    refilter();
    scroller.scrollTop = 0;
  });

  const moveSelection = (delta: number) => {
    if (!filtered.length) return;
    const idx = filtered.findIndex((i) => i.id === selected);
    const next = Math.max(0, Math.min(filtered.length - 1, idx < 0 ? 0 : idx + delta));
    select(filtered[next].id);
    const y = next * ROW_H;
    if (y < scroller.scrollTop) scroller.scrollTop = y;
    else if (y + ROW_H > scroller.scrollTop + scroller.clientHeight) scroller.scrollTop = y + ROW_H - scroller.clientHeight;
  };

  // ---------- detail ----------
  const stopTimer = () => {
    clearInterval(detailTimer);
    detailTimer = 0;
  };

  const showEmpty = () => {
    stopTimer();
    selected = null;
    clear(detail, h('div', { class: 'empty' }, icon(Icons.shield, 'icon big'), h('p', { class: 'muted' }, 'Select an item to view it')));
    renderRows();
  };

  const select = async (id: string) => {
    selected = id;
    renderRows();
    try {
      renderDetail(await api.itemDetail(id));
    } catch (e) {
      toast(errText(e), 'error');
    }
  };

  const guard = async (d: ItemDetail): Promise<boolean> => {
    if (!d.reprompt) return true;
    if (!(await repromptDialog(d.id))) return false;
    d.reprompt = false;
    return true;
  };

  const copy = async (d: ItemDetail, r: Row) => {
    if (r.secret && !(await guard(d))) return;
    try {
      await api.copyField(d.id, r.key);
      const secs = status.settings.clipboardSeconds;
      toast(`${r.kind === 'totp' ? 'Verification code' : r.label} copied${r.secret && secs ? ` · clears in ${secs}s` : ''}`);
    } catch (e) {
      toast(errText(e), 'error');
    }
  };

  const rowEl = (d: ItemDetail, r: Row) => {
    const actions = h('div', { class: 'row-actions' });
    let value: HTMLElement;
    if (r.kind === 'totp') {
      const code = h('span', { class: 'totp-code mono' }, '••• •••');
      const ring = h('span', { class: 'totp-ring' });
      value = h('div', { class: 'value totp' }, code, ring);
      const tick = async () => {
        try {
          const t = await api.getTotp(d.id);
          code.textContent = t.code.length === 6 ? `${t.code.slice(0, 3)} ${t.code.slice(3)}` : t.code;
          ring.textContent = String(t.remaining);
          ring.classList.toggle('low', t.remaining <= 5);
        } catch {
          stopTimer();
        }
      };
      const start = () => {
        tick();
        detailTimer = window.setInterval(tick, 1000);
      };
      if (d.reprompt) {
        actions.append(iconButton(Icons.eye, 'Show code', async () => (await guard(d)) && start()));
      } else start();
    } else if (r.secret) {
      const masked = r.kind === 'multiline' ? 'Hidden' : '••••••••••';
      value = h('div', { class: `value mono ${r.kind === 'multiline' ? 'multiline' : ''}` }, masked);
      let shown = false;
      const toggle: HTMLButtonElement = iconButton(Icons.eye, 'Reveal', async () => {
        if (!shown) {
          if (!(await guard(d))) return;
          try {
            value.textContent = await api.revealField(d.id, r.key);
          } catch (e) {
            return toast(errText(e), 'error');
          }
        } else {
          value.textContent = masked;
        }
        shown = !shown;
        clear(toggle, icon(shown ? Icons.eyeOff : Icons.eye));
      });
      actions.append(toggle);
    } else if (r.kind === 'uri') {
      value = h('div', { class: 'value uri' }, r.value ?? '');
      if (/^(https?:\/\/|[a-z0-9.-]+\.[a-z]{2,})/i.test(r.value ?? '')) {
        actions.append(iconButton(Icons.external, 'Open in browser', () => api.openUrl(r.value ?? '').catch((e) => toast(errText(e), 'error'))));
      }
    } else if (r.kind === 'boolean') {
      value = h('div', { class: 'value' }, r.value === 'true' ? 'Yes' : 'No');
    } else {
      value = h('div', { class: `value ${r.kind === 'multiline' ? 'multiline' : ''}` }, r.value ?? '');
    }
    if (r.kind !== 'boolean') actions.append(iconButton(Icons.copy, `Copy ${r.label.toLowerCase()}`, () => copy(d, r)));
    return h('div', { class: 'field-row' }, h('div', { class: 'field-main' }, h('div', { class: 'label' }, r.label), value), actions);
  };

  const renderDetail = (d: ItemDetail) => {
    stopTimer();
    const folder = view.folders.find((f) => f.id === d.folderId)?.name;
    const org = view.organizations.find((o) => o.id === d.organizationId)?.name;
    const buttons = d.deleted
      ? [
          h('button', { type: 'button', onclick: () => restore(d) }, icon(Icons.restore), 'Restore'),
          h('button', { type: 'button', class: 'danger', onclick: () => remove(d, true) }, icon(Icons.trash), 'Delete forever'),
        ]
      : [
          d.editable && h('button', { type: 'button', onclick: () => edit(d) }, icon(Icons.edit), 'Edit'),
          d.editable && iconButton(Icons.trash, 'Move to trash', () => remove(d, false), 'danger-ghost'),
        ];
    const main = d.rows.filter((r) => r.key !== 'notes');
    const notes = d.rows.find((r) => r.key === 'notes');
    clear(
      detail,
      h(
        'div',
        { class: 'detail-scroll' },
        h(
          'header',
          { class: 'detail-head' },
          avatar(d),
          h(
            'div',
            { class: 'detail-title' },
            h('h2', null, d.name, d.favorite && icon(Icons.star, 'icon fav')),
            h(
              'div',
              { class: 'chips' },
              h('span', { class: 'chip' }, KIND_INFO[d.kind]?.label ?? 'Item'),
              folder && h('span', { class: 'chip' }, icon(Icons.folder), folder),
              org && h('span', { class: 'chip' }, icon(Icons.building), org),
              d.deleted && h('span', { class: 'chip warn' }, 'In trash'),
              d.reprompt && h('span', { class: 'chip' }, icon(Icons.lock), 'Re-prompt'),
              d.servers.length > 0 &&
                h('span', { class: 'chip', title: d.servers.join(', ') }, d.servers.length > 1 ? 'On both servers' : `Only on ${d.servers[0]}`),
            ),
          ),
          h('div', { class: 'detail-actions' }, buttons),
        ),
        main.length > 0 && h('div', { class: 'card fields' }, main.map((r) => rowEl(d, r))),
        notes && h('div', { class: 'card fields' }, rowEl(d, notes)),
        h(
          'footer',
          { class: 'meta muted small' },
          d.revisionDate && h('div', null, `Updated ${formatDate(d.revisionDate)}`),
          d.creationDate && h('div', null, `Created ${formatDate(d.creationDate)}`),
          d.passwordHistory > 0 && h('div', null, `Password history: ${d.passwordHistory}`),
        ),
      ),
    );
  };

  // ---------- actions ----------
  const afterChange = async (id?: string) => {
    setView(await api.vaultView());
    if (id) await select(id);
    else showEmpty();
  };

  const remove = async (d: ItemDetail, permanent: boolean) => {
    const ok = await confirmDialog(
      permanent ? 'Delete forever' : 'Move to trash',
      permanent ? `Permanently delete "${d.name}"? This cannot be undone.` : `Move "${d.name}" to the trash?`,
      permanent ? 'Delete forever' : 'Move to trash',
      true,
    );
    if (!ok) return;
    try {
      await api.deleteItem(d.id, permanent);
      toast(permanent ? 'Item deleted' : 'Moved to trash');
      await afterChange();
    } catch (e) {
      toast(errText(e), 'error');
    }
  };

  const restore = async (d: ItemDetail) => {
    try {
      await api.restoreItem(d.id);
      toast('Item restored');
      await afterChange(d.id);
    } catch (e) {
      toast(errText(e), 'error');
    }
  };

  const openEditor = (item: EditItem) => {
    stopTimer();
    renderEditor(detail, item, view.folders, {
      createFolder: async () => {
        const name = await promptDialog('New folder', 'Folder name', { submit: 'Create' });
        if (!name?.trim()) return null;
        const id = await api.createFolder(name);
        setView(await api.vaultView());
        return { id, name: name.trim(), folders: view.folders };
      },
      done: (id) => (id ? afterChange(id) : selected ? select(selected) : showEmpty()),
    });
  };

  const edit = async (d: ItemDetail) => {
    if (!(await guard(d))) return;
    try {
      openEditor(await api.editItem(d.id));
    } catch (e) {
      toast(errText(e), 'error');
    }
  };

  const newItem = () => {
    selected = null;
    renderRows();
    const folderId = filter.t === 'folder' ? filter.id : null;
    const kind = filter.t === 'kind' && filter.kind === Kind.Note ? Kind.Note : Kind.Login;
    openEditor({ kind, name: '', notes: '', favorite: filter.t === 'favorites', folderId, username: '', password: '', totp: '', uris: [''], fields: [] });
  };

  const lockNow = async () => {
    await api.lock();
    reroute();
  };

  const doSync = async (quiet = false) => {
    if (syncing) return;
    syncing = true;
    syncError = '';
    syncBtn.classList.add('spinning');
    progress = { stage: 'requesting' };
    renderProgress();
    renderRows();
    let finished = false;
    try {
      const synced = await api.sync((p) => {
        // A late message must not bring the progress back
        if (finished || closed) return;
        // The quicker of two accounts is shown while the other downloads
        if (p.stage === 'partial') return setView(p.view);
        progress = p;
        renderProgress();
      });
      finished = true;
      progress = null;
      if (closed) return;
      setView(synced);
      if (!quiet && !synced.warnings.length) toast('Vault synced');
    } catch (e) {
      // For example: locked while downloading
      if (closed) return;
      const msg = errText(e);
      syncError = msg;
      toast(`Sync failed: ${msg}`, 'error');
      if (/expired/i.test(msg)) {
        await api.logout();
        reroute();
      }
    } finally {
      finished = true;
      progress = null;
      syncing = false;
      renderInfo();
      renderRows();
      syncBtn.classList.remove('spinning');
      syncBtn.title = view.lastSync ? `Last sync ${new Date(view.lastSync * 1000).toLocaleTimeString()}` : 'Sync now';
    }
  };

  // ---------- keyboard ----------
  const onKey = (e: KeyboardEvent) => {
    if (document.querySelector('.backdrop')) return;
    const mod = e.ctrlKey || e.metaKey;
    const typing = (e.target as HTMLElement)?.matches?.('input, textarea, select') && e.target !== search;
    if (mod && e.key.toLowerCase() === 'f') {
      e.preventDefault();
      search.focus();
      search.select();
    } else if (mod && e.key.toLowerCase() === 'l') {
      e.preventDefault();
      lockNow();
    } else if (mod && e.key.toLowerCase() === 'n') {
      e.preventDefault();
      newItem();
    } else if (!typing && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      e.preventDefault();
      moveSelection(e.key === 'ArrowDown' ? 1 : -1);
    } else if (!typing && mod && selected && ['u', 'p', 't'].includes(e.key.toLowerCase())) {
      e.preventDefault();
      const key = { u: 'username', p: 'password', t: 'totp' }[e.key.toLowerCase()]!;
      api.itemDetail(selected).then((d) => {
        const r = d.rows.find((x) => x.key === key);
        if (r) copy(d, r);
      });
    }
  };
  document.addEventListener('keydown', onKey);

  // ---------- start ----------
  showEmpty();
  api.vaultView().then((v) => {
    setView(v);
    doSync(true);
  });
  search.focus();

  return () => {
    closed = true;
    stopTimer();
    ro.disconnect();
    document.removeEventListener('keydown', onKey);
  };
}
