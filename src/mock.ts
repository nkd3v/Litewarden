// Development-only fake backend so the UI can be previewed in a normal
// browser (`pnpm dev`, then open http://localhost:1420). Never shipped:
// main.ts only imports it when import.meta.env.DEV is true.
import { mockIPC } from '@tauri-apps/api/mocks';
import type { EditItem, ItemDetail, ItemSummary, Row, Status } from './ipc';

type Item = ItemSummary & { fields: Record<string, string>; notes?: string; revisionDate: string };

const now = () => new Date().toISOString();
let state: Status['state'] = 'loggedOut';
const settings = { lockMinutes: 15, clipboardSeconds: 30 };
let quickUnlock = false;
let second: Status['second'] = null;
let adding = false;
const folders = [
  { id: 'f-work', name: 'Work' },
  { id: 'f-home', name: 'Personal' },
];
const organizations = [{ id: 'o-acme', name: 'Acme Corp' }];

function login(id: string, name: string, user: string, uri: string, extra: Partial<Item> = {}): Item {
  return {
    id, kind: 1, name, subtitle: user, folderId: null, organizationId: null, favorite: false, deleted: false,
    reprompt: false, hasTotp: false, uris: [uri], revisionDate: now(),
    fields: { username: user, password: 'Tr0ub4dor&3-' + id }, ...extra,
  };
}

const items: Item[] = [
  login('1', 'GitHub', 'octocat', 'https://github.com', { favorite: true, hasTotp: true, folderId: 'f-work', fields: { username: 'octocat', password: 'gh-very-secret', totp: 'JBSWY3DPEHPK3PXP' } }),
  login('2', 'Google', 'alice@gmail.com', 'https://accounts.google.com', { favorite: true }),
  login('3', 'AWS Console', 'alice', 'https://console.aws.amazon.com', { organizationId: 'o-acme', folderId: 'f-work' }),
  login('4', 'Netflix', 'alice@example.com', 'https://netflix.com', { folderId: 'f-home' }),
  login('5', 'Bank of Example', 'alice.w', 'https://bank.example', { reprompt: true }),
  { id: '6', kind: 3, name: 'Visa Platinum', subtitle: 'Visa, *4242', favorite: false, deleted: false, reprompt: false, hasTotp: false, uris: [], revisionDate: now(), fields: { cardholderName: 'Alice Example', number: '4242424242424242', expiration: '04 / 2030', code: '123' } },
  { id: '7', kind: 2, name: 'Wi-Fi password', subtitle: '', favorite: false, deleted: false, reprompt: false, hasTotp: false, uris: [], revisionDate: now(), notes: 'SSID: Home\nPassword: correct horse battery staple', fields: {} },
  { id: '8', kind: 4, name: 'Passport', subtitle: 'Alice Example', favorite: false, deleted: false, reprompt: false, hasTotp: false, uris: [], revisionDate: now(), fields: { name: 'Ms Alice Example', email: 'alice@example.com', passport: 'X1234567' } },
  { id: '9', kind: 5, name: 'Deploy key', subtitle: 'SHA256:4f0c…9a1e', favorite: false, deleted: false, reprompt: false, hasTotp: false, uris: [], revisionDate: now(), fields: { privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ…\n-----END OPENSSH PRIVATE KEY-----', publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI… deploy@ci', fingerprint: 'SHA256:4f0c…9a1e' } },
  login('10', 'Old forum', 'alice99', 'forum.example.org', { deleted: true }),
];
for (let i = 11; i <= 400; i++) items.push(login(String(i), `Service ${i}`, `user${i}@example.com`, `https://service${i}.example.com`));

const SECRET = new Set(['password', 'number', 'code', 'passport', 'privateKey', 'totp']);
const LABELS: Record<string, string> = {
  username: 'Username', password: 'Password', totp: 'Verification code (TOTP)', cardholderName: 'Cardholder name', number: 'Number',
  expiration: 'Expiration', code: 'Security code', name: 'Name', email: 'Email', passport: 'Passport number',
  privateKey: 'Private key', publicKey: 'Public key', fingerprint: 'Fingerprint',
};
const unlockedReprompt = new Set<string>();

function rows(it: Item): Row[] {
  const r: Row[] = Object.entries(it.fields).map(([key, value]) => ({
    key, label: LABELS[key] ?? key, value, secret: SECRET.has(key),
    kind: key === 'totp' ? 'totp' : key === 'privateKey' ? 'multiline' : SECRET.has(key) ? 'password' : 'text',
  }));
  it.uris.forEach((u, i) => r.push({ key: `uri:${i}`, label: 'Website', value: u, secret: false, kind: 'uri' }));
  if (it.notes) r.push({ key: 'notes', label: 'Notes', value: it.notes, secret: false, kind: 'multiline' });
  return r;
}

const summary = ({ fields: _f, notes: _n, revisionDate: _r, ...s }: Item): ItemSummary => s;
const viewOf = () => ({ items: items.map(summary).sort((a, b) => a.name.localeCompare(b.name)), folders, organizations, lastSync: Date.now() / 1000, warnings: [], backup: second && { error: null, at: Date.now() / 1000, skipped: 0, servers: [
  { host: 'vault.bitwarden.com', downloadMs: 3240, unchanged: false, uploadMs: 0, uploaded: 0 },
  { host: 'vault.example.com', downloadMs: 410, unchanged: false, uploadMs: 84_300, uploaded: 1101 },
] } });
const finishLogin = () => {
  if (adding) second = { email: 'alice@example.com', server: 'https://vault.example.com', unlocked: true };
  adding = false;
  state = 'unlocked';
};
const find = (id: string) => {
  const it = items.find((i) => i.id === id);
  if (!it) throw 'Item not found';
  return it;
};
const guard = (it: Item) => {
  if (it.reprompt && !unlockedReprompt.has(it.id)) throw 'Master password re-prompt required';
};
/** Like the real vault, empty from login until the first sync. */
let synced = false;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

let cancelPhone = () => {};

export async function installMock() {
  mockIPC(async (cmd, args: any) => {
    switch (cmd) {
      case 'status':
        adding = false;
        return { state, email: 'alice@example.com', server: 'https://vault.bitwarden.com', settings, quickUnlock, second };
      case 'add_account':
        adding = true;
        return null;
      case 'cancel_add_account':
        adding = false;
        return null;
      case 'remove_second_account':
        second = null;
        return null;
      case 'login':
        await wait(400);
        if (!args.request.password) throw 'Email and master password are required';
        return { status: 'twoFactor', providers: [0, 1] };
      case 'login_two_factor':
        if (args.code.replace(/\s/g, '') !== '123456') throw 'Two-step token is invalid. Try again.';
        finishLogin();
        return { status: 'success' };
      case 'login_new_device':
        finishLogin();
        return { status: 'success' };
      case 'send_two_factor_email':
        return null;
      case 'passkey_available':
        return true;
      case 'login_passkey':
        await wait(600);
        return { status: 'masterPassword', email: 'alice@example.com' };
      case 'passkey_phone_available':
        return true;
      case 'login_passkey_phone': {
        // A stand-in pattern, not a scannable code
        const size = 41;
        const modules = Array.from({ length: size * size }, (_, i) => ((i * 7 + (i % size) * (i % 13)) % 5 < 2 ? '1' : '0')).join('');
        let cancel!: () => void;
        const cancelled = new Promise<never>((_, reject) => (cancel = () => reject('Passkey login was cancelled')));
        cancelPhone = cancel;
        const step = (ms: number) => Promise.race([wait(ms), cancelled]);
        await step(300);
        args.progress.onmessage({ stage: 'scan', url: 'FIDO:/0', size, modules });
        await step(6000);
        args.progress.onmessage({ stage: 'connecting' });
        await step(1500);
        args.progress.onmessage({ stage: 'confirm' });
        await step(2000);
        finishLogin();
        return { status: 'success' };
      }
      case 'cancel_passkey_phone':
        cancelPhone();
        return null;
      case 'login_passkey_password':
        await wait(300);
        if (args.password !== 'password') throw 'Invalid master password';
        finishLogin();
        return null;
      case 'unlock':
        await wait(300);
        if (args.password !== 'password') throw 'Invalid master password';
        state = 'unlocked';
        return null;
      case 'quick_unlock_name':
        return 'Windows Hello';
      case 'enable_quick_unlock':
      case 'disable_quick_unlock':
        await wait(300);
        quickUnlock = cmd === 'enable_quick_unlock';
        return null;
      case 'quick_unlock':
        await wait(300);
        state = 'unlocked';
        return null;
      case 'lock':
        state = 'locked';
        unlockedReprompt.clear();
        return null;
      case 'logout':
        synced = false;
        second = null;
        quickUnlock = false;
        state = 'loggedOut';
        return null;
      case 'sync': {
        const send = (p: object) => args.progress.onmessage(p);
        send({ stage: 'requesting' });
        await wait(500);
        for (let i = 0; i <= 4; i++) {
          send({ stage: 'downloading', received: i * 360_000, total: 1_440_000 });
          await wait(150);
        }
        for (let i = 0; i <= 4; i++) {
          send({ stage: 'decrypting', done: Math.round((items.length * i) / 4), total: items.length });
          await wait(150);
        }
        synced = true;
        if (second) {
          send({ stage: 'partial', view: viewOf() });
          for (let i = 0; i <= 4; i++) {
            send({ stage: 'mirroring', done: i * 3, total: 12 });
            await wait(200);
          }
        }
        return viewOf();
      }
      case 'vault_view':
        return synced ? viewOf() : { items: [], folders: [], organizations: [], lastSync: 0, warnings: [] };
      case 'item_detail': {
        const it = find(args.id);
        const d: ItemDetail = {
          id: it.id, kind: it.kind, name: it.name, favorite: it.favorite, deleted: it.deleted,
          reprompt: it.reprompt && !unlockedReprompt.has(it.id), editable: !it.organizationId, folderId: it.folderId,
          organizationId: it.organizationId, revisionDate: it.revisionDate, creationDate: '2024-05-01T10:00:00Z', passwordHistory: 0,
          rows: rows(it).map((r) => ({ ...r, value: r.secret ? null : r.value })),
          servers: second ? ['vault.bitwarden.com', 'vault.example.com'] : [],
        };
        return d;
      }
      case 'reveal_field':
      case 'copy_field': {
        const it = find(args.id);
        const r = rows(it).find((x) => x.key === args.field);
        if (r?.secret) guard(it);
        return cmd === 'copy_field' ? null : r?.value ?? '';
      }
      case 'copy_text':
      case 'touch':
      case 'save_settings':
        if (cmd === 'save_settings') Object.assign(settings, args.settings);
        return null;
      case 'get_totp': {
        const t = Math.floor(Date.now() / 1000);
        const code = String((Math.floor(t / 30) * 7919) % 1000000).padStart(6, '0');
        return { code, period: 30, remaining: 30 - (t % 30) };
      }
      case 'unlock_reprompt':
        if (args.password !== 'password') throw 'Invalid master password';
        unlockedReprompt.add(args.id);
        return null;
      case 'edit_item': {
        const it = find(args.id);
        guard(it);
        const e: EditItem = {
          id: it.id, kind: it.kind, name: it.name, notes: it.notes ?? '', favorite: it.favorite, folderId: it.folderId,
          username: it.fields.username ?? '', password: it.fields.password ?? '', totp: it.fields.totp ?? '', uris: [...it.uris], fields: [],
        };
        return e;
      }
      case 'save_item': {
        const e: EditItem = args.item;
        if (!e.name.trim()) throw 'Name is required';
        let it = e.id ? find(e.id) : undefined;
        if (!it) {
          it = login(String(Date.now()), e.name, e.username, '');
          it.kind = e.kind;
          items.push(it);
        }
        Object.assign(it, {
          name: e.name, notes: e.notes, favorite: e.favorite, folderId: e.folderId || null, subtitle: e.username,
          uris: e.uris.filter(Boolean), hasTotp: !!e.totp, revisionDate: now(),
        });
        if (it.kind === 1) it.fields = { username: e.username, password: e.password, ...(e.totp ? { totp: e.totp } : {}) };
        return it.id;
      }
      case 'delete_item': {
        const it = find(args.id);
        if (args.permanent) items.splice(items.indexOf(it), 1);
        else it.deleted = true;
        return null;
      }
      case 'restore_item':
        find(args.id).deleted = false;
        return null;
      case 'create_folder': {
        const f = { id: `f-${Date.now()}`, name: args.name };
        folders.push(f);
        return f.id;
      }
      case 'generate_password': {
        const o = args.options;
        const sets = [o.uppercase && 'ABCDEFGHJKLMNPQRSTUVWXYZ', o.lowercase && 'abcdefghijkmnopqrstuvwxyz', o.numbers && '23456789', o.special && '!@#$%^&*'].filter(Boolean).join('');
        if (!sets) throw 'Select at least one character type';
        const buf = new Uint32Array(o.length);
        crypto.getRandomValues(buf);
        return Array.from(buf, (n) => sets[n % sets.length]).join('');
      }
      case 'open_url':
        window.open(args.url, '_blank', 'noopener');
        return null;
      case 'plugin:event|listen':
        return 1;
      case 'plugin:event|unlisten':
        return null;
    }
    throw `mock: unknown command ${cmd}`;
  });
  console.info('[litewarden] mock backend active. Login: any email/password, 2FA code 123456; unlock and passkey master password: "password"');
}
