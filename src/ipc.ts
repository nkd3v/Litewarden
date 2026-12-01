import { Channel, invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export type Settings = { lockMinutes: number; clipboardSeconds: number };
export type Status = {
  state: 'loggedOut' | 'locked' | 'unlocked';
  email?: string;
  server?: string;
  settings: Settings;
  /** Windows Hello or Touch ID is turned on for this account. */
  quickUnlock: boolean;
  /** A second account that backs up the first, and is backed up by it. */
  second?: { email: string; server: string; unlocked: boolean } | null;
};
export type LoginRequest = {
  server: string;
  email: string;
  password: string;
  clientId?: string;
  clientSecret?: string;
};
export type LoginOutcome =
  | { status: 'success' }
  | { status: 'twoFactor'; providers: number[] }
  | { status: 'newDevice' }
  | { status: 'masterPassword'; email: string };
export type PhoneProgress =
  /** A QR code of `size` × `size` modules, row by row; `1` is dark. */
  | { stage: 'scan'; url: string; size: number; modules: string }
  | { stage: 'connecting' }
  | { stage: 'confirm' };

export type SyncProgress =
  | { stage: 'requesting' }
  /** Nothing changed on the server since the last download. */
  | { stage: 'unchanged' }
  /** Bytes received, of `total` if the server says. */
  | { stage: 'downloading'; received: number; total: number | null }
  | { stage: 'decrypting'; done: number; total: number }
  /** One of two accounts has synced: what there is to show so far. */
  | { stage: 'partial'; view: VaultView }
  /** Changes copied from one account to the other. */
  | { stage: 'mirroring'; done: number; total: number };

export type ItemSummary = {
  id: string;
  kind: number;
  name: string;
  subtitle: string;
  folderId?: string | null;
  organizationId?: string | null;
  favorite: boolean;
  deleted: boolean;
  reprompt: boolean;
  hasTotp: boolean;
  uris: string[];
};
export type NamedRef = { id: string; name: string };
export type VaultView = {
  items: ItemSummary[];
  folders: NamedRef[];
  organizations: NamedRef[];
  lastSync: number;
  /** Trouble with one of two accounts that did not stop the rest. */
  warnings: string[];
  /** How the last backup between two accounts went, since unlocking. */
  backup?: Backup | null;
};
export type Backup = { error?: string | null; at: number; skipped: number; servers: Transfer[] };
export type Transfer = { host: string; downloadMs?: number | null; unchanged: boolean; uploadMs: number; uploaded: number };
export type RowKind = 'text' | 'password' | 'uri' | 'totp' | 'multiline' | 'boolean';
export type Row = { key: string; label: string; value?: string | null; secret: boolean; kind: RowKind };
export type ItemDetail = {
  id: string;
  kind: number;
  name: string;
  favorite: boolean;
  deleted: boolean;
  reprompt: boolean;
  editable: boolean;
  folderId?: string | null;
  organizationId?: string | null;
  revisionDate?: string | null;
  creationDate?: string | null;
  passwordHistory: number;
  rows: Row[];
  /** The servers holding the item, when two accounts are signed in. */
  servers: string[];
};
export type EditField = { name: string; value: string; kind: number; linkedId?: number | null };
export type EditItem = {
  id?: string | null;
  kind: number;
  name: string;
  notes: string;
  favorite: boolean;
  folderId?: string | null;
  username: string;
  password: string;
  totp: string;
  uris: string[];
  fields: EditField[];
};
export type TotpCode = { code: string; period: number; remaining: number };
export type PasswordOptions = {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  special: boolean;
  avoidAmbiguous: boolean;
  minNumbers: number;
  minSpecial: number;
};

export const Kind = { Login: 1, Note: 2, Card: 3, Identity: 4, SshKey: 5 } as const;

export const api = {
  status: () => invoke<Status>('status'),
  login: (request: LoginRequest) => invoke<LoginOutcome>('login', { request }),
  loginTwoFactor: (provider: number, code: string, remember: boolean) =>
    invoke<LoginOutcome>('login_two_factor', { provider, code, remember }),
  loginNewDevice: (otp: string) => invoke<LoginOutcome>('login_new_device', { otp }),
  sendTwoFactorEmail: () => invoke<void>('send_two_factor_email'),
  passkeyAvailable: () => invoke<boolean>('passkey_available'),
  loginPasskey: (server: string) => invoke<LoginOutcome>('login_passkey', { server }),
  passkeyPhoneAvailable: () => invoke<boolean>('passkey_phone_available'),
  loginPasskeyPhone: (server: string, onProgress: (p: PhoneProgress) => void) => {
    const progress = new Channel<PhoneProgress>();
    progress.onmessage = onProgress;
    return invoke<LoginOutcome>('login_passkey_phone', { server, progress });
  },
  cancelPasskeyPhone: () => invoke<void>('cancel_passkey_phone'),
  loginPasskeyPassword: (password: string) => invoke<void>('login_passkey_password', { password }),
  unlock: (password: string) => invoke<void>('unlock', { password }),
  /** "Windows Hello" or "Touch ID", if this computer can do it. */
  quickUnlockName: () => invoke<string | null>('quick_unlock_name'),
  enableQuickUnlock: () => invoke<void>('enable_quick_unlock'),
  disableQuickUnlock: () => invoke<void>('disable_quick_unlock'),
  quickUnlock: () => invoke<void>('quick_unlock'),
  /** The next login adds a second account. */
  addAccount: () => invoke<void>('add_account'),
  cancelAddAccount: () => invoke<void>('cancel_add_account'),
  removeSecondAccount: () => invoke<void>('remove_second_account'),
  lock: () => invoke<void>('lock'),
  logout: () => invoke<void>('logout'),
  sync: (onProgress: (p: SyncProgress) => void) => {
    const progress = new Channel<SyncProgress>();
    progress.onmessage = onProgress;
    return invoke<VaultView>('sync', { progress });
  },
  vaultView: () => invoke<VaultView>('vault_view'),
  itemDetail: (id: string) => invoke<ItemDetail>('item_detail', { id }),
  revealField: (id: string, field: string) => invoke<string>('reveal_field', { id, field }),
  copyField: (id: string, field: string) => invoke<void>('copy_field', { id, field }),
  copyText: (text: string) => invoke<void>('copy_text', { text }),
  getTotp: (id: string) => invoke<TotpCode>('get_totp', { id }),
  unlockReprompt: (id: string, password: string) => invoke<void>('unlock_reprompt', { id, password }),
  editItem: (id: string) => invoke<EditItem>('edit_item', { id }),
  saveItem: (item: EditItem) => invoke<string>('save_item', { item }),
  deleteItem: (id: string, permanent: boolean) => invoke<void>('delete_item', { id, permanent }),
  restoreItem: (id: string) => invoke<void>('restore_item', { id }),
  createFolder: (name: string) => invoke<string>('create_folder', { name }),
  generatePassword: (options: PasswordOptions) => invoke<string>('generate_password', { options }),
  saveSettings: (settings: Settings) => invoke<void>('save_settings', { settings }),
  touch: () => invoke<void>('touch'),
  openUrl: (url: string) => invoke<void>('open_url', { url }),
};

export const onLocked = (cb: () => void) => listen('vault-locked', cb);

export const errText = (e: unknown) => (typeof e === 'string' ? e : e instanceof Error ? e.message : String(e));
