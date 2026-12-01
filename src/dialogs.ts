import { api, Backup, errText, PasswordOptions, Settings, Status } from './ipc';
import { describeBackup, describeTransfers } from './vault';
import { busy, h, icon, Icons, modal, toast } from './dom';

export function confirmDialog(title: string, message: string, ok = 'OK', danger = false): Promise<boolean> {
  return new Promise((resolve) => {
    let result = false;
    modal(
      title,
      (close) => [
        h('p', null, message),
        h(
          'div',
          { class: 'dialog-actions' },
          h('button', { type: 'button', onclick: close }, 'Cancel'),
          h('button', { type: 'button', class: danger ? 'danger' : 'primary', onclick: () => ((result = true), close()) }, ok),
        ),
      ],
      () => resolve(result),
    );
  });
}

export function promptDialog(title: string, label: string, opts: { password?: boolean; submit?: string } = {}): Promise<string | null> {
  return new Promise((resolve) => {
    let result: string | null = null;
    modal(title, (close) => {
      const input = h('input', { type: opts.password ? 'password' : 'text', id: 'prompt-input', required: true, autocomplete: 'off' });
      const form = h(
        'form',
        null,
        h('div', { class: 'field' }, h('label', { for: 'prompt-input' }, label), input),
        h(
          'div',
          { class: 'dialog-actions' },
          h('button', { type: 'button', onclick: close }, 'Cancel'),
          h('button', { type: 'submit', class: 'primary' }, opts.submit ?? 'OK'),
        ),
      );
      form.addEventListener('submit', (e) => {
        e.preventDefault();
        result = input.value;
        close();
      });
      return form;
    }, () => resolve(result));
  });
}

/** Ask for the master password before showing a protected item. */
export async function repromptDialog(id: string): Promise<boolean> {
  for (;;) {
    const pw = await promptDialog('Master password re-prompt', 'This item is protected. Enter your master password.', {
      password: true,
      submit: 'Confirm',
    });
    if (pw === null) return false;
    try {
      await api.unlockReprompt(id, pw);
      return true;
    } catch (e) {
      toast(errText(e), 'error');
    }
  }
}

const GEN_KEY = 'litewarden.generator';
const defaults: PasswordOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  numbers: true,
  special: true,
  avoidAmbiguous: false,
  minNumbers: 1,
  minSpecial: 1,
};

function loadGen(): PasswordOptions {
  try {
    return { ...defaults, ...JSON.parse(localStorage.getItem(GEN_KEY) ?? '{}') };
  } catch {
    return { ...defaults };
  }
}

function colorize(pw: string) {
  return pw.split('').map((c) => h('span', { class: /[0-9]/.test(c) ? 'ch-num' : /[A-Za-z]/.test(c) ? '' : 'ch-sym' }, c));
}

export function generatorDialog(use?: (pw: string) => void) {
  const o = loadGen();
  let current = '';
  modal('Password generator', (close) => {
    const out = h('div', { class: 'gen-output mono', 'aria-live': 'polite' });
    const lenValue = h('span', { class: 'gen-len' }, String(o.length));
    const length = h('input', { type: 'range', min: 5, max: 128, value: o.length, id: 'gen-length' });
    const check = (key: keyof PasswordOptions, label: string) => {
      const input = h('input', { type: 'checkbox', checked: o[key] as boolean });
      input.addEventListener('change', () => {
        (o as any)[key] = input.checked;
        regen();
      });
      return h('label', { class: 'check' }, input, label);
    };
    const num = (key: 'minNumbers' | 'minSpecial', label: string) => {
      const input = h('input', { type: 'number', min: 0, max: 9, value: o[key], class: 'num' });
      input.addEventListener('change', () => {
        o[key] = Math.max(0, Math.min(9, Number(input.value) || 0));
        regen();
      });
      return h('label', { class: 'check' }, label, input);
    };
    const regen = async () => {
      try {
        current = await api.generatePassword(o);
        out.replaceChildren(...colorize(current));
        localStorage.setItem(GEN_KEY, JSON.stringify(o));
      } catch (e) {
        out.textContent = errText(e);
        current = '';
      }
    };
    length.addEventListener('input', () => {
      o.length = Number(length.value);
      lenValue.textContent = length.value;
      regen();
    });
    regen();
    return [
      h(
        'div',
        { class: 'gen-row' },
        out,
        h('button', { type: 'button', class: 'icon-btn', title: 'Regenerate', 'aria-label': 'Regenerate', onclick: regen }, icon(Icons.refresh)),
      ),
      h('div', { class: 'field' }, h('label', { for: 'gen-length' }, 'Length ', lenValue), length),
      h(
        'div',
        { class: 'gen-options' },
        check('uppercase', 'A-Z'),
        check('lowercase', 'a-z'),
        check('numbers', '0-9'),
        check('special', '!@#$%^&*'),
        check('avoidAmbiguous', 'Avoid ambiguous characters'),
        num('minNumbers', 'Minimum numbers'),
        num('minSpecial', 'Minimum special'),
      ),
      h(
        'div',
        { class: 'dialog-actions' },
        h(
          'button',
          {
            type: 'button',
            onclick: () => current && api.copyText(current).then(() => toast('Password copied'), (e) => toast(errText(e), 'error')),
          },
          'Copy',
        ),
        use &&
          h(
            'button',
            {
              type: 'button',
              class: 'primary',
              onclick: () => {
                if (current) use(current);
                close();
              },
            },
            'Use password',
          ),
      ),
    ];
  });
}

export function settingsDialog(status: Status, onLogout: () => void, backup?: Backup | null) {
  const s: Settings = { ...status.settings };
  modal('Settings', (close) => {
    const lock = h(
      'select',
      { id: 'lock-min' },
      [1, 5, 15, 30, 60, 240, 0].map((m) =>
        h('option', { value: m, selected: m === s.lockMinutes }, m === 0 ? 'Never' : m < 60 ? `${m} minute${m > 1 ? 's' : ''}` : `${m / 60} hour${m > 60 ? 's' : ''}`),
      ),
    );
    const clip = h(
      'select',
      { id: 'clip-sec' },
      [10, 20, 30, 60, 120, 300, 0].map((v) =>
        h('option', { value: v, selected: v === s.clipboardSeconds }, v === 0 ? 'Never' : v < 60 ? `${v} seconds` : `${v / 60} minute${v > 60 ? 's' : ''}`),
      ),
    );
    // Applies at once: turning it on shows a system dialog
    const quickBox = h('input', { type: 'checkbox', checked: status.quickUnlock });
    const quickLabel = h('span');
    const quick = h('div', { class: 'field hidden' }, h('label', { class: 'check' }, quickBox, quickLabel));
    api.quickUnlockName().then((name) => {
      // Stays available to turn off if the computer can no longer do it
      if (!name && !status.quickUnlock) return;
      quickLabel.textContent = `Unlock with ${name ?? 'Windows Hello or Touch ID'}`;
      quick.classList.remove('hidden');
    });
    quickBox.addEventListener('change', async () => {
      const on = quickBox.checked;
      quickBox.disabled = true;
      try {
        await (on ? api.enableQuickUnlock() : api.disableQuickUnlock());
        status.quickUnlock = on;
        toast(on ? 'Quick unlock turned on' : 'Quick unlock turned off');
      } catch (e) {
        quickBox.checked = !on;
        toast(errText(e), 'error');
      } finally {
        quickBox.disabled = false;
      }
    });
    const save = h('button', { type: 'button', class: 'primary' }, 'Save');
    save.addEventListener('click', () =>
      busy(save, 'Saving…', async () => {
        s.lockMinutes = Number(lock.value);
        s.clipboardSeconds = Number(clip.value);
        await api.saveSettings(s);
        status.settings = s;
        toast('Settings saved');
        close();
      }),
    );
    const second = status.second;
    const secondBox = second
      ? h(
          'div',
          { class: 'account-box' },
          h('div', null, h('div', { class: 'muted small' }, 'Second account'), h('strong', null, second.email), h('div', { class: 'muted small' }, second.server), backup && h('div', { class: backup.error ? 'error small' : 'muted small' }, describeBackup(backup)), backup && describeTransfers(backup).map((t) => h('div', { class: 'muted small' }, t))),
          h(
            'button',
            {
              type: 'button',
              onclick: async () => {
                close();
                const message = `Stop backing up with ${second.email}? Nothing is deleted on either server.`;
                if (await confirmDialog('Remove second account', message, 'Remove')) {
                  await api.removeSecondAccount();
                  onLogout();
                }
              },
            },
            'Remove',
          ),
        )
      : h(
          'button',
          {
            type: 'button',
            class: 'block',
            onclick: () => {
              close();
              window.dispatchEvent(new Event('add-account'));
            },
          },
          'Add a second account for backup',
        );
    return [
      h('div', { class: 'field' }, h('label', { for: 'lock-min' }, 'Lock after inactivity'), lock),
      h('div', { class: 'field' }, h('label', { for: 'clip-sec' }, 'Clear clipboard after'), clip),
      quick,
      h(
        'div',
        { class: 'account-box' },
        h('div', null, h('div', { class: 'muted small' }, 'Logged in as'), h('strong', null, status.email ?? ''), h('div', { class: 'muted small' }, status.server ?? '')),
        h(
          'button',
          {
            type: 'button',
            class: 'danger',
            onclick: async () => {
              close();
              if (await confirmDialog('Log out', second ? 'Log out of both accounts? The local encrypted caches will be removed.' : 'Log out of this account? The local encrypted cache will be removed.', 'Log out', true)) {
                await api.logout();
                onLogout();
              }
            },
          },
          'Log out',
        ),
      ),
      secondBox,
      h(
        'p',
        { class: 'muted small about' },
        `Litewarden ${__APP_VERSION__}, Copyright (C) nkd3v. GPLv3 with a FLOSS exception. Not affiliated with Bitwarden, Inc. `,
        h('button', { type: 'button', class: 'link small', onclick: () => api.openUrl(REPO_URL).catch((e) => toast(errText(e), 'error')) }, 'github.com/nkd3v/Litewarden'),
      ),
      h('div', { class: 'dialog-actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), save),
    ];
  });
}

declare const __APP_VERSION__: string;
const REPO_URL = 'https://github.com/nkd3v/Litewarden';
