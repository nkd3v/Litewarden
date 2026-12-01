import { api, errText, LoginOutcome, Status } from './ipc';
import { busy, clear, h, icon, Icons, toast } from './dom';
import { confirmDialog } from './dialogs';

const PROVIDERS: Record<number, string> = {
  0: 'Authenticator app',
  1: 'Email',
  3: 'YubiKey OTP',
};

function brand(subtitle: string) {
  return h(
    'div',
    { class: 'brand' },
    h('div', { class: 'brand-mark' }, icon(Icons.shield)),
    h('h1', null, 'Litewarden'),
    h('p', { class: 'muted' }, subtitle),
  );
}

function passwordInput(id: string, placeholder: string, autocomplete: string) {
  const input = h('input', { id, type: 'password', required: true, autocomplete, placeholder, spellcheck: 'false' });
  const toggle = h('button', {
    type: 'button',
    class: 'icon-btn inset',
    title: 'Show / hide',
    'aria-label': 'Show or hide password',
    onclick: () => {
      input.type = input.type === 'password' ? 'text' : 'password';
      clear(toggle, icon(input.type === 'password' ? Icons.eye : Icons.eyeOff));
    },
  }, icon(Icons.eye));
  return { input, wrap: h('div', { class: 'input-wrap' }, input, toggle) };
}

/** Signing in to a second account, next to the one with `status`. */
export type Adding = { status: Status; cancel: () => void };

export function renderLogin(root: HTMLElement, done: () => void, adding?: Adding) {
  const region = h(
    'select',
    { id: 'region' },
    h('option', { value: 'https://vault.bitwarden.com' }, 'bitwarden.com'),
    h('option', { value: 'https://vault.bitwarden.eu' }, 'bitwarden.eu'),
    h('option', { value: 'custom' }, 'Self-hosted / Vaultwarden'),
  );
  const serverUrl = h('input', { id: 'server', type: 'url', placeholder: 'https://vault.example.com', autocomplete: 'url' });
  const serverRow = h('div', { class: 'field hidden' }, h('label', { for: 'server' }, 'Server URL'), serverUrl);
  // The other kind of server than the first account's is the likely choice
  if (adding && /\/\/vault\.bitwarden\.(com|eu)$/.test(adding.status.server ?? '')) {
    region.value = 'custom';
    serverRow.classList.remove('hidden');
  }
  region.addEventListener('change', () => serverRow.classList.toggle('hidden', region.value !== 'custom'));

  const email = h('input', { id: 'email', type: 'email', required: true, autocomplete: 'username', placeholder: 'you@example.com' });
  const pw = passwordInput('password', 'Master password', 'current-password');
  const clientId = h('input', { id: 'client-id', placeholder: 'user.xxxxxxxx-…', autocomplete: 'off', spellcheck: 'false' });
  const clientSecret = h('input', { id: 'client-secret', type: 'password', autocomplete: 'off' });
  const apiKey = h(
    'details',
    { class: 'disclosure' },
    h('summary', null, 'Log in with personal API key'),
    h('p', { class: 'muted small' }, 'Avoids captcha and new-device checks. Find it in the web vault under Settings → Security → Keys.'),
    h('div', { class: 'field' }, h('label', { for: 'client-id' }, 'client_id'), clientId),
    h('div', { class: 'field' }, h('label', { for: 'client-secret' }, 'client_secret'), clientSecret),
  );
  const submit = h('button', { class: 'primary block', type: 'submit' }, 'Log in');
  const passkey = h('button', { class: 'block passkey hidden', type: 'button' }, 'Log in with passkey');
  const phone = h('button', { class: 'block passkey hidden', type: 'button' }, 'Use a passkey on your phone');
  const err = h('p', { class: 'error', role: 'alert' });
  const server = () => (region.value === 'custom' ? serverUrl.value.trim() : region.value);

  const form = h(
    'form',
    { class: 'card auth' },
    brand(adding ? 'Add a second account' : 'A lightweight Bitwarden-compatible client'),
    adding &&
      h(
        'p',
        { class: 'muted small' },
        `Both accounts back each other up: items missing from one are copied to the other, including into ${adding.status.email}, and later changes are made on both.`,
      ),
    h('div', { class: 'field' }, h('label', { for: 'region' }, 'Server'), region),
    serverRow,
    h('div', { class: 'field' }, h('label', { for: 'email' }, 'Email'), email),
    h('div', { class: 'field' }, h('label', { for: 'password' }, 'Master password'), pw.wrap),
    apiKey,
    err,
    submit,
    passkey,
    phone,
    adding && h('button', { type: 'button', class: 'link', onclick: adding.cancel }, 'Cancel'),
  );
  const show = () => clear(root, h('main', { class: 'center' }, form));

  api.passkeyAvailable().then(
    (ok) => passkey.classList.toggle('hidden', !ok),
    () => {},
  );
  api.passkeyPhoneAvailable().then(
    (ok) => phone.classList.toggle('hidden', !ok),
    () => {},
  );
  const hasServer = () => {
    err.textContent = '';
    if (server()) return true;
    err.textContent = 'Enter the server URL';
    serverUrl.focus();
    return false;
  };
  phone.addEventListener('click', () => {
    if (hasServer()) renderPhonePasskey(root, server(), (o) => handle(o), show);
  });
  passkey.addEventListener('click', () => {
    if (!hasServer()) return;
    submit.disabled = phone.disabled = true;
    busy(passkey, 'Waiting for passkey…', async () => {
      try {
        const outcome = await api.loginPasskey(server());
        pw.input.value = '';
        handle(outcome);
      } catch (ex) {
        err.textContent = errText(ex);
      } finally {
        submit.disabled = phone.disabled = false;
      }
    });
  });

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    err.textContent = '';
    passkey.disabled = phone.disabled = true;
    busy(submit, 'Logging in…', async () => {
      try {
        const outcome = await api.login({
          server: server(),
          email: email.value,
          password: pw.input.value,
          clientId: clientId.value || undefined,
          clientSecret: clientSecret.value || undefined,
        });
        pw.input.value = '';
        handle(outcome);
      } catch (ex) {
        err.textContent = errText(ex);
      } finally {
        passkey.disabled = phone.disabled = false;
      }
    });
  });

  const handle = (o: LoginOutcome) => {
    if (o.status === 'success') return done();
    const back = () => renderLogin(root, done, adding);
    if (o.status === 'twoFactor') return renderTwoFactor(root, o.providers, handle, back);
    if (o.status === 'masterPassword') {
      // Locking discards the half-finished login, but would also lock the first account
      const discard = () => (adding ? api.cancelAddAccount().then(api.addAccount) : api.lock()).then(back);
      return renderPasskeyPassword(root, o.email, done, discard);
    }
    renderNewDevice(root, handle, back);
  };

  show();
  email.focus();
}

function qrImage(size: number, modules: string) {
  const el = (tag: string, attributes: Record<string, string>) => {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
    return node;
  };
  // Scanners need dark modules on a light background with a margin of four modules, in both themes.
  const width = size + 8;
  let path = '';
  for (let i = 0; i < modules.length; i++) {
    if (modules[i] === '1') path += `M${i % size} ${Math.floor(i / size)}h1v1h-1z`;
  }
  const svg = el('svg', { viewBox: `-4 -4 ${width} ${width}`, role: 'img', 'aria-label': 'QR code to scan with your phone', 'shape-rendering': 'crispEdges' });
  svg.append(el('rect', { x: '-4', y: '-4', width: String(width), height: String(width), fill: '#fff' }), el('path', { d: path, fill: '#000' }));
  return svg;
}

/** Log in with a passkey on a phone, which scans a QR code shown here. */
function renderPhonePasskey(root: HTMLElement, server: string, handle: (o: LoginOutcome) => void, back: () => void) {
  const qr = h('div', { class: 'qr' });
  const info = h('p', { class: 'muted center-text', 'aria-live': 'polite' });
  const err = h('p', { class: 'error center-text', role: 'alert' });
  const retry = h('button', { class: 'primary block', type: 'button' }, 'Try again');
  const leave = h('button', { type: 'button', class: 'link' });
  let waiting = false;
  let cancelled = false;

  const attempt = async () => {
    waiting = true;
    err.textContent = '';
    info.textContent = 'Contacting the server…';
    retry.classList.add('hidden');
    qr.classList.add('hidden');
    leave.textContent = 'Cancel';
    try {
      const outcome = await api.loginPasskeyPhone(server, (p) => {
        qr.classList.toggle('hidden', p.stage !== 'scan');
        if (p.stage === 'scan') {
          clear(qr, qrImage(p.size, p.modules));
          info.textContent = 'Scan this code with your phone’s camera. Turn on Bluetooth on this computer and the phone; both need internet access.';
        } else {
          info.textContent = p.stage === 'connecting' ? 'Phone found. Connecting…' : 'Confirm the login on your phone.';
        }
      });
      handle(outcome);
    } catch (ex) {
      if (cancelled) return back();
      qr.classList.add('hidden');
      info.textContent = '';
      err.textContent = errText(ex);
      retry.classList.remove('hidden');
      leave.textContent = 'Back';
    } finally {
      waiting = false;
    }
  };

  retry.addEventListener('click', attempt);
  leave.addEventListener('click', () => {
    if (!waiting) return back();
    // Leave once the backend has given up, so that a login finishing right now is not lost
    cancelled = true;
    leave.disabled = true;
    api.cancelPasskeyPhone();
  });
  clear(root, h('main', { class: 'center' }, h('div', { class: 'card auth' }, brand('Passkey on your phone'), qr, info, err, retry, leave)));
  attempt();
}

function renderTwoFactor(root: HTMLElement, providers: number[], handle: (o: LoginOutcome) => void, back: () => void) {
  const usable = providers.filter((p) => p in PROVIDERS);
  if (!usable.length) {
    toast('Your account only has two-step methods Litewarden cannot use (e.g. FIDO2/Duo). Use an authenticator, email or API key login.', 'error');
    return back();
  }
  const select = h('select', { id: 'provider' }, usable.map((p) => h('option', { value: p }, PROVIDERS[p])));
  const code = h('input', { id: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', required: true, placeholder: 'Code' });
  const remember = h('input', { id: 'remember', type: 'checkbox' });
  const sendEmail = h('button', { type: 'button', class: 'link' }, 'Send code by email');
  const err = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { class: 'primary block', type: 'submit' }, 'Continue');
  const syncEmail = () => sendEmail.classList.toggle('hidden', select.value !== '1');
  select.addEventListener('change', syncEmail);
  sendEmail.addEventListener('click', () =>
    api.sendTwoFactorEmail().then(() => toast('Verification email sent'), (e) => (err.textContent = errText(e))),
  );
  const form = h(
    'form',
    { class: 'card auth' },
    brand('Two-step verification'),
    h('div', { class: 'field' }, h('label', { for: 'provider' }, 'Method'), select),
    h('div', { class: 'field' }, h('label', { for: 'code' }, 'Verification code'), code),
    sendEmail,
    h('label', { class: 'check' }, remember, 'Remember this device'),
    err,
    submit,
    h('button', { type: 'button', class: 'link', onclick: back }, 'Back'),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    err.textContent = '';
    busy(submit, 'Verifying…', () =>
      api.loginTwoFactor(Number(select.value), code.value, remember.checked).then(handle, (ex) => (err.textContent = errText(ex))),
    );
  });
  syncEmail();
  clear(root, h('main', { class: 'center' }, form));
  code.focus();
}

function renderNewDevice(root: HTMLElement, handle: (o: LoginOutcome) => void, back: () => void) {
  const code = h('input', { id: 'otp', autocomplete: 'one-time-code', required: true, placeholder: 'Code from email' });
  const err = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { class: 'primary block', type: 'submit' }, 'Continue');
  const form = h(
    'form',
    { class: 'card auth' },
    brand('Verify this device'),
    h('p', { class: 'muted' }, 'Bitwarden sent a verification code to your email because this is a new device.'),
    h('div', { class: 'field' }, h('label', { for: 'otp' }, 'Verification code'), code),
    err,
    submit,
    h('button', { type: 'button', class: 'link', onclick: back }, 'Back'),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    busy(submit, 'Verifying…', () => api.loginNewDevice(code.value).then(handle, (ex) => (err.textContent = errText(ex))));
  });
  clear(root, h('main', { class: 'center' }, form));
  code.focus();
}

/** Shown after a passkey login when the passkey itself cannot decrypt the vault. */
function renderPasskeyPassword(root: HTMLElement, email: string, done: () => void, back: () => void) {
  const pw = passwordInput('password', 'Master password', 'current-password');
  const err = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { class: 'primary block', type: 'submit' }, 'Unlock');
  const form = h(
    'form',
    { class: 'card auth' },
    brand('Passkey accepted'),
    h('p', { class: 'account-line' }, h('strong', null, email)),
    h('p', { class: 'muted' }, 'This passkey cannot decrypt your vault here. Enter your master password to finish logging in.'),
    h('div', { class: 'field' }, h('label', { for: 'password' }, 'Master password'), pw.wrap),
    err,
    submit,
    h('button', { type: 'button', class: 'link', onclick: back }, 'Back'),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    err.textContent = '';
    busy(submit, 'Unlocking…', async () => {
      try {
        await api.loginPasskeyPassword(pw.input.value);
        pw.input.value = '';
        done();
      } catch (ex) {
        err.textContent = errText(ex);
        pw.input.select();
      }
    });
  });
  clear(root, h('main', { class: 'center' }, form));
  pw.input.focus();
}

export function renderLock(root: HTMLElement, status: Status, done: () => void, loggedOut: () => void) {
  const pw = passwordInput('password', 'Master password', 'current-password');
  const err = h('p', { class: 'error', role: 'alert' });
  const submit = h('button', { class: 'primary block', type: 'submit' }, 'Unlock');
  const host = (() => {
    try {
      return new URL(status.server ?? '').host;
    } catch {
      return status.server ?? '';
    }
  })();
  const quick = h('button', { type: 'button', class: 'block passkey hidden' });
  const form = h(
    'form',
    { class: 'card auth' },
    brand('Your vault is locked'),
    h('p', { class: 'account-line' }, h('strong', null, status.email ?? ''), h('span', { class: 'muted' }, ` on ${host}`)),
    status.second && h('p', { class: 'muted small center-text' }, `Also unlocks ${status.second.email} on ${new URL(status.second.server).host}`),
    h('div', { class: 'field' }, h('label', { for: 'password' }, 'Master password'), pw.wrap),
    err,
    submit,
    quick,
    h(
      'button',
      {
        type: 'button',
        class: 'link',
        onclick: async () => {
          if (await confirmDialog('Log out', status.second ? 'Log out of both accounts? The local encrypted caches will be removed.' : 'Log out of this account? The local encrypted cache will be removed.', 'Log out', true)) {
            await api.logout();
            loggedOut();
          }
        },
      },
      'Log out',
    ),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    err.textContent = '';
    busy(submit, 'Unlocking…', async () => {
      try {
        await api.unlock(pw.input.value);
        pw.input.value = '';
        done();
      } catch (ex) {
        err.textContent = errText(ex);
        pw.input.select();
      }
    });
  });
  clear(root, h('main', { class: 'center' }, form));
  pw.input.focus();

  if (!status.quickUnlock) return;
  quick.addEventListener('click', () => {
    err.textContent = '';
    busy(quick, quick.textContent + '…', async () => {
      try {
        await api.quickUnlock();
        done();
      } catch (ex) {
        err.textContent = errText(ex);
      }
    });
  });
  api.quickUnlockName().then((name) => {
    if (!name) return;
    quick.textContent = `Unlock with ${name}`;
    quick.classList.remove('hidden');
    // Enter then goes straight to the PIN or fingerprint, unless a password is being typed
    if (!pw.input.value) quick.focus();
  });
}
