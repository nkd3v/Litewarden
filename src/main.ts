import './styles.css';
import { api, onLocked } from './ipc';
import { renderLock, renderLogin } from './auth';
import { renderVault } from './vault';

const root = document.getElementById('app')!;
let teardown: (() => void) | null = null;

async function route() {
  teardown?.();
  teardown = null;
  document.querySelector('.backdrop')?.remove();
  const status = await api.status();
  if (status.state === 'loggedOut') renderLogin(root, route);
  else if (status.state === 'locked') renderLock(root, status, route, route);
  else teardown = renderVault(root, status, route);
}

// Asked for in Settings
async function addAccount() {
  const status = await api.status();
  await api.addAccount();
  teardown?.();
  teardown = null;
  renderLogin(root, route, { status, cancel: route });
}

// Report user activity (throttled) so the backend can auto-lock when idle.
let lastPing = 0;
const activity = () => {
  const now = Date.now();
  if (now - lastPing > 20_000) {
    lastPing = now;
    api.touch().catch(() => {});
  }
};

async function start() {
  if (import.meta.env.DEV && !('__TAURI_INTERNALS__' in window)) {
    // Browser-only preview with a fake backend (never included in release builds).
    await (await import('./mock')).installMock();
  }
  if (!import.meta.env.DEV) {
    // Feel like a native app: no browser context menu outside text fields.
    document.addEventListener('contextmenu', (e) => {
      if (!(e.target as HTMLElement).closest('input, textarea, .value')) e.preventDefault();
    });
  }
  window.addEventListener('keydown', activity, true);
  window.addEventListener('pointerdown', activity, true);
  window.addEventListener('add-account', () => addAccount());
  await onLocked(() => route());
  await route();
}

start();
