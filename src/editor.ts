import { api, EditField, EditItem, errText, Kind, NamedRef } from './ipc';
import { busy, clear, h, icon, iconButton, Icons, toast } from './dom';
import { generatorDialog } from './dialogs';

type Hooks = {
  createFolder: () => Promise<{ id: string; name: string; folders: NamedRef[] } | null>;
  done: (savedId?: string) => void;
};

const FIELD_TYPES: [number, string][] = [
  [0, 'Text'],
  [1, 'Hidden'],
  [2, 'Checkbox'],
];

export function renderEditor(pane: HTMLElement, item: EditItem, folders: NamedRef[], hooks: Hooks) {
  const isNew = !item.id;
  const draft: EditItem = { ...item, uris: [...item.uris], fields: item.fields.map((f) => ({ ...f })) };
  if (draft.kind === Kind.Login && draft.uris.length === 0) draft.uris.push('');

  const input = (id: string, value: string, set: (v: string) => void, attrs: Record<string, unknown> = {}) => {
    const el = h('input', { id, value, spellcheck: 'false', autocomplete: 'off', ...attrs });
    el.addEventListener('input', () => set(el.value));
    return el;
  };
  const field = (label: string, id: string, control: Node) => h('div', { class: 'field' }, h('label', { for: id }, label), control);

  // Type (new items only)
  const typeSelect =
    isNew &&
    h(
      'select',
      { id: 'ed-type' },
      h('option', { value: Kind.Login, selected: draft.kind === Kind.Login }, 'Login'),
      h('option', { value: Kind.Note, selected: draft.kind === Kind.Note }, 'Secure note'),
    );
  if (typeSelect) {
    typeSelect.addEventListener('change', () => renderEditor(pane, { ...draft, kind: Number(typeSelect.value) }, folders, hooks));
  }

  // Folder
  const folderSelect = h('select', { id: 'ed-folder' });
  const fillFolders = (list: NamedRef[]) => {
    clear(
      folderSelect,
      h('option', { value: '' }, 'No folder'),
      list.map((f) => h('option', { value: f.id, selected: f.id === draft.folderId }, f.name)),
      h('option', { value: '__new' }, '+ New folder…'),
    );
  };
  fillFolders(folders);
  folderSelect.addEventListener('change', async () => {
    if (folderSelect.value !== '__new') {
      draft.folderId = folderSelect.value || null;
      return;
    }
    try {
      const created = await hooks.createFolder();
      if (created) {
        folders = created.folders;
        draft.folderId = created.id;
      }
    } catch (e) {
      toast(errText(e), 'error');
    }
    fillFolders(folders);
  });

  const favorite = h('input', { type: 'checkbox', checked: draft.favorite });
  favorite.addEventListener('change', () => (draft.favorite = favorite.checked));

  // Login section
  let loginSection: HTMLElement | false = false;
  if (draft.kind === Kind.Login) {
    const pw = input('ed-password', draft.password, (v) => (draft.password = v), { type: 'password', class: 'mono' });
    const showBtn: HTMLButtonElement = iconButton(Icons.eye, 'Show / hide', () => {
      pw.type = pw.type === 'password' ? 'text' : 'password';
      clear(showBtn, icon(pw.type === 'password' ? Icons.eye : Icons.eyeOff));
    }, 'inset');
    const genBtn = iconButton(Icons.refresh, 'Generate password', () =>
      generatorDialog((g) => {
        pw.value = g;
        draft.password = g;
        pw.type = 'text';
      }),
    );
    const uriList = h('div', { class: 'uri-list' });
    const renderUris = () => {
      clear(
        uriList,
        draft.uris.map((u, i) =>
          h(
            'div',
            { class: 'inline' },
            input(`ed-uri-${i}`, u, (v) => (draft.uris[i] = v), { type: 'url', placeholder: 'https://example.com', 'aria-label': `Website ${i + 1}` }),
            iconButton(Icons.x, 'Remove website', () => {
              draft.uris.splice(i, 1);
              renderUris();
            }),
          ),
        ),
        h(
          'button',
          {
            type: 'button',
            class: 'link',
            onclick: () => {
              draft.uris.push('');
              renderUris();
              (uriList.querySelector(`#ed-uri-${draft.uris.length - 1}`) as HTMLInputElement | null)?.focus();
            },
          },
          '+ Add website',
        ),
      );
    };
    renderUris();
    loginSection = h(
      'div',
      { class: 'card form-card' },
      field('Username', 'ed-username', input('ed-username', draft.username, (v) => (draft.username = v))),
      field('Password', 'ed-password', h('div', { class: 'inline' }, h('div', { class: 'input-wrap grow' }, pw, showBtn), genBtn)),
      field('Authenticator key (TOTP)', 'ed-totp', input('ed-totp', draft.totp, (v) => (draft.totp = v), { placeholder: 'otpauth://… or Base32 secret', class: 'mono' })),
      h('div', { class: 'field' }, h('label', null, 'Websites'), uriList),
    );
  }

  // Notes
  const notes = h('textarea', { id: 'ed-notes', rows: 5, value: draft.notes });
  notes.addEventListener('input', () => (draft.notes = notes.value));

  // Custom fields
  const fieldList = h('div', { class: 'custom-fields' });
  const renderFields = () => {
    clear(
      fieldList,
      draft.fields.map((f: EditField, i) => {
        if (f.kind === 3) return h('div', { class: 'inline muted small' }, `Linked field “${f.name}” (kept unchanged)`);
        const type = h('select', { 'aria-label': 'Field type' }, FIELD_TYPES.map(([v, l]) => h('option', { value: v, selected: v === f.kind }, l)));
        type.addEventListener('change', () => {
          f.kind = Number(type.value);
          if (f.kind === 2) f.value = f.value === 'true' ? 'true' : 'false';
          renderFields();
        });
        let valueEl: HTMLElement;
        if (f.kind === 2) {
          const cb = h('input', { type: 'checkbox', checked: f.value === 'true', 'aria-label': 'Value' });
          cb.addEventListener('change', () => (f.value = cb.checked ? 'true' : 'false'));
          valueEl = h('label', { class: 'check grow' }, cb, 'Checked');
        } else {
          valueEl = input(`ed-fv-${i}`, f.value, (v) => (f.value = v), { type: f.kind === 1 ? 'password' : 'text', placeholder: 'Value', 'aria-label': 'Value', class: 'grow' });
        }
        return h(
          'div',
          { class: 'inline' },
          input(`ed-fn-${i}`, f.name, (v) => (f.name = v), { placeholder: 'Name', 'aria-label': 'Field name', class: 'fname' }),
          valueEl,
          type,
          iconButton(Icons.x, 'Remove field', () => {
            draft.fields.splice(i, 1);
            renderFields();
          }),
        );
      }),
      h(
        'button',
        {
          type: 'button',
          class: 'link',
          onclick: () => {
            draft.fields.push({ name: '', value: '', kind: 0 });
            renderFields();
          },
        },
        '+ Add custom field',
      ),
    );
  };
  renderFields();

  const save = h('button', { type: 'submit', class: 'primary' }, isNew ? 'Create' : 'Save');
  const err = h('p', { class: 'error', role: 'alert' });
  const name = input('ed-name', draft.name, (v) => (draft.name = v), { required: true });

  const form = h(
    'form',
    { class: 'detail-scroll editor' },
    h('header', { class: 'detail-head' }, h('h2', null, isNew ? 'New item' : 'Edit item')),
    h(
      'div',
      { class: 'card form-card' },
      typeSelect && field('Type', 'ed-type', typeSelect),
      field('Name', 'ed-name', name),
      h('div', { class: 'inline' }, h('div', { class: 'grow' }, field('Folder', 'ed-folder', folderSelect)), h('label', { class: 'check' }, favorite, 'Favorite')),
    ),
    loginSection,
    h('div', { class: 'card form-card' }, field('Notes', 'ed-notes', notes)),
    h('div', { class: 'card form-card' }, h('div', { class: 'field' }, h('label', null, 'Custom fields'), fieldList)),
    err,
    h('div', { class: 'form-actions' }, h('button', { type: 'button', onclick: () => hooks.done() }, 'Cancel'), save),
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    err.textContent = '';
    busy(save, 'Saving…', async () => {
      try {
        const id = await api.saveItem(draft);
        toast(isNew ? 'Item created' : 'Item saved');
        hooks.done(id);
      } catch (ex) {
        err.textContent = errText(ex);
      }
    });
  });
  form.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') hooks.done();
  });
  clear(pane, form);
  name.focus();
}
