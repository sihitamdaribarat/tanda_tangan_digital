// Pembantu DOM kecil. Semua teks masuk sebagai text node, sehingga isi berkas tanda
// tangan atau nama di direktori tidak pernah diproses sebagai HTML.

import { InputError } from './crypto-core.js';

export const $ = (id) => document.getElementById(id);

export function h(tag, props = {}, ...children) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value == null) continue;
    if (name.startsWith('on')) element.addEventListener(name.slice(2), value);
    else element.setAttribute(name, value);
  }
  element.append(...children.flat(Infinity).filter((child) => child != null && child !== false));
  return element;
}

export function download(fileName, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/octet-stream' }));
  h('a', { href: url, download: fileName }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function setMessage(element, text) {
  element.textContent = text ?? '';
  element.hidden = !text;
}

export function errorText(error) {
  if (error instanceof InputError) return error.message;
  if (error?.name === 'NotReadableError' || error?.name === 'NotFoundError') {
    return 'Berkas berubah atau dipindahkan sejak dipilih. Pilih ulang berkasnya.';
  }
  console.error(error);
  return 'Terjadi kesalahan yang tidak terduga. Coba lagi.';
}

const formatSize = (bytes) => {
  const [value, unit] = bytes < 1024 ? [bytes, 'byte'] : bytes < 1024 ** 2 ? [bytes / 1024, 'KB'] : [bytes / 1024 ** 2, 'MB'];
  return `${value.toLocaleString('id-ID', { maximumFractionDigits: 1 })} ${unit}`;
};

/**
 * Mengubah <input type="file"> menjadi bidang pilih-atau-seret. Berkas terpilih disimpan
 * di sini, bukan di input, supaya berkas yang sama bisa dipilih ulang setelah diedit.
 */
export function fileField(id, { placeholder = 'atau seret berkas ke sini', onChange = () => {} } = {}) {
  const input = $(id);
  const action = h('span', { class: 'drop-action' }, 'Pilih berkas');
  const text = h('span', { class: 'drop-text' }, placeholder);
  const drop = h('label', { class: 'drop', for: id }, action, text);
  input.classList.add('visually-hidden');
  input.after(drop);

  const field = {
    file: null,
    show(message, filled) {
      text.textContent = message ?? placeholder;
      drop.classList.toggle('filled', Boolean(filled));
      action.textContent = filled ? 'Ganti' : 'Pilih berkas';
    },
    set(file) {
      field.file = file;
      field.show(file && `${file.name} (${formatSize(file.size)})`, file);
      onChange(file);
    },
  };

  input.addEventListener('change', () => {
    const [file] = input.files;
    input.value = '';
    if (file) field.set(file);
  });
  for (const type of ['dragenter', 'dragover']) {
    drop.addEventListener(type, (event) => {
      event.preventDefault();
      drop.classList.add('over');
    });
  }
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (event) => {
    event.preventDefault();
    drop.classList.remove('over');
    const [file] = event.dataTransfer.files;
    if (file) field.set(file);
  });
  return field;
}

/** Menjalankan aksi formulir: cegah klik ganda dan tampilkan kesalahan di tempatnya. */
export function onSubmit(form, action) {
  const button = form.querySelector('[type="submit"]');
  const error = form.querySelector('.error');
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    setMessage(error, null);
    try {
      await action();
    } catch (reason) {
      setMessage(error, errorText(reason));
    } finally {
      button.disabled = false;
    }
  });
  return { setError: (text) => setMessage(error, text) };
}
