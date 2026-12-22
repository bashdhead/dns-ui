import { $, ApiError, post, resetMyIPCheck, start } from '../common';

start(() => {
  const form = $<HTMLFormElement>('form'), u = $<HTMLInputElement>('u'), p = $<HTMLInputElement>('p');
  const otp = Array.from(document.querySelectorAll<HTMLInputElement>('#otp .input'));
  const showErr = (m: string) => { $('err-t').textContent = m; $('err').hidden = !m; };
  u.focus();
  $('pw-eye').addEventListener('click', () => { p.type = p.type === 'password' ? 'text' : 'password'; });
  otp.forEach((el, i) => {
    el.addEventListener('input', () => {
      const v = el.value.replace(/\D/g, '');
      if (v.length > 1) { // pasted code
        v.split('').slice(0, 6).forEach((d, j) => { if (otp[j]) otp[j].value = d; });
        if (v.length >= 6) form.requestSubmit(); else otp[Math.min(v.length, 5)].focus();
        return;
      }
      el.value = v;
      if (v && otp[i + 1]) otp[i + 1].focus();
      if (otp.every(x => x.value)) form.requestSubmit();
    });
    el.addEventListener('keydown', e => { if (e.key === 'Backspace' && !el.value && otp[i - 1]) otp[i - 1].focus(); });
  });
  form.addEventListener('submit', async e => {
    e.preventDefault();
    if (!u.value || !p.value) { showErr('Enter your username and password.'); return; }
    const btn = $('go'); btn.classList.add('busy');
    try {
      const r = await post<{ ok?: boolean; need_code?: boolean }>('login', { username: u.value, password: p.value, code: otp.map(x => x.value).join('') });
      if (r.need_code) { $('otp-row').hidden = false; showErr(''); otp[0].focus(); return; }
      resetMyIPCheck();
      location.href = './';
    } catch (err) {
      showErr(err instanceof ApiError ? err.message.charAt(0).toUpperCase() + err.message.slice(1) + '.' : String(err));
      otp.forEach(x => { x.value = ''; });
      if (!$('otp-row').hidden) otp[0].focus();
    } finally { btn.classList.remove('busy'); }
  });
}, { chrome: false });
