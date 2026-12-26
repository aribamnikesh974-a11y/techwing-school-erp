const msg = document.getElementById('msg');
const forms = [...document.forms];

async function api(path, body) {
  const res = await fetch('/api/' + path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Request failed (' + res.status + ')');
  return data;
}

forms.forEach(form => {
  const go = form.querySelector('.go');
  const data = () => Object.fromEntries(new FormData(form));
  const run = async fn => {
    msg.textContent = '';
    try { await fn(); } catch (e) { msg.textContent = e.message; }
  };
  form.querySelector('.send').onclick = () => run(async () => {
    if (form.id === 'register' && data().password !== data().confirm) throw new Error('Passwords do not match');
    await api('otp/send', {...data(), purpose: form.id});
    msg.textContent = 'OTP sent';
  });
  form.querySelector('.verify').onclick = () => run(async () => {
    await api('otp/verify', {...data(), purpose: form.id});
    go.disabled = false;
    msg.textContent = 'OTP verified';
  });
  form.querySelector('.swap').onclick = () => {
    forms.forEach(f => f.hidden = !f.hidden);
    msg.textContent = '';
  };
  form.onsubmit = e => {
    e.preventDefault();
    run(async () => {
      const r = await api(form.id, data());
      if (form.id === 'register') {
        form.reset();
        go.disabled = true;
        forms.forEach(f => f.hidden = f.id !== 'login');
        msg.textContent = r.status === 'active' ? 'Registered. Please log in.' : 'Registered. Wait for Admin approval.';
        window.scrollTo(0, 0);
      }
      else location.href = r.role === 'Teacher' ? '/punch' : '/dashboard';
    });
  };
});