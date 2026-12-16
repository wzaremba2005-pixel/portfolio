document.getElementById('yr')?.append(new Date().getFullYear());

const io = new IntersectionObserver(es => es.forEach(e => {
  if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
}), { threshold: 0.12 });
document.querySelectorAll('.reveal').forEach(n => io.observe(n));

const lb = document.getElementById('lightbox');
if(lb) {
    document.querySelectorAll('.cert-img[data-zoom]').forEach(d => {
      d.addEventListener('click', () => {
        lb.querySelector('img').src = d.dataset.zoom;
        lb.querySelector('img').alt = d.querySelector('img')?.alt || 'cert';
        lb.classList.add('on');
      });
    });
    lb.addEventListener('click', e => {
      if (e.target === lb || e.target.classList.contains('x')) lb.classList.remove('on');
    });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') lb.classList.remove('on'); });
}

async function decryptReport(encUrl, password) {
  const raw = new Uint8Array(await (await fetch(encUrl)).arrayBuffer());
  const salt = raw.slice(0, 16);
  const iv   = raw.slice(16, 28);
  const ct   = raw.slice(28);
  const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
    km, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
  );
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
  return new Blob([pt], { type: 'application/pdf' });
}

document.querySelectorAll('form[data-report]').forEach(form => {
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const status = form.querySelector('.status');
    const pw = form.querySelector('input[type=password]').value;
    status.textContent = 'Decrypting...';
    try {
      const blob = await decryptReport(form.dataset.report, pw);
      const url = URL.createObjectURL(blob);
      window.open(url, '_blank', 'noopener');
      status.textContent = '✓ Opened in new tab';
      status.style.color = 'var(--green)';
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch {
      status.textContent = '✗ Incorrect password or corrupted file';
      status.style.color = 'var(--red)';
    }
  });
});
document.getElementById('print-cv')?.addEventListener('click', () => window.print());

// Fallback dla obrazków certów, gdy plik nie istnieje
document.querySelectorAll('.cert-img img').forEach(img => {
  img.addEventListener('error', () => {
    img.style.display = 'none';
    const ph = img.nextElementSibling;
    if (ph) ph.style.display = 'flex';
  });
});
