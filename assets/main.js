document.documentElement.classList.remove('no-js');
if (!('IntersectionObserver' in window)) {
  document.documentElement.classList.add('no-io');
} else {
  const io = new IntersectionObserver(es => es.forEach(e => {
    if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
  }), { threshold: 0.12 });
  document.querySelectorAll('.reveal').forEach(n => io.observe(n));
}
// reszta (lightbox, raporty, rok) — bez zmian
document.getElementById('yr')?.append(new Date().getFullYear());
