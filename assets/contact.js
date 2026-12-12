document.getElementById('contact')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const s = f.querySelector('.status');
  s.textContent = 'Sending...';
  s.style.color = 'var(--muted)';
  
  const formData = new FormData(f);
  formData.append("access_key", "b046e613-9676-4313-b7a4-1857e909d074");

  try {
    const response = await fetch("https://api.web3forms.com/submit", {
      method: "POST",
      body: formData
    });
    const data = await response.json();
    
    if (data.success) {
      s.textContent = '✓ Message sent successfully!';
      s.style.color = 'var(--green)';
      f.reset();
    } else {
      s.textContent = '✗ Error: ' + data.message;
      s.style.color = 'var(--red)';
    }
  } catch (error) {
    s.textContent = '✗ Connection error. Email me at w.zaremba2005@gmail.com';
    s.style.color = 'var(--red)';
  }
});
