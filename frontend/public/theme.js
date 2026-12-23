// Blocking same-origin script so the first paint uses the selected palette.
try {
  const preference = localStorage.getItem('witness.theme');
  if (preference === 'light' || preference === 'dark') document.documentElement.dataset.theme = preference;
} catch {
  // CSS follows the system when storage is unavailable.
}
