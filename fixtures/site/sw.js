self.addEventListener('install', function () {
  fetch('/api/sw/version?client=pwa');
});
