document.addEventListener('click', function(event) {
  const control = event.target.closest('[data-navigation]');
  if (control) {
    window.location.href = control.dataset.navigation;
  }
});
