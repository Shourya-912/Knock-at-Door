document.querySelectorAll('[data-navigation]').forEach(function(button) {
  button.addEventListener('click', function() {
    window.location.href = button.dataset.navigation;
  });
});
