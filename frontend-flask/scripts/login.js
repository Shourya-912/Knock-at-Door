const backButton = document.querySelector('[data-navigation]');
if (backButton) {
  backButton.addEventListener('click', function() {
    window.location.href = backButton.dataset.navigation;
  });
}
