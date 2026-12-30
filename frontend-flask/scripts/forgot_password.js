const feedback = document.getElementById('reset-feedback');
    document.querySelectorAll('.reset-action').forEach((button) => {
      button.addEventListener('click', () => {
        feedback.textContent = button.dataset.message;
      });
    });
