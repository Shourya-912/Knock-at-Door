window.addEventListener('DOMContentLoaded', function () {
      const splash = document.querySelector('.splash');
      const home = document.querySelector('.home');
 
      // Animate splash logo in
      setTimeout(() => splash.classList.add('visible'), 100);
 
      // Splash animation duration (4s) + 1s pause = 5s
      setTimeout(() => {
        splash.classList.add('fade-out');
        home.classList.add('show');
      }, 5000);
    });
