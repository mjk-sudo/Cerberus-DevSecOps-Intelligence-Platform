// assets/js/landing.js - Interactive elements for the landing page
document.addEventListener('DOMContentLoaded', () => {
  
  // 1. Mouse Parallax Effect
  // Updates CSS custom properties based on cursor position for dynamic backgrounds
  const hero = document.querySelector('.hero-background');
  if (hero) {
    document.addEventListener('mousemove', (e) => {
      // Calculate normalized mouse coordinates (-1 to 1)
      const x = (e.clientX / window.innerWidth - 0.5) * 100; // Max 50px shift
      const y = (e.clientY / window.innerHeight - 0.5) * 100;
      
      // Update variables for CSS rendering
      hero.style.setProperty('--mouseX', `${x}px`);
      hero.style.setProperty('--mouseY', `${y}px`);
    });
  }

  // 2. Intersection Observer for Scroll Animations
  // Fades in cards sequentially as they enter the viewport
  const observerOptions = {
    root: null,
    rootMargin: '0px',
    threshold: 0.15 // Trigger when 15% visible
  };

  const observer = new IntersectionObserver((entries, obs) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        // Add class to trigger CSS animation
        entry.target.classList.add('visible');
        // Stop observing once animated
        obs.unobserve(entry.target);
      }
    });
  }, observerOptions);

  // Apply observer to all cards
  document.querySelectorAll('.card').forEach((card, index) => {
    // Add slight staggered delay based on index for grid items
    card.style.transitionDelay = `${index * 0.1}s`;
    observer.observe(card);
  });

});
