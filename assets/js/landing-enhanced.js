/* ============================================================
   landing-enhanced.js — Advanced Motion & Interaction Engine
   Layers on top of framework.js without breaking existing logic
   ============================================================ */

(function () {
  'use strict';

  // ────────────────────────────────────────────────────────
  // 1. PRELOADER WITH PROGRESS SIMULATION
  // ────────────────────────────────────────────────────────
  const Preloader = {
    el: null,
    bar: null,
    progress: 0,

    init() {
      this.el = document.querySelector('.preloader');
      this.bar = document.querySelector('.preloader-bar-fill');
      if (!this.el || !this.bar) return;

      // Simulate loading progress
      const tick = () => {
        if (this.progress < 85) {
          this.progress += Math.random() * 12;
          this.bar.style.width = Math.min(this.progress, 85) + '%';
          requestAnimationFrame(tick);
        }
      };
      requestAnimationFrame(tick);

      window.addEventListener('load', () => {
        this.progress = 100;
        this.bar.style.width = '100%';
        setTimeout(() => {
          this.el.classList.add('done');
          document.body.style.overflow = '';
          // Initialize Lenis after preloader dismisses
          SmoothScroll.init();
        }, 400);
      });

      // Safety: dismiss after 4s even if load event never fires
      setTimeout(() => {
        if (!this.el.classList.contains('done')) {
          this.progress = 100;
          this.bar.style.width = '100%';
          setTimeout(() => {
            this.el.classList.add('done');
            document.body.style.overflow = '';
            SmoothScroll.init();
          }, 200);
        }
      }, 4000);
    }
  };

  // ────────────────────────────────────────────────────────
  // 2. SMOOTH SCROLLING ENGINE (Lenis-style)
  // ────────────────────────────────────────────────────────
  const SmoothScroll = {
    current: 0,
    target: 0,
    ease: 0.08,
    running: false,

    init() {
      // Use requestAnimationFrame-based smooth scrolling
      this.running = true;
      this.target = window.scrollY;
      this.current = window.scrollY;

      // Add parallax updates on scroll
      window.addEventListener('scroll', () => {
        this.target = window.scrollY;
      }, { passive: true });

      this.animate();
    },

    animate() {
      if (!this.running) return;

      this.current += (this.target - this.current) * this.ease;

      // Update parallax elements
      Parallax.update(this.current);

      // Update process tracker progress
      ProcessTracker.updateProgress();

      requestAnimationFrame(() => this.animate());
    }
  };

  // ────────────────────────────────────────────────────────
  // 3. PARALLAX ENGINE
  // ────────────────────────────────────────────────────────
  const Parallax = {
    elements: [],

    init() {
      this.elements = document.querySelectorAll('[data-parallax]');
    },

    update(scrollY) {
      this.elements.forEach(el => {
        const speed = parseFloat(el.dataset.parallax) || 0.1;
        const rect = el.getBoundingClientRect();
        const centerY = rect.top + rect.height / 2;
        const offset = (window.innerHeight / 2 - centerY) * speed;
        el.style.transform = `translateY(${offset}px)`;
      });
    }
  };

  // ────────────────────────────────────────────────────────
  // 4. SCROLL-TRIGGERED REVEAL SYSTEM
  // ────────────────────────────────────────────────────────
  const ScrollReveal = {
    init() {
      const elements = document.querySelectorAll('[data-reveal]');
      if (elements.length === 0) return;

      const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            const delay = entry.target.dataset.revealDelay || 0;
            setTimeout(() => {
              entry.target.classList.add('revealed');
            }, delay * 100);
            observer.unobserve(entry.target);
          }
        });
      }, {
        threshold: 0.12,
        rootMargin: '0px 0px -60px 0px'
      });

      elements.forEach(el => observer.observe(el));
    }
  };

  // ────────────────────────────────────────────────────────
  // 5. KINETIC TYPOGRAPHY
  // ────────────────────────────────────────────────────────
  const KineticType = {
    init() {
      const headlines = document.querySelectorAll('.kinetic-headline');
      headlines.forEach(h => {
        const text = h.textContent;
        h.innerHTML = '';
        const words = text.split(' ');
        words.forEach((word, wi) => {
          const wordSpan = document.createElement('span');
          wordSpan.className = 'word';
          word.split('').forEach((char, ci) => {
            const charSpan = document.createElement('span');
            charSpan.className = 'char';
            charSpan.textContent = char;
            charSpan.style.transitionDelay = `${(wi * 4 + ci) * 0.03}s`;
            wordSpan.appendChild(charSpan);
          });
          h.appendChild(wordSpan);
          if (wi < words.length - 1) {
            const space = document.createElement('span');
            space.innerHTML = '&nbsp;';
            space.className = 'word';
            h.appendChild(space);
          }
        });
      });

      // Observe kinetic headlines
      const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            entry.target.classList.add('revealed');
            observer.unobserve(entry.target);
          }
        });
      }, { threshold: 0.15 });

      headlines.forEach(h => observer.observe(h));
    }
  };

  // ────────────────────────────────────────────────────────
  // 6. FULL-SCREEN OVERLAY MENU
  // ────────────────────────────────────────────────────────
  const OverlayMenu = {
    toggle: null,
    menu: null,

    init() {
      this.toggle = document.querySelector('.menu-toggle');
      this.menu = document.querySelector('.overlay-menu');
      if (!this.toggle || !this.menu) return;

      this.toggle.addEventListener('click', () => {
        this.toggle.classList.toggle('active');
        this.menu.classList.toggle('open');
        document.body.style.overflow = this.menu.classList.contains('open') ? 'hidden' : '';
      });

      // Close on link click
      this.menu.querySelectorAll('.overlay-menu-link').forEach(link => {
        link.addEventListener('click', () => {
          this.toggle.classList.remove('active');
          this.menu.classList.remove('open');
          document.body.style.overflow = '';
        });
      });

      // Close on Escape
      document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && this.menu.classList.contains('open')) {
          this.toggle.classList.remove('active');
          this.menu.classList.remove('open');
          document.body.style.overflow = '';
        }
      });
    }
  };

  // ────────────────────────────────────────────────────────
  // 7. BENTO CARD HOVER GLOW
  // ────────────────────────────────────────────────────────
  const BentoGlow = {
    init() {
      document.querySelectorAll('.bento-card, .cap-card').forEach(card => {
        card.addEventListener('mousemove', (e) => {
          const rect = card.getBoundingClientRect();
          card.style.setProperty('--bx', `${e.clientX - rect.left}px`);
          card.style.setProperty('--by', `${e.clientY - rect.top}px`);
        });
      });
    }
  };

  // ────────────────────────────────────────────────────────
  // 8. PROCESS TRACKER (Accordion + Progress)
  // ────────────────────────────────────────────────────────
  const ProcessTracker = {
    steps: [],
    progressFill: null,

    init() {
      this.steps = document.querySelectorAll('.process-step');
      this.progressFill = document.querySelector('.process-progress-fill');
      if (this.steps.length === 0) return;

      // Set first step active by default
      if (this.steps[0]) this.steps[0].classList.add('active');

      this.steps.forEach((step, i) => {
        step.addEventListener('click', () => {
          this.steps.forEach(s => s.classList.remove('active'));
          step.classList.add('active');
          this.updateProgressBar(i);
        });
      });

      // Auto-cycle on scroll visibility
      const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            this.autoCycle();
          }
        });
      }, { threshold: 0.3 });

      const section = document.querySelector('.process-section');
      if (section) observer.observe(section);
    },

    updateProgressBar(activeIndex) {
      if (!this.progressFill) return;
      const pct = ((activeIndex + 1) / this.steps.length) * 100;
      this.progressFill.style.height = pct + '%';
    },

    updateProgress() {
      // Called on smooth scroll tick - updates sticky behavior naturally
    },

    autoCycle() {
      let idx = 0;
      const interval = setInterval(() => {
        idx++;
        if (idx >= this.steps.length) {
          clearInterval(interval);
          return;
        }
        this.steps.forEach(s => s.classList.remove('active'));
        this.steps[idx].classList.add('active');
        this.updateProgressBar(idx);
      }, 2500);
    }
  };

  // ────────────────────────────────────────────────────────
  // 9. MAGNETIC CURSOR EFFECT
  // ────────────────────────────────────────────────────────
  const MagneticCursor = {
    init() {
      const isHoverable = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
      if (!isHoverable) return;

      document.querySelectorAll('.btn-primary, .btn-outline, .magnetic-wrap').forEach(el => {
        el.addEventListener('mousemove', (e) => {
          const rect = el.getBoundingClientRect();
          const x = e.clientX - rect.left - rect.width / 2;
          const y = e.clientY - rect.top - rect.height / 2;
          el.style.transform = `translate(${x * 0.25}px, ${y * 0.25}px)`;
        });

        el.addEventListener('mouseleave', () => {
          el.style.transform = '';
          el.style.transition = 'transform 0.5s cubic-bezier(0.23, 1, 0.32, 1)';
          setTimeout(() => { el.style.transition = ''; }, 500);
        });
      });
    }
  };

  // ────────────────────────────────────────────────────────
  // 10. INTERACTIVE 3D WEBGL NETWORK VISUALIZATION
  // ────────────────────────────────────────────────────────
  const WebGLNetwork = {
    canvas: null,
    gl: null,
    nodes: [],
    edges: [],
    mouseX: 0,
    mouseY: 0,
    time: 0,

    init() {
      this.canvas = document.getElementById('webgl-network');
      if (!this.canvas) return;

      // Fall back to 2D canvas for wider compatibility but with 3D-like visuals
      const ctx = this.canvas.getContext('2d');
      if (!ctx) return;

      this.ctx = ctx;
      this.resize();
      window.addEventListener('resize', () => this.resize());

      // Create network nodes
      for (let i = 0; i < 80; i++) {
        this.nodes.push({
          x: Math.random() * this.canvas.width,
          y: Math.random() * this.canvas.height,
          z: Math.random() * 400 - 200,
          vx: (Math.random() - 0.5) * 0.4,
          vy: (Math.random() - 0.5) * 0.4,
          vz: (Math.random() - 0.5) * 0.3,
          radius: Math.random() * 2 + 0.5,
          pulse: Math.random() * Math.PI * 2,
          type: Math.random() > 0.7 ? 'shield' : 'node'
        });
      }

      // Track mouse
      window.addEventListener('mousemove', (e) => {
        this.mouseX = (e.clientX / window.innerWidth - 0.5) * 2;
        this.mouseY = (e.clientY / window.innerHeight - 0.5) * 2;
      });

      this.animate();
    },

    resize() {
      if (!this.canvas) return;
      this.canvas.width = window.innerWidth;
      this.canvas.height = window.innerHeight;
    },

    project(x, y, z) {
      const perspective = 600;
      const scale = perspective / (perspective + z);
      return {
        x: x * scale + this.canvas.width / 2,
        y: y * scale + this.canvas.height / 2,
        scale: scale
      };
    },

    animate() {
      if (!this.ctx) return;
      const ctx = this.ctx;
      const w = this.canvas.width;
      const h = this.canvas.height;
      this.time += 0.005;

      ctx.clearRect(0, 0, w, h);

      // Update nodes
      this.nodes.forEach(n => {
        n.x += n.vx + this.mouseX * 0.3;
        n.y += n.vy + this.mouseY * 0.3;
        n.z += n.vz;
        n.pulse += 0.02;

        // Wrap around
        const hw = w * 0.6;
        const hh = h * 0.6;
        if (n.x < -hw) n.x = hw;
        if (n.x > hw) n.x = -hw;
        if (n.y < -hh) n.y = hh;
        if (n.y > hh) n.y = -hh;
        if (n.z < -200) n.z = 200;
        if (n.z > 200) n.z = -200;
      });

      // Draw connections
      for (let i = 0; i < this.nodes.length; i++) {
        const a = this.nodes[i];
        const pa = this.project(a.x, a.y, a.z);

        for (let j = i + 1; j < this.nodes.length; j++) {
          const b = this.nodes[j];
          const pb = this.project(b.x, b.y, b.z);
          const dist = Math.hypot(pa.x - pb.x, pa.y - pb.y);

          if (dist < 150) {
            const alpha = (1 - dist / 150) * 0.15 * pa.scale * pb.scale;
            ctx.beginPath();
            ctx.moveTo(pa.x, pa.y);
            ctx.lineTo(pb.x, pb.y);

            // Data flow pulse
            const pulse = (Math.sin(this.time * 3 + i + j) + 1) / 2;
            ctx.strokeStyle = `rgba(99, 102, 241, ${alpha + pulse * 0.05})`;
            ctx.lineWidth = 0.5 * Math.min(pa.scale, pb.scale);
            ctx.stroke();
          }
        }
      }

      // Draw nodes
      this.nodes.forEach(n => {
        const p = this.project(n.x, n.y, n.z);
        const baseRadius = n.radius * p.scale;
        const pulseR = baseRadius + Math.sin(n.pulse) * 0.5;

        // Outer glow
        const grad = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, pulseR * 4);
        if (n.type === 'shield') {
          grad.addColorStop(0, `rgba(6, 182, 212, ${0.6 * p.scale})`);
          grad.addColorStop(1, 'rgba(6, 182, 212, 0)');
        } else {
          grad.addColorStop(0, `rgba(99, 102, 241, ${0.4 * p.scale})`);
          grad.addColorStop(1, 'rgba(99, 102, 241, 0)');
        }
        ctx.beginPath();
        ctx.arc(p.x, p.y, pulseR * 4, 0, Math.PI * 2);
        ctx.fillStyle = grad;
        ctx.fill();

        // Core dot
        ctx.beginPath();
        ctx.arc(p.x, p.y, pulseR, 0, Math.PI * 2);
        ctx.fillStyle = n.type === 'shield'
          ? `rgba(6, 182, 212, ${0.9 * p.scale})`
          : `rgba(99, 102, 241, ${0.8 * p.scale})`;
        ctx.fill();
      });

      // Draw central shield shape
      const cx = w / 2 + this.mouseX * 30;
      const cy = h / 2 + this.mouseY * 30;
      ctx.save();
      ctx.globalAlpha = 0.06 + Math.sin(this.time * 2) * 0.02;
      ctx.strokeStyle = '#6366f1';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      const shieldSize = 120 + Math.sin(this.time) * 10;
      ctx.moveTo(cx, cy - shieldSize);
      ctx.bezierCurveTo(cx + shieldSize, cy - shieldSize * 0.6, cx + shieldSize * 0.8, cy + shieldSize * 0.3, cx, cy + shieldSize);
      ctx.bezierCurveTo(cx - shieldSize * 0.8, cy + shieldSize * 0.3, cx - shieldSize, cy - shieldSize * 0.6, cx, cy - shieldSize);
      ctx.stroke();
      ctx.restore();

      requestAnimationFrame(() => this.animate());
    }
  };

  // ────────────────────────────────────────────────────────
  // 11. FLUID PAGE TRANSITIONS (SPA-feel)
  // ────────────────────────────────────────────────────────
  const PageTransitions = {
    overlay: null,

    init() {
      this.overlay = document.querySelector('.page-transition');
      if (!this.overlay) return;

      // Intercept internal link clicks
      document.querySelectorAll('a[href]').forEach(link => {
        const href = link.getAttribute('href');
        // Only intercept same-origin full page navigations
        if (!href || href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('http') || link.target === '_blank') return;

        link.addEventListener('click', (e) => {
          e.preventDefault();
          this.navigateTo(href);
        });
      });
    },

    navigateTo(url) {
      const content = document.querySelector('.page-content');
      if (content) content.classList.add('fading');

      this.overlay.classList.add('slide-in-up');

      setTimeout(() => {
        window.location.href = url;
      }, 500);
    }
  };

  // ────────────────────────────────────────────────────────
  // 12. COUNTER ANIMATION (for stat values)
  // ────────────────────────────────────────────────────────
  const CounterAnimation = {
    init() {
      const counters = document.querySelectorAll('[data-count]');
      if (counters.length === 0) return;

      const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            this.animateCounter(entry.target);
            observer.unobserve(entry.target);
          }
        });
      }, { threshold: 0.5 });

      counters.forEach(c => observer.observe(c));
    },

    animateCounter(el) {
      const target = parseFloat(el.dataset.count);
      const suffix = el.dataset.countSuffix || '';
      const prefix = el.dataset.countPrefix || '';
      const decimals = (target % 1 !== 0) ? 1 : 0;
      const duration = 2000;
      const start = performance.now();

      const update = (now) => {
        const elapsed = now - start;
        const progress = Math.min(elapsed / duration, 1);
        // Ease out cubic
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = target * eased;
        el.textContent = prefix + current.toFixed(decimals) + suffix;

        if (progress < 1) {
          requestAnimationFrame(update);
        }
      };
      requestAnimationFrame(update);
    }
  };

  // ────────────────────────────────────────────────────────
  // 13. BENTO VISUAL CANVAS (Threat Shield mini-viz)
  // ────────────────────────────────────────────────────────
  const BentoViz = {
    init() {
      const canvas = document.getElementById('bento-viz-canvas');
      if (!canvas) return;
      const ctx = canvas.getContext('2d');
      canvas.width = canvas.parentElement.offsetWidth;
      canvas.height = canvas.parentElement.offsetHeight;

      const rings = [];
      for (let i = 0; i < 5; i++) {
        rings.push({
          radius: 40 + i * 28,
          speed: 0.005 + i * 0.002,
          angle: Math.random() * Math.PI * 2,
          dots: Math.floor(8 + i * 4)
        });
      }

      const draw = () => {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        const cx = canvas.width / 2;
        const cy = canvas.height / 2;

        rings.forEach((ring, ri) => {
          ring.angle += ring.speed;

          // Draw ring
          ctx.beginPath();
          ctx.arc(cx, cy, ring.radius, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(99, 102, 241, ${0.06 + ri * 0.02})`;
          ctx.lineWidth = 1;
          ctx.stroke();

          // Draw dots on ring
          for (let d = 0; d < ring.dots; d++) {
            const a = ring.angle + (d / ring.dots) * Math.PI * 2;
            const dx = cx + Math.cos(a) * ring.radius;
            const dy = cy + Math.sin(a) * ring.radius;

            ctx.beginPath();
            ctx.arc(dx, dy, 2, 0, Math.PI * 2);
            ctx.fillStyle = ri % 2 === 0
              ? `rgba(99, 102, 241, ${0.5 + Math.sin(a + ring.angle) * 0.3})`
              : `rgba(6, 182, 212, ${0.5 + Math.sin(a + ring.angle) * 0.3})`;
            ctx.fill();
          }
        });

        // Center shield
        ctx.save();
        ctx.globalAlpha = 0.4;
        ctx.fillStyle = '#6366f1';
        ctx.beginPath();
        const ss = 20;
        ctx.moveTo(cx, cy - ss);
        ctx.bezierCurveTo(cx + ss, cy - ss * 0.5, cx + ss * 0.7, cy + ss * 0.3, cx, cy + ss);
        ctx.bezierCurveTo(cx - ss * 0.7, cy + ss * 0.3, cx - ss, cy - ss * 0.5, cx, cy - ss);
        ctx.fill();
        ctx.restore();

        requestAnimationFrame(draw);
      };
      draw();

      window.addEventListener('resize', () => {
        canvas.width = canvas.parentElement.offsetWidth;
        canvas.height = canvas.parentElement.offsetHeight;
      });
    }
  };

  // ────────────────────────────────────────────────────────
  // INITIALIZATION
  // ────────────────────────────────────────────────────────
  document.addEventListener('DOMContentLoaded', () => {
    // Preloader blocks scroll initially
    document.body.style.overflow = 'hidden';
    Preloader.init();

    // Initialize all modules (these don't depend on scroll)
    Parallax.init();
    ScrollReveal.init();
    KineticType.init();
    OverlayMenu.init();
    BentoGlow.init();
    ProcessTracker.init();
    MagneticCursor.init();
    WebGLNetwork.init();
    PageTransitions.init();
    CounterAnimation.init();
    BentoViz.init();
  });

})();
