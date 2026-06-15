/* ============================================================
   cerberus-landing-enhanced.js — Advanced Motion Engine for Cerberus Product Page
   Layers on top of landing.js without breaking existing logic
   ============================================================ */

(function () {
  'use strict';

  // ── 1. PRELOADER ──
  const Preloader = {
    el: null, bar: null, progress: 0,
    init() {
      this.el = document.querySelector('.preloader');
      this.bar = document.querySelector('.preloader-bar-fill');
      if (!this.el || !this.bar) return;

      const tick = () => {
        if (this.progress < 85) {
          this.progress += Math.random() * 14;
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
          SmoothScroll.init();
        }, 400);
      });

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

  // ── 2. SMOOTH SCROLL ENGINE ──
  const SmoothScroll = {
    current: 0, target: 0, ease: 0.08, running: false,
    init() {
      this.running = true;
      this.target = window.scrollY;
      this.current = window.scrollY;
      window.addEventListener('scroll', () => { this.target = window.scrollY; }, { passive: true });
      this.animate();
    },
    animate() {
      if (!this.running) return;
      this.current += (this.target - this.current) * this.ease;
      Parallax.update(this.current);
      requestAnimationFrame(() => this.animate());
    }
  };

  // ── 3. PARALLAX ENGINE ──
  const Parallax = {
    elements: [],
    init() { this.elements = document.querySelectorAll('[data-parallax]'); },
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

  // ── 4. SCROLL-TRIGGERED REVEALS ──
  const ScrollReveal = {
    init() {
      const els = document.querySelectorAll('[data-reveal]');
      if (!els.length) return;
      const obs = new IntersectionObserver((entries) => {
        entries.forEach(e => {
          if (e.isIntersecting) {
            const d = e.target.dataset.revealDelay || 0;
            setTimeout(() => e.target.classList.add('revealed'), d * 100);
            obs.unobserve(e.target);
          }
        });
      }, { threshold: 0.12, rootMargin: '0px 0px -60px 0px' });
      els.forEach(el => obs.observe(el));
    }
  };

  // ── 5. KINETIC TYPOGRAPHY ──
  const KineticType = {
    init() {
      document.querySelectorAll('.kinetic-headline').forEach(h => {
        const text = h.textContent;
        h.innerHTML = '';
        text.split(' ').forEach((word, wi) => {
          const ws = document.createElement('span');
          ws.className = 'word';
          word.split('').forEach((c, ci) => {
            const cs = document.createElement('span');
            cs.className = 'char';
            cs.textContent = c;
            cs.style.transitionDelay = `${(wi * 4 + ci) * 0.03}s`;
            ws.appendChild(cs);
          });
          h.appendChild(ws);
          if (wi < text.split(' ').length - 1) {
            const sp = document.createElement('span');
            sp.innerHTML = '&nbsp;';
            sp.className = 'word';
            h.appendChild(sp);
          }
        });
      });

      const obs = new IntersectionObserver((entries) => {
        entries.forEach(e => {
          if (e.isIntersecting) { e.target.classList.add('revealed'); obs.unobserve(e.target); }
        });
      }, { threshold: 0.15 });
      document.querySelectorAll('.kinetic-headline').forEach(h => obs.observe(h));
    }
  };

  // ── 6. OVERLAY MENU ──
  const OverlayMenu = {
    init() {
      const toggle = document.querySelector('.menu-toggle');
      const menu = document.querySelector('.overlay-menu');
      if (!toggle || !menu) return;

      toggle.addEventListener('click', () => {
        toggle.classList.toggle('active');
        menu.classList.toggle('open');
        document.body.style.overflow = menu.classList.contains('open') ? 'hidden' : '';
      });

      menu.querySelectorAll('.overlay-menu-link').forEach(link => {
        link.addEventListener('click', () => {
          toggle.classList.remove('active');
          menu.classList.remove('open');
          document.body.style.overflow = '';
        });
      });

      document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape' && menu.classList.contains('open')) {
          toggle.classList.remove('active');
          menu.classList.remove('open');
          document.body.style.overflow = '';
        }
      });
    }
  };

  // ── 7. BENTO CARD GLOW ──
  const BentoGlow = {
    init() {
      document.querySelectorAll('.bento-card, .cap-card').forEach(card => {
        card.addEventListener('mousemove', (e) => {
          const r = card.getBoundingClientRect();
          card.style.setProperty('--bx', `${e.clientX - r.left}px`);
          card.style.setProperty('--by', `${e.clientY - r.top}px`);
        });
      });
    }
  };

  // ── 8. PROCESS TRACKER ──
  const ProcessTracker = {
    steps: [], progressFill: null,
    init() {
      this.steps = document.querySelectorAll('.process-step');
      this.progressFill = document.querySelector('.process-progress-fill');
      if (!this.steps.length) return;

      if (this.steps[0]) this.steps[0].classList.add('active');

      this.steps.forEach((step, i) => {
        step.addEventListener('click', () => {
          this.steps.forEach(s => s.classList.remove('active'));
          step.classList.add('active');
          this.updateProgressBar(i);
        });
      });

      const obs = new IntersectionObserver((entries) => {
        entries.forEach(e => { if (e.isIntersecting) this.autoCycle(); });
      }, { threshold: 0.3 });
      const sec = document.querySelector('.process-section');
      if (sec) obs.observe(sec);
    },
    updateProgressBar(idx) {
      if (!this.progressFill) return;
      this.progressFill.style.height = ((idx + 1) / this.steps.length * 100) + '%';
    },
    autoCycle() {
      let idx = 0;
      const iv = setInterval(() => {
        idx++;
        if (idx >= this.steps.length) { clearInterval(iv); return; }
        this.steps.forEach(s => s.classList.remove('active'));
        this.steps[idx].classList.add('active');
        this.updateProgressBar(idx);
      }, 2500);
    }
  };

  // ── 9. CUSTOM CURSOR ──
  const CustomCursor = {
    init() {
      const dot = document.querySelector('.cursor-dot');
      const outline = document.querySelector('.cursor-outline');
      const isHoverable = window.matchMedia('(hover: hover) and (pointer: fine)').matches;

      if (isHoverable && dot && outline) {
        document.body.classList.add('js-ready');
        window.addEventListener('mousemove', (e) => {
          dot.style.left = `${e.clientX}px`;
          dot.style.top = `${e.clientY}px`;
          outline.animate({ left: `${e.clientX}px`, top: `${e.clientY}px` }, { duration: 500, fill: 'forwards' });
        });

        document.querySelectorAll('a, button, .card, .bento-card, .cap-card, .process-step, .cta-button').forEach(el => {
          el.addEventListener('mouseenter', () => outline.classList.add('expand'));
          el.addEventListener('mouseleave', () => outline.classList.remove('expand'));
        });
      } else {
        if (dot) dot.style.display = 'none';
        if (outline) outline.style.display = 'none';
        document.body.style.cursor = 'auto';
      }
    }
  };

  // ── 10. MAGNETIC CURSOR ──
  const MagneticCursor = {
    init() {
      const isHoverable = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
      if (!isHoverable) return;

      document.querySelectorAll('.cta-button, .menu-toggle').forEach(el => {
        el.addEventListener('mousemove', (e) => {
          const r = el.getBoundingClientRect();
          const x = e.clientX - r.left - r.width / 2;
          const y = e.clientY - r.top - r.height / 2;
          el.style.transform = `translate(${x * 0.2}px, ${y * 0.2}px)`;
        });
        el.addEventListener('mouseleave', () => {
          el.style.transform = '';
          el.style.transition = 'transform 0.5s cubic-bezier(0.23, 1, 0.32, 1)';
          setTimeout(() => { el.style.transition = ''; }, 500);
        });
      });
    }
  };

  // ── 11. WEBGL NETWORK BACKGROUND ──
  const WebGLNetwork = {
    canvas: null, ctx: null, nodes: [], mouseX: 0, mouseY: 0, time: 0,
    init() {
      this.canvas = document.getElementById('webgl-network');
      if (!this.canvas) return;
      this.ctx = this.canvas.getContext('2d');
      if (!this.ctx) return;

      this.resize();
      window.addEventListener('resize', () => this.resize());

      for (let i = 0; i < 70; i++) {
        this.nodes.push({
          x: Math.random() * this.canvas.width - this.canvas.width / 2,
          y: Math.random() * this.canvas.height - this.canvas.height / 2,
          z: Math.random() * 400 - 200,
          vx: (Math.random() - 0.5) * 0.4,
          vy: (Math.random() - 0.5) * 0.4,
          vz: (Math.random() - 0.5) * 0.3,
          radius: Math.random() * 2 + 0.5,
          pulse: Math.random() * Math.PI * 2,
          type: Math.random() > 0.7 ? 'shield' : 'node'
        });
      }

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
      const p = 600, s = p / (p + z);
      return { x: x * s + this.canvas.width / 2, y: y * s + this.canvas.height / 2, scale: s };
    },
    animate() {
      if (!this.ctx) return;
      const ctx = this.ctx, w = this.canvas.width, h = this.canvas.height;
      this.time += 0.005;
      ctx.clearRect(0, 0, w, h);

      this.nodes.forEach(n => {
        n.x += n.vx + this.mouseX * 0.3;
        n.y += n.vy + this.mouseY * 0.3;
        n.z += n.vz;
        n.pulse += 0.02;
        const hw = w * 0.6, hh = h * 0.6;
        if (n.x < -hw) n.x = hw; if (n.x > hw) n.x = -hw;
        if (n.y < -hh) n.y = hh; if (n.y > hh) n.y = -hh;
        if (n.z < -200) n.z = 200; if (n.z > 200) n.z = -200;
      });

      // Connections
      for (let i = 0; i < this.nodes.length; i++) {
        const a = this.nodes[i], pa = this.project(a.x, a.y, a.z);
        for (let j = i + 1; j < this.nodes.length; j++) {
          const b = this.nodes[j], pb = this.project(b.x, b.y, b.z);
          const dist = Math.hypot(pa.x - pb.x, pa.y - pb.y);
          if (dist < 150) {
            const alpha = (1 - dist / 150) * 0.15 * pa.scale * pb.scale;
            const pulse = (Math.sin(this.time * 3 + i + j) + 1) / 2;
            ctx.beginPath(); ctx.moveTo(pa.x, pa.y); ctx.lineTo(pb.x, pb.y);
            ctx.strokeStyle = `rgba(88, 166, 255, ${alpha + pulse * 0.05})`;
            ctx.lineWidth = 0.5 * Math.min(pa.scale, pb.scale);
            ctx.stroke();
          }
        }
      }

      // Nodes
      this.nodes.forEach(n => {
        const p = this.project(n.x, n.y, n.z);
        const r = n.radius * p.scale + Math.sin(n.pulse) * 0.5;

        const grad = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, r * 4);
        if (n.type === 'shield') {
          grad.addColorStop(0, `rgba(167, 139, 250, ${0.6 * p.scale})`);
          grad.addColorStop(1, 'rgba(167, 139, 250, 0)');
        } else {
          grad.addColorStop(0, `rgba(88, 166, 255, ${0.4 * p.scale})`);
          grad.addColorStop(1, 'rgba(88, 166, 255, 0)');
        }
        ctx.beginPath(); ctx.arc(p.x, p.y, r * 4, 0, Math.PI * 2);
        ctx.fillStyle = grad; ctx.fill();

        ctx.beginPath(); ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
        ctx.fillStyle = n.type === 'shield'
          ? `rgba(167, 139, 250, ${0.9 * p.scale})`
          : `rgba(88, 166, 255, ${0.8 * p.scale})`;
        ctx.fill();
      });

      // Central shield
      const cx = w / 2 + this.mouseX * 30, cy = h / 2 + this.mouseY * 30;
      ctx.save();
      ctx.globalAlpha = 0.06 + Math.sin(this.time * 2) * 0.02;
      ctx.strokeStyle = '#58a6ff';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      const ss = 120 + Math.sin(this.time) * 10;
      ctx.moveTo(cx, cy - ss);
      ctx.bezierCurveTo(cx + ss, cy - ss * 0.6, cx + ss * 0.8, cy + ss * 0.3, cx, cy + ss);
      ctx.bezierCurveTo(cx - ss * 0.8, cy + ss * 0.3, cx - ss, cy - ss * 0.6, cx, cy - ss);
      ctx.stroke();
      ctx.restore();

      requestAnimationFrame(() => this.animate());
    }
  };

  // ── 12. PAGE TRANSITIONS ──
  const PageTransitions = {
    init() {
      const overlay = document.querySelector('.page-transition');
      if (!overlay) return;

      document.querySelectorAll('a[href]').forEach(link => {
        const href = link.getAttribute('href');
        if (!href || href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('http') || link.target === '_blank') return;
        link.addEventListener('click', (e) => {
          e.preventDefault();
          const content = document.querySelector('.page-content');
          if (content) content.classList.add('fading');
          overlay.classList.add('slide-in-up');
          setTimeout(() => { window.location.href = href; }, 500);
        });
      });
    }
  };

  // ── 13. COUNTER ANIMATION ──
  const CounterAnimation = {
    init() {
      const counters = document.querySelectorAll('[data-count]');
      if (!counters.length) return;
      const obs = new IntersectionObserver((entries) => {
        entries.forEach(e => {
          if (e.isIntersecting) { this.animate(e.target); obs.unobserve(e.target); }
        });
      }, { threshold: 0.5 });
      counters.forEach(c => obs.observe(c));
    },
    animate(el) {
      const target = parseFloat(el.dataset.count);
      const suffix = el.dataset.countSuffix || '';
      const prefix = el.dataset.countPrefix || '';
      const decimals = (target % 1 !== 0) ? 1 : 0;
      const start = performance.now();
      const update = (now) => {
        const progress = Math.min((now - start) / 2000, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = prefix + (target * eased).toFixed(decimals) + suffix;
        if (progress < 1) requestAnimationFrame(update);
      };
      requestAnimationFrame(update);
    }
  };

  // ── 14. BENTO CANVAS VISUALIZATION ──
  const BentoViz = {
    init() {
      const canvas = document.getElementById('bento-viz-canvas');
      if (!canvas) return;
      const ctx = canvas.getContext('2d');
      canvas.width = canvas.parentElement.offsetWidth;
      canvas.height = canvas.parentElement.offsetHeight;

      const rings = [];
      for (let i = 0; i < 5; i++) {
        rings.push({ radius: 40 + i * 28, speed: 0.005 + i * 0.002, angle: Math.random() * Math.PI * 2, dots: 8 + i * 4 });
      }

      const draw = () => {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        const cx = canvas.width / 2, cy = canvas.height / 2;

        rings.forEach((ring, ri) => {
          ring.angle += ring.speed;
          ctx.beginPath(); ctx.arc(cx, cy, ring.radius, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(88, 166, 255, ${0.06 + ri * 0.02})`; ctx.lineWidth = 1; ctx.stroke();

          for (let d = 0; d < ring.dots; d++) {
            const a = ring.angle + (d / ring.dots) * Math.PI * 2;
            ctx.beginPath(); ctx.arc(cx + Math.cos(a) * ring.radius, cy + Math.sin(a) * ring.radius, 2, 0, Math.PI * 2);
            ctx.fillStyle = ri % 2 === 0
              ? `rgba(88, 166, 255, ${0.5 + Math.sin(a + ring.angle) * 0.3})`
              : `rgba(167, 139, 250, ${0.5 + Math.sin(a + ring.angle) * 0.3})`;
            ctx.fill();
          }
        });

        ctx.save(); ctx.globalAlpha = 0.4; ctx.fillStyle = '#58a6ff';
        ctx.beginPath(); const ss = 20;
        ctx.moveTo(cx, cy - ss);
        ctx.bezierCurveTo(cx + ss, cy - ss * 0.5, cx + ss * 0.7, cy + ss * 0.3, cx, cy + ss);
        ctx.bezierCurveTo(cx - ss * 0.7, cy + ss * 0.3, cx - ss, cy - ss * 0.5, cx, cy - ss);
        ctx.fill(); ctx.restore();

        requestAnimationFrame(draw);
      };
      draw();

      window.addEventListener('resize', () => {
        canvas.width = canvas.parentElement.offsetWidth;
        canvas.height = canvas.parentElement.offsetHeight;
      });
    }
  };

  // ── 15. THREAT TICKER ──
  const ThreatTicker = {
    init() {
      const ticker = document.querySelector('.threat-ticker-inner');
      if (!ticker) return;
      const threats = [
        "CRITICAL: SQL Injection payload neutralized in /api/v2/users endpoint",
        "INFO: SAST scan completed — 0 critical vulnerabilities in build #2847",
        "WARNING: Suspicious dependency update detected in package-lock.json",
        "SUCCESS: XSS remediation patch auto-deployed to staging environment",
        "MONITOR: 847 injection payloads tested across 12 active endpoints",
        "ALERT: Hardcoded API key detected in commit 3fa8c2d — auto-masked",
        "INTEL: New CVE-2026-41882 matched against dependency tree — no impact"
      ];
      let html = '';
      [...threats, ...threats].forEach(t => {
        const level = t.split(':')[0];
        const content = t.substring(t.indexOf(':') + 1);
        html += `<span><i>[${level}]</i>${content}</span>`;
      });
      ticker.innerHTML = html;
    }
  };

  // ── INIT ──
  document.addEventListener('DOMContentLoaded', () => {
    document.body.style.overflow = 'hidden';
    Preloader.init();
    Parallax.init();
    ScrollReveal.init();
    KineticType.init();
    OverlayMenu.init();
    BentoGlow.init();
    ProcessTracker.init();
    CustomCursor.init();
    MagneticCursor.init();
    WebGLNetwork.init();
    PageTransitions.init();
    CounterAnimation.init();
    BentoViz.init();
    ThreatTicker.init();
  });

})();
