// assets/js/framework.js - Logic for custom cursor, parallax, and card glow effects

document.addEventListener('DOMContentLoaded', () => {

    // 1. Custom Cursor Logic (Icomat style)
    const cursorDot = document.querySelector('.cursor-dot');
    const cursorOutline = document.querySelector('.cursor-outline');
    
    // Check if device supports hover (don't show custom cursor on mobile)
    const isHoverableDevice = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
    
    if (isHoverableDevice && cursorDot && cursorOutline) {
        document.body.classList.add('js-ready');
        window.addEventListener('mousemove', (e) => {
            const posX = e.clientX;
            const posY = e.clientY;
            
            // Dot follows instantly
            cursorDot.style.left = `${posX}px`;
            cursorDot.style.top = `${posY}px`;
            
            // Outline follows with a slight delay/smoothness via CSS transition or direct manipulation
            // Using animate for smoother performance than CSS transitions on position
            cursorOutline.animate({
                left: `${posX}px`,
                top: `${posY}px`
            }, { duration: 500, fill: "forwards" });
        });

        // Expand cursor on interactive elements
        const interactables = document.querySelectorAll('a, button, .feature-card');
        interactables.forEach(el => {
            el.addEventListener('mouseenter', () => {
                cursorOutline.classList.add('expand');
            });
            el.addEventListener('mouseleave', () => {
                cursorOutline.classList.remove('expand');
            });
        });
    } else {
        // Hide cursors if on mobile
        if(cursorDot) cursorDot.style.display = 'none';
        if(cursorOutline) cursorOutline.style.display = 'none';
        document.body.style.cursor = 'auto';
    }

    // 2. High-Tech Matrix / Data Stream Canvas Background
    const initMatrix = () => {
        const canvas = document.createElement('canvas');
        canvas.className = 'hero-canvas-overlay';
        const container = document.querySelector('.hero-video-container');
        if (!container) return;
        container.appendChild(canvas);
        const ctx = canvas.getContext('2d');

        let width = canvas.width = container.offsetWidth;
        let height = canvas.height = container.offsetHeight;

        const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$+-*/=%"\'#&_(),.;:?!\\|{}<>[]^~';
        const fontSize = 14;
        const columns = width / fontSize;
        const drops = [];

        for (let i = 0; i < columns; i++) {
            drops[i] = Math.random() * -100;
        }

        const draw = () => {
            ctx.fillStyle = 'rgba(0, 0, 0, 0.05)';
            ctx.fillRect(0, 0, width, height);
            
            for (let i = 0; i < drops.length; i++) {
                const text = characters.charAt(Math.floor(Math.random() * characters.length));
                // Alternate colors between indigo and cyan
                ctx.fillStyle = i % 2 === 0 ? '#6366f1' : '#06b6d4';
                ctx.font = `${fontSize}px monospace`;
                ctx.fillText(text, i * fontSize, drops[i] * fontSize);
                
                if (drops[i] * fontSize > height && Math.random() > 0.975) {
                    drops[i] = 0;
                }
                drops[i]++;
            }
        };

        window.addEventListener('resize', () => {
            width = canvas.width = container.offsetWidth;
            height = canvas.height = container.offsetHeight;
        });

        setInterval(draw, 33);
    };
    initMatrix();

    // 3. Ultra-Smooth Sliding Parallax for Hero Background & Elements
    const heroBg = document.querySelector('.hero-bg');
    const heroContent = document.querySelector('.hero-content');
    const heroVideo = document.querySelector('.hero-video-container');

    if (heroBg && heroContent) {
        window.addEventListener('mousemove', (e) => {
            const x = (e.clientX / window.innerWidth - 0.5);
            const y = (e.clientY / window.innerHeight - 0.5);
            
            // Dramatic sliding motion (The 'Sliding' effect)
            if (heroBg) heroBg.style.transform = `translate(${x * 120}px, ${y * 120}px) scale(1.15)`;
            if (heroContent) heroContent.style.transform = `translate(${x * -60}px, ${y * -60}px)`;
            if (heroVideo) heroVideo.style.transform = `translate(${x * 40}px, ${y * 40}px)`;
        });
    }

    // 3. Card Radial Glow Effect (Follows Mouse)
    const cards = document.querySelectorAll('.feature-card');
    cards.forEach(card => {
        card.addEventListener('mousemove', (e) => {
            const rect = card.getBoundingClientRect();
            const x = e.clientX - rect.left;
            const y = e.clientY - rect.top;
            
            // Set CSS variables for the pseudo-element glow
            card.style.setProperty('--mouse-x', `${x}px`);
            card.style.setProperty('--mouse-y', `${y}px`);
        });
    });

    // 4. Navbar Scroll Effect
    const navbar = document.querySelector('.navbar');
    window.addEventListener('scroll', () => {
        if (window.scrollY > 50) {
            navbar.style.padding = '0 4%';
            navbar.style.background = 'rgba(5, 5, 7, 0.9)';
            navbar.style.borderBottom = '1px solid rgba(255,255,255,0.1)';
        } else {
            navbar.style.padding = '0 4%';
            navbar.style.background = 'rgba(5, 5, 7, 0.7)';
            navbar.style.borderBottom = '1px solid rgba(255,255,255,0.05)';
        }
    });

    // 5. Scroll Animations & Sliding Reveals
    const observerOptions = { threshold: 0.15, rootMargin: '0px 0px -50px 0px' };
    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if(entry.isIntersecting) {
                entry.target.classList.add('active');
                if (!entry.target.classList.contains('slide-in')) {
                    entry.target.style.opacity = '1';
                    entry.target.style.transform = 'translateY(0)';
                }
            }
        });
    }, observerOptions);

    document.querySelectorAll('.feature-card, .section-header, .slide-in').forEach(el => {
        if (!el.classList.contains('slide-in')) {
            el.style.opacity = '0';
            el.style.transform = 'translateY(40px)';
            el.style.transition = 'all 0.8s cubic-bezier(0.2, 0.8, 0.2, 1)';
        }
        observer.observe(el);
    });

    // 6. Dynamic Threat Ticker Content
    const ticker = document.querySelector('.threat-ticker');
    if (ticker) {
        ticker.parentElement.style.animationDuration = '60s';
        const threats = [
            "CRITICAL: SQL Injection attempt blocked from 192.168.1.104",
            "INFO: AI Analysis detected suspicious pattern in CI/CD pipeline #884",
            "WARNING: Potential data exfiltration detected in Global E-Commerce workspace",
            "SUCCESS: Zero-day vulnerability remediated automatically by Cerberus AI",
            "INTEL: New Ransomware variant 'Cerberus-X' observed in the wild",
            "MONITOR: Real-time traffic analysis active across 4,200 endpoints",
            "ALERT: Unauthorized access attempt on sensitive HR database thwarted"
        ];
        
        let tickerHTML = '';
        // Duplicate for seamless loop
        [...threats, ...threats].forEach(t => {
            const level = t.split(':')[0];
            const content = t.split(':')[1];
            tickerHTML += `<span><i>[${level}]</i> ${content}</span>`;
        });
        ticker.innerHTML = tickerHTML;
    }

    // 7. Hero Headline Slider
    const headlines = [
        "Securing the Future of Enterprise AI.",
        "Autonomous Defense for Modern Workloads.",
        "AI-Powered Threat Detection & Response."
    ];
    const heroH1 = document.querySelector('.hero h1');
    if (heroH1) {
        let currentIdx = 0;
        setInterval(() => {
            heroH1.style.opacity = '0';
            heroH1.style.transform = 'translateX(20px)';
            setTimeout(() => {
                currentIdx = (currentIdx + 1) % headlines.length;
                heroH1.textContent = headlines[currentIdx];
                heroH1.style.opacity = '1';
                heroH1.style.transform = 'translateX(0)';
            }, 600);
        }, 5000);
        heroH1.style.transition = 'all 0.6s ease';
    }

    // 8. Procedural Hero Background (Grid + Points)
    const heroCanvas = document.getElementById('hero-canvas');
    if (heroCanvas) {
        const ctx = heroCanvas.getContext('2d');
        let w, h;
        const resize = () => {
            w = heroCanvas.width = window.innerWidth;
            h = heroCanvas.height = window.innerHeight;
        };
        resize();
        window.addEventListener('resize', resize);

        const nodes = [];
        for(let i=0; i<60; i++) {
            nodes.push({ 
                x: Math.random()*window.innerWidth, 
                y: Math.random()*window.innerHeight, 
                vx: (Math.random()-0.5)*0.3, 
                vy: (Math.random()-0.5)*0.3 
            });
        }

        const draw = () => {
            ctx.clearRect(0, 0, w, h);
            
            // Grid
            ctx.strokeStyle = 'rgba(99, 102, 241, 0.04)';
            ctx.lineWidth = 1;
            const step = 80;
            for(let x=0; x<w; x+=step) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
            for(let y=0; y<h; y+=step) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }

        // Dynamic Neural Network + DevSecOps Infinity Loop
        nodes.forEach((n, i) => {
            n.x += n.vx; n.y += n.vy;
            if(n.x<0 || n.x>w) n.vx*=-1;
            if(n.y<0 || n.y>h) n.vy*=-1;

            ctx.fillStyle = 'rgba(99, 102, 241, 0.3)';
            ctx.beginPath(); ctx.arc(n.x, n.y, 1.5, 0, Math.PI*2); ctx.fill();
            
            for(let j=i+1; j<nodes.length; j++){
                const n2 = nodes[j];
                const dist = Math.hypot(n.x-n2.x, n.y-n2.y);
                if(dist < 200) {
                    ctx.beginPath(); ctx.moveTo(n.x, n.y); ctx.lineTo(n2.x, n2.y);
                    ctx.strokeStyle = `rgba(99, 102, 241, ${0.12 * (1 - dist/200)})`;
                    ctx.stroke();
                }
            }
        });

        // The 'Real Life' DevSecOps Loop (Procedural)
        const time = Date.now() * 0.001;
        ctx.lineWidth = 4;
        ctx.shadowBlur = 20;
        ctx.shadowColor = '#06b6d4';
        ctx.strokeStyle = 'rgba(6, 182, 212, 0.4)';
        ctx.beginPath();
        for(let a=0; a<Math.PI*2; a+=0.1) {
            const r = 200 * Math.cos(a);
            const tx = w/2 + r * Math.cos(a + time);
            const ty = h/2 + r * Math.sin(2 * (a + time)) / 2;
            if(a===0) ctx.moveTo(tx, ty); else ctx.lineTo(tx, ty);
        }
        ctx.closePath();
        ctx.stroke();
        ctx.shadowBlur = 0;
            requestAnimationFrame(draw);
        };
        draw();
    }
});
