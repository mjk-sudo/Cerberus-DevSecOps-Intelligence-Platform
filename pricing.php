<?php
// pricing.php — Enterprise Subscriptions
require_once __DIR__ . '/core/Auth.php';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pricing · SecGen Security</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/framework.css">
    <style>
        .pricing-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 40px;
            max-width: 1200px;
            margin: 60px auto;
            padding: 0 4%;
        }
        .pricing-card {
            background: var(--bg-card);
            border: 1px solid var(--border-subtle);
            border-radius: 24px;
            padding: 40px;
            text-align: center;
            backdrop-filter: blur(20px);
            transition: transform 0.3s, border-color 0.3s;
        }
        .pricing-card:hover {
            transform: translateY(-10px);
            border-color: var(--accent-primary);
        }
        .pricing-card.featured {
            border-color: var(--accent-primary);
            box-shadow: 0 0 30px var(--accent-glow);
            transform: scale(1.05);
        }
        .pricing-card.featured:hover { transform: scale(1.05) translateY(-10px); }
        .price {
            font-size: 3.5rem;
            font-weight: 800;
            color: #fff;
            margin: 20px 0;
        }
        .duration { color: var(--text-muted); font-size: 1.1rem; }
        .features-list {
            list-style: none;
            margin: 30px 0;
            text-align: left;
            color: var(--text-muted);
        }
        .features-list li {
            margin-bottom: 12px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .features-list svg { width: 20px; height: 20px; fill: var(--accent-primary); }

        @media (max-width: 768px) {
            .pricing-grid { gap: 24px; padding: 0 16px; margin: 40px auto; }
            .pricing-card { padding: 28px; border-radius: 18px; }
            .pricing-card.featured { transform: none; }
            .pricing-card.featured:hover { transform: translateY(-10px); }
            .price { font-size: 2.5rem; }
        }
        @media (max-width: 480px) {
            .pricing-card { padding: 24px; }
            .price { font-size: 2.2rem; }
            .features-list li { font-size: 0.9rem; }
        }
    </style>
</head>
<body>
    <div class="cursor-dot"></div>
    <div class="cursor-outline"></div>

    <nav class="navbar">
        <a href="index.php" class="nav-brand">
            <svg viewBox="0 0 24 24" width="28" height="28" fill="#6366f1"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
            SECGEN SECURITY
        </a>
        <div class="nav-actions">
            <a href="login.php" class="btn-primary">Customer Portal</a>
        </div>
    </nav>

    <section class="hero" style="min-height: 50vh;">
        <div class="hero-video-container">
            <img src="assets/img/hero_8k.jpg" alt="8k Cinematic SOC">
            <div class="hero-overlay"></div>
        </div>
        <div class="hero-bg"></div>
        <div class="hero-content">
            <div class="hero-chip">TRANSPARENT LICENSING</div>
            <h1>Enterprise Security for every scale.</h1>
            <p>Deploy professional-grade DevSecOps intelligence today. Choose the license duration that fits your project lifecycle.</p>
        </div>
    </section>

    <div class="pricing-grid">
        <!-- 7 Days -->
        <div class="pricing-card">
            <h3>Trial License</h3>
            <div class="price">$49<span class="duration">/7 days</span></div>
            <p>Perfect for one-off security audits or pentest engagements.</p>
            <ul class="features-list">
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> Full DAST/SAST Engine</li>
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> AI Auto-Remediation</li>
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> Up to 3 Projects</li>
            </ul>
            <a href="checkout.php?plan=trial" class="btn-outline" style="display:block; width:100%; text-align:center;">Purchase License</a>
        </div>

        <!-- 1 Month (Featured) -->
        <div class="pricing-card featured">
            <div class="hero-chip" style="margin-bottom: 10px; font-size: 0.7rem;">MOST POPULAR</div>
            <h3>Monthly License</h3>
            <div class="price">$149<span class="duration">/1 month</span></div>
            <p>Standard CI/CD pipeline integration for active development sprints.</p>
            <ul class="features-list">
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> Everything in Trial</li>
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> Unlimited Projects</li>
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> CI/CD Pipeline API Access</li>
            </ul>
            <a href="checkout.php?plan=monthly" class="btn-primary" style="display:block; width:100%; text-align:center;">Purchase License</a>
        </div>

        <!-- 3 Months -->
        <div class="pricing-card">
            <h3>Quarterly License</h3>
            <div class="price">$399<span class="duration">/3 months</span></div>
            <p>Extended protection for long-term deployments and compliance monitoring.</p>
            <ul class="features-list">
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> Everything in Monthly</li>
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> Priority Email Support</li>
                <li><svg viewBox="0 0 24 24"><path d="M9 16.17L4.83 12l-1.42 1.41L9 19 21 7l-1.41-1.41z"/></svg> Compliance Reporting</li>
            </ul>
            <a href="checkout.php?plan=quarterly" class="btn-outline" style="display:block; width:100%; text-align:center;">Purchase License</a>
        </div>
    </div>

    <script src="assets/js/framework.js"></script>
</body>
</html>
