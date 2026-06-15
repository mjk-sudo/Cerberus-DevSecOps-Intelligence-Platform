<?php
// index.php — Generic Corporate Umbrella Homepage
require_once __DIR__ . '/core/Auth.php';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecGen Security Framework</title>
    <meta name="description" content="SecGen Security — Enterprise-grade autonomous cybersecurity platform. Deploy AI-powered DAST, SAST, and endpoint protection with millisecond response times.">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/framework.css">
    <link rel="stylesheet" href="assets/css/landing-enhanced.css">
</head>
<body>
    <!-- ═══ PRELOADER ═══ -->
    <div class="preloader" id="preloader">
        <div class="preloader-logo">
            <svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
        </div>
        <div class="preloader-bar-track">
            <div class="preloader-bar-fill" id="preloader-bar"></div>
        </div>
        <div class="preloader-text">SECGEN SECURITY</div>
    </div>

    <!-- ═══ PAGE TRANSITION OVERLAY ═══ -->
    <div class="page-transition"></div>

    <!-- ═══ INTERACTIVE 3D WEBGL BACKGROUND ═══ -->
    <canvas id="webgl-network" class="webgl-container"></canvas>

    <!-- ═══ CUSTOM CURSOR ═══ -->
    <div class="cursor-dot"></div>
    <div class="cursor-outline"></div>

    <!-- ═══ FULL-SCREEN OVERLAY MENU ═══ -->
    <div class="overlay-menu" id="overlay-menu">
        <div class="overlay-menu-inner">
            <a href="#solutions" class="overlay-menu-link">Products</a>
            <a href="#stats" class="overlay-menu-link">Intelligence</a>
            <a href="#process" class="overlay-menu-link">How It Works</a>
            <a href="#capabilities" class="overlay-menu-link">Capabilities</a>
            <a href="pricing.php" class="overlay-menu-link">Pricing</a>
            <a href="login.php" class="overlay-menu-link">Customer Portal</a>
        </div>
        <div class="overlay-menu-footer">
            SECGEN SECURITY &mdash; ENTERPRISE CYBERSECURITY PLATFORM
        </div>
    </div>

    <!-- ═══ NAVBAR ═══ -->
    <nav class="navbar">
        <a href="#" class="nav-brand">
            <svg viewBox="0 0 24 24" width="28" height="28" fill="#6366f1"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
            SECGEN SECURITY
        </a>
        <div class="nav-links">
            <a href="#solutions">Our Solutions</a>
            <a href="pricing.php">Pricing</a>
            <a href="#process">Services</a>
            <a href="#capabilities">Company</a>
        </div>
        <div class="nav-actions">
            <a href="pricing.php" class="btn-outline">Buy Subscription</a>
            <a href="login.php" class="btn-primary">Customer Portal</a>
            <!-- Full-Screen Menu Toggle -->
            <button class="menu-toggle" id="menu-toggle" aria-label="Toggle menu">
                <span></span>
                <span></span>
                <span></span>
            </button>
        </div>
    </nav>

    <!-- ═══ PAGE CONTENT WRAPPER (for SPA transitions) ═══ -->
    <div class="page-content">

    <!-- ═══ HERO SECTION (preserved with parallax enhancements) ═══ -->
    <section class="hero">
        <canvas id="hero-canvas" style="position:absolute; top:0; left:0; width:100%; height:100%; z-index:-2; opacity:0.4;"></canvas>
        <div class="hero-video-container" data-parallax="0.05">
            <img src="assets/img/hero_8k.jpg" alt="8k Cinematic SOC">
            <div class="hero-overlay"></div>
        </div>
        <div class="hero-bg" data-parallax="-0.08"></div>
        <div class="hero-grid"></div>
        <div class="hero-content" data-parallax="0.03">
            <div class="hero-chip slide-in" data-reveal="fade-up">CYBERSECURITY UMBRELLA PLATFORM</div>
            <h1 class="slide-in" data-reveal="fade-up" data-reveal-delay="1">Securing the Future of Enterprise AI.</h1>
            <p class="slide-in" data-reveal="fade-up" data-reveal-delay="2">Deploy autonomous endpoint protection and DAST scanning with millisecond response times. Choose from our suite of next-generation security products.</p>
            <div class="hero-buttons slide-in" data-reveal="fade-up" data-reveal-delay="3">
                <a href="#solutions" class="btn-primary magnetic-wrap">Explore Products</a>
                <a href="pricing.php" class="btn-outline magnetic-wrap">View Plans</a>
            </div>
        </div>
    </section>

    <!-- ═══ THREAT TICKER (preserved) ═══ -->
    <div class="trusted-by">
        <div class="threat-ticker">
            <!-- Populated by JS for real-time feel -->
            <span>LOADING GLOBAL THREAT INTELLIGENCE...</span>
        </div>
    </div>

    <!-- ═══ BENTO STATS GRID — Security Intelligence Dashboard ═══ -->
    <section id="stats" class="bento-section">
        <div class="section-header" style="text-align: center;" data-reveal="fade-up">
            <h2 class="kinetic-headline">Global Threat Landscape</h2>
            <p style="color: var(--text-muted); font-size: 1.2rem; max-width: 600px; margin: 20px auto 0;">Real-world 2026 cybersecurity statistics highlighting the necessity of autonomous protection.</p>
        </div>

        <div class="bento-grid" style="margin-top: 60px;">
            <?php
                // Calculate dynamic real-world statistics based on time elapsed today
                $seconds_today = time() - strtotime("today");
                // 2244 global attacks per day = ~0.026 attacks per second
                $attacks_today = max(1, floor($seconds_today * (2244 / 86400)));
                // Ransomware attack every 11 seconds globally
                $ransomware_today = max(1, floor($seconds_today / 11));
            ?>
            
            <!-- Stat Cards -->
            <div class="bento-card bento-stat" data-reveal="fade-up" data-reveal-delay="1">
                <div class="stat-value" data-count="5.08" data-count-prefix="$" data-count-suffix="M">0</div>
                <div class="stat-label">Avg Breach Cost</div>
            </div>

            <div class="bento-card bento-stat" data-reveal="fade-up" data-reveal-delay="2">
                <div class="stat-value" data-count="44" data-count-suffix="%">0</div>
                <div class="stat-label">Ransomware Breaches</div>
            </div>

            <div class="bento-card bento-visual bento-span-2" data-reveal="scale-up" data-reveal-delay="2">
                <canvas id="bento-viz-canvas"></canvas>
            </div>

            <!-- Wide Info Card -->
            <div class="bento-card bento-span-2" data-reveal="fade-up" data-reveal-delay="3">
                <div class="bento-icon">
                    <svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                </div>
                <h3>Autonomous Response in &lt; 50ms</h3>
                <p>Our behavioral AI engine detects and neutralizes zero-day exploits, ransomware, and fileless attacks before they can execute — no signatures, no cloud lookups, no delays.</p>
            </div>

            <div class="bento-card bento-stat" data-reveal="fade-up" data-reveal-delay="3">
                <div class="stat-value" data-count="<?= $attacks_today ?>" data-count-suffix="">0</div>
                <div class="stat-label">Global Attacks Today</div>
            </div>

            <div class="bento-card bento-stat" data-reveal="fade-up" data-reveal-delay="4">
                <div class="stat-value" data-count="<?= $ransomware_today ?>" data-count-suffix="">0</div>
                <div class="stat-label">Ransomware Attacks Today</div>
            </div>
        </div>
    </section>

    <div class="section-divider"></div>

    <!-- ═══ PRODUCTS SECTION (preserved from original) ═══ -->
    <section id="solutions" class="platform-section">
        <div class="section-header" style="text-align: center;" data-reveal="fade-up">
            <h2 class="kinetic-headline">Our Products</h2>
            <p style="color: var(--text-muted); font-size: 1.2rem; max-width: 600px; margin: 20px auto 0;">The most advanced DevSecOps and Endpoint security suite.</p>
        </div>

        <div class="feature-grid">
            
            <!-- Cerberus Product Card -->
            <a href="cerberus.php" class="feature-card" style="text-decoration: none; display: block; color: inherit;" data-reveal="fade-up" data-reveal-delay="1">
                <div class="feature-content">
                    <div class="feature-icon">
                        <svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                    </div>
                    <h3>Cerberus DevSecOps Platform</h3>
                    <p>Advanced DAST and SAST scanning with AI auto-remediation. Secure your CI/CD pipelines automatically.</p>
                    <span style="display:inline-block; margin-top:20px; color:#6366f1; font-weight:600;">Learn More &rarr;</span>
                </div>
                <div class="feature-media">
                    <img src="assets/img/threat_8k.jpg" alt="8k Cinematic Threat Intel">
                </div>
            </a>

            <!-- Upcoming Product Placeholder -->
            <div class="feature-card" style="opacity: 0.6; cursor: not-allowed;" data-reveal="fade-up" data-reveal-delay="2">
                <div class="feature-content">
                    <div class="feature-icon" style="background: rgba(255,255,255,0.05); color: #888;">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                    </div>
                    <h3>Identity Threat Defense</h3>
                    <p>Coming Soon. Protect active directory and cloud IAM roles against lateral movement and privilege escalation.</p>
                </div>
                <div class="feature-media">
                    <img src="assets/img/identity_8k.jpg" alt="8k Cinematic Identity Defense" onerror="this.src='assets/img/product_identity.svg'">
                </div>
            </div>

        </div>
    </section>

    <div class="section-divider"></div>

    <!-- ═══ PROCESS TRACKER — How It Works ═══ -->
    <section id="process" class="process-section">
        <div class="process-container">
            <!-- Sticky Left Panel -->
            <div class="process-sticky" data-reveal="fade-right">
                <div class="hero-chip" style="margin-bottom: 20px;">HOW IT WORKS</div>
                <h2>Threat Detection &amp; Mitigation</h2>
                <p>Our autonomous security pipeline operates in real-time, identifying threats at machine speed and neutralizing them before damage occurs.</p>
                <div class="process-progress-track">
                    <div class="process-progress-fill"></div>
                </div>
            </div>

            <!-- Interactive Steps -->
            <div class="process-steps">
                <div class="process-step active" data-reveal="fade-left" data-reveal-delay="1">
                    <div class="step-header">
                        <div class="step-number">01</div>
                        <h4>Asset Discovery &amp; Surface Mapping</h4>
                    </div>
                    <div class="step-body">
                        <p>Automated crawling and enumeration of all exposed endpoints, APIs, and attack surfaces across your infrastructure. Builds a real-time asset inventory with risk scoring.</p>
                        <div class="step-tags">
                            <span class="step-tag">ENDPOINT CRAWL</span>
                            <span class="step-tag">API ENUM</span>
                            <span class="step-tag">RISK SCORE</span>
                        </div>
                    </div>
                </div>

                <div class="process-step" data-reveal="fade-left" data-reveal-delay="2">
                    <div class="step-header">
                        <div class="step-number">02</div>
                        <h4>Behavioral AI Analysis</h4>
                    </div>
                    <div class="step-body">
                        <p>ML models analyze traffic patterns, code execution flows, and user behavior in real-time. Detects zero-days and fileless attacks without signature databases.</p>
                        <div class="step-tags">
                            <span class="step-tag">ML ENGINE</span>
                            <span class="step-tag">ZERO-DAY</span>
                            <span class="step-tag">BEHAVIORAL</span>
                        </div>
                    </div>
                </div>

                <div class="process-step" data-reveal="fade-left" data-reveal-delay="3">
                    <div class="step-header">
                        <div class="step-number">03</div>
                        <h4>Threat Correlation &amp; Intelligence</h4>
                    </div>
                    <div class="step-body">
                        <p>Cross-references detected anomalies against MITRE ATT&CK framework, global threat feeds, and historical incident data to classify and prioritize threats.</p>
                        <div class="step-tags">
                            <span class="step-tag">MITRE ATT&CK</span>
                            <span class="step-tag">THREAT INTEL</span>
                            <span class="step-tag">CORRELATION</span>
                        </div>
                    </div>
                </div>

                <div class="process-step" data-reveal="fade-left" data-reveal-delay="4">
                    <div class="step-header">
                        <div class="step-number">04</div>
                        <h4>Autonomous Remediation</h4>
                    </div>
                    <div class="step-body">
                        <p>AI-generated patches, firewall rules, and containment actions are deployed automatically. Full rollback capability ensures zero operational disruption.</p>
                        <div class="step-tags">
                            <span class="step-tag">AUTO-PATCH</span>
                            <span class="step-tag">CONTAINMENT</span>
                            <span class="step-tag">ROLLBACK</span>
                        </div>
                    </div>
                </div>

                <div class="process-step" data-reveal="fade-left" data-reveal-delay="5">
                    <div class="step-header">
                        <div class="step-number">05</div>
                        <h4>Compliance Reporting &amp; Audit</h4>
                    </div>
                    <div class="step-body">
                        <p>Generates real-time compliance dashboards and audit-ready reports for SOC2, ISO 27001, HIPAA, and PCI-DSS. Full chain-of-custody evidence preservation.</p>
                        <div class="step-tags">
                            <span class="step-tag">SOC2</span>
                            <span class="step-tag">ISO 27001</span>
                            <span class="step-tag">AUDIT TRAIL</span>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <div class="section-divider"></div>

    <!-- ═══ CAPABILITIES BENTO GRID ═══ -->
    <section id="capabilities" class="bento-section">
        <div class="section-header" style="text-align: center;" data-reveal="fade-up">
            <h2 class="kinetic-headline">Platform Capabilities</h2>
            <p style="color: var(--text-muted); font-size: 1.2rem; max-width: 600px; margin: 20px auto 0;">Every tool your security team needs, unified in one autonomous platform.</p>
        </div>

        <div class="capabilities-grid" style="margin-top: 60px;">
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="1">
                <div class="cap-number">CAPABILITY 01</div>
                <h4>DAST &amp; SAST Scanning</h4>
                <p>Dual-mode application security testing with real-time vulnerability correlation and severity scoring.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="2">
                <div class="cap-number">CAPABILITY 02</div>
                <h4>CI/CD Pipeline Security</h4>
                <p>Native integration with Jenkins, GitHub Actions, GitLab CI, and Azure DevOps for shift-left security.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="3">
                <div class="cap-number">CAPABILITY 03</div>
                <h4>AI-Powered Remediation</h4>
                <p>LLM-driven code fix suggestions with automated pull request generation and risk-scored patch deployment.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="1">
                <div class="cap-number">CAPABILITY 04</div>
                <h4>Threat Intelligence</h4>
                <p>Real-time global threat feed aggregation with MITRE ATT&CK mapping and predictive attack path analysis.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="2">
                <div class="cap-number">CAPABILITY 05</div>
                <h4>Endpoint Protection</h4>
                <p>Behavioral AI agents deployed across workstations and servers for autonomous threat prevention at the edge.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="3">
                <div class="cap-number">CAPABILITY 06</div>
                <h4>Compliance Automation</h4>
                <p>Continuous compliance monitoring and audit-ready report generation for SOC2, HIPAA, PCI-DSS, and ISO 27001.</p>
            </div>
        </div>
    </section>

    <div class="section-divider"></div>

    <!-- ═══ FOOTER ═══ -->
    <footer class="site-footer" data-reveal="fade-up">
        <div class="footer-brand">
            <svg viewBox="0 0 24 24"><path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
            SECGEN SECURITY
        </div>
        <p class="footer-tagline">Enterprise-grade autonomous cybersecurity for the modern attack surface.</p>
        <div class="footer-links">
            <a href="#solutions">Products</a>
            <a href="pricing.php">Pricing</a>
            <a href="#process">How It Works</a>
            <a href="#capabilities">Capabilities</a>
            <a href="login.php">Customer Portal</a>
        </div>
        <p class="footer-copy">&copy; 2026 SecGen Security. All rights reserved.</p>
    </footer>

    </div><!-- /.page-content -->

    <script src="assets/js/framework.js"></script>
    <script src="assets/js/landing-enhanced.js"></script>
</body>
</html>
