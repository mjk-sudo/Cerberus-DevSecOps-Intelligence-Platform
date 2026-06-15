<?php
// cerberus.php — Product Landing Page for Cerberus Prime
require_once __DIR__ . '/core/Auth.php';

// If already logged in, skip the marketing page and go to dashboard
if (Auth::check()) { header('Location: ' . base_url('pages/dashboard.php')); exit; }
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CERBERUS Prime · DevSecOps Intelligence Platform</title>
    <meta name="description" content="Cerberus Prime — Industrial-grade SAST & DAST engine with AI-driven auto-remediation, continuous pipeline integration, and enterprise vulnerability intelligence.">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="<?= base_url('assets/css/landing.css') ?>">
    <link rel="stylesheet" href="<?= base_url('assets/css/cerberus-landing-enhanced.css') ?>">
</head>
<body>
    <!-- ═══ PRELOADER ═══ -->
    <div class="preloader" id="preloader">
        <div class="preloader-logo">
            <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
        </div>
        <div class="preloader-bar-track">
            <div class="preloader-bar-fill" id="preloader-bar"></div>
        </div>
        <div class="preloader-text">CERBERUS PRIME</div>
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
            <a href="#features" class="overlay-menu-link">Core Architecture</a>
            <a href="#stats" class="overlay-menu-link">Platform Intelligence</a>
            <a href="#scan-process" class="overlay-menu-link">Scanning Pipeline</a>
            <a href="#capabilities" class="overlay-menu-link">Capabilities</a>
            <a href="<?= base_url('index.php') ?>" class="overlay-menu-link">SecGen Home</a>
            <a href="<?= base_url('login.php') ?>" class="overlay-menu-link">Launch Platform</a>
        </div>
        <div class="overlay-menu-footer">
            CERBERUS PRIME &mdash; DEVSECOPS INTELLIGENCE PLATFORM
        </div>
    </div>

    <!-- ═══ PAGE CONTENT WRAPPER ═══ -->
    <div class="page-content">

    <!-- ═══ Dynamic Parallax Canvas (preserved) ═══ -->
    <div class="hero-background" data-parallax="-0.05"></div>

    <!-- ═══ HEADER (preserved + menu toggle added) ═══ -->
    <header>
        <a href="<?= base_url('index.php') ?>" class="brand">
            <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            CERBERUS
        </a>
        <nav class="nav-links">
            <a href="#features">Platform</a>
            <a href="#scan-process">Pipeline</a>
            <a href="<?= base_url('index.php') ?>">Back to SecGen</a>
            <a href="<?= base_url('login.php') ?>" style="color: var(--accent-color); font-weight: 600;">Sign In</a>
        </nav>
        <button class="menu-toggle" id="menu-toggle" aria-label="Toggle menu">
            <span></span>
            <span></span>
            <span></span>
        </button>
    </header>

    <!-- ═══ HERO SECTION (preserved + enhanced) ═══ -->
    <section class="hero">
        <div class="hero-badge" data-reveal="fade-up">CERBERUS PRIME V<?= APP_VERSION ?></div>
        <h1 data-reveal="fade-up" data-reveal-delay="1">Industrial DevSecOps Intelligence.</h1>
        <p data-reveal="fade-up" data-reveal-delay="2">A high-performance SAST & DAST engine featuring AI-driven auto-remediation, continuous pipeline integration, and enterprise-grade vulnerability intelligence.</p>
        <a href="<?= base_url('login.php') ?>" class="cta-button" data-reveal="fade-up" data-reveal-delay="3">
            Launch Platform
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"></line><polyline points="12 5 19 12 12 19"></polyline></svg>
        </a>
    </section>

    <!-- ═══ THREAT TICKER ═══ -->
    <div class="threat-ticker-bar">
        <div class="threat-ticker-inner">
            <span>LOADING SCANNER TELEMETRY...</span>
        </div>
    </div>

    <!-- ═══ BENTO STATS GRID — Platform Intelligence ═══ -->
    <section id="stats" class="bento-section">
        <div class="bento-section-header" data-reveal="fade-up">
            <h2 class="kinetic-headline">Global Threat Landscape</h2>
            <p>Real-world 2026 cybersecurity statistics highlighting the necessity of autonomous protection.</p>
        </div>

        <div class="bento-grid">
            <?php
                // Calculate dynamic real-world statistics based on time elapsed today
                $seconds_today = time() - strtotime("today");
                // 2244 global attacks per day = ~0.026 attacks per second
                $attacks_today = max(1, floor($seconds_today * (2244 / 86400)));
                // Ransomware attack every 11 seconds globally
                $ransomware_today = max(1, floor($seconds_today / 11));
            ?>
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

            <div class="bento-card bento-span-2" data-reveal="fade-up" data-reveal-delay="3">
                <div class="bento-icon">
                    <svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                </div>
                <h3>Autonomous Response in &lt; 50ms</h3>
                <p>Our behavioral AI engine detects and neutralizes zero-day exploits, ransomware, and fileless attacks before they can execute &mdash; no signatures, no cloud lookups, no delays.</p>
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

    <!-- ═══ CORE ARCHITECTURE (preserved from original, now with bento treatment) ═══ -->
    <section id="features" class="features">
        <h2 class="section-title kinetic-headline" data-reveal="fade-up">Core Architecture</h2>
        <div class="grid">
            
            <div class="card" data-reveal="fade-up" data-reveal-delay="1">
                <div class="card-icon">
                    <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
                </div>
                <h3>Advanced DAST Engine</h3>
                <p>Proactive vulnerability discovery utilizing real-time crawler heuristics and injection payload simulations (SQLi, XSS) across all active endpoints.</p>
            </div>

            <div class="card" data-reveal="fade-up" data-reveal-delay="2">
                <div class="card-icon">
                    <svg viewBox="0 0 24 24"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"></path><polyline points="3.27 6.96 12 12.01 20.73 6.96"></polyline><line x1="12" y1="22.08" x2="12" y2="12"></line></svg>
                </div>
                <h3>AI Auto-Remediation</h3>
                <p>Accelerate mean-time-to-repair (MTTR) with the Cerberus AutoRemediator engine, generating instantaneous Git-ready patch diffs for discovered threats.</p>
            </div>

            <div class="card" data-reveal="fade-up" data-reveal-delay="3">
                <div class="card-icon">
                    <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
                </div>
                <h3>CI/CD API Gating</h3>
                <p>Ensure zero-defect deployments. Programmatic pipeline integration strictly gates builds, automatically terminating workflows if security score thresholds fail.</p>
            </div>

        </div>
    </section>

    <div class="section-divider"></div>

    <!-- ═══ SCANNING PIPELINE — Process Tracker ═══ -->
    <section id="scan-process" class="process-section">
        <div class="process-container">
            <div class="process-sticky" data-reveal="fade-right">
                <div class="process-badge">SCANNING PIPELINE</div>
                <h2>How Cerberus Scans</h2>
                <p>A multi-phase scanning pipeline that combines static analysis, dynamic testing, and AI-driven intelligence to find and fix vulnerabilities before they reach production.</p>
                <div class="process-progress-track">
                    <div class="process-progress-fill"></div>
                </div>
            </div>

            <div class="process-steps">
                <div class="process-step active" data-reveal="fade-left" data-reveal-delay="1">
                    <div class="step-header">
                        <div class="step-number">01</div>
                        <h4>Repository Ingestion &amp; SAST</h4>
                    </div>
                    <div class="step-body">
                        <p>Clones the target repository and runs deep static analysis across all source files. Parses ASTs, detects insecure patterns, hardcoded secrets, and code smells.</p>
                        <div class="step-tags">
                            <span class="step-tag">AST PARSING</span>
                            <span class="step-tag">SECRET SCAN</span>
                            <span class="step-tag">CODE SMELL</span>
                        </div>
                    </div>
                </div>

                <div class="process-step" data-reveal="fade-left" data-reveal-delay="2">
                    <div class="step-header">
                        <div class="step-number">02</div>
                        <h4>Dependency &amp; SCA Analysis</h4>
                    </div>
                    <div class="step-body">
                        <p>Scans dependency manifests (package.json, composer.lock, requirements.txt) against CVE databases. Flags vulnerable, outdated, or compromised packages.</p>
                        <div class="step-tags">
                            <span class="step-tag">CVE LOOKUP</span>
                            <span class="step-tag">SCA ENGINE</span>
                            <span class="step-tag">SUPPLY CHAIN</span>
                        </div>
                    </div>
                </div>

                <div class="process-step" data-reveal="fade-left" data-reveal-delay="3">
                    <div class="step-header">
                        <div class="step-number">03</div>
                        <h4>Dynamic Application Testing</h4>
                    </div>
                    <div class="step-body">
                        <p>Launches the application in a sandboxed environment, crawls all endpoints, and fires injection payloads (SQLi, XSS, Path Traversal, SSRF) against live targets.</p>
                        <div class="step-tags">
                            <span class="step-tag">SQLI</span>
                            <span class="step-tag">XSS</span>
                            <span class="step-tag">SSRF</span>
                            <span class="step-tag">TRAVERSAL</span>
                        </div>
                    </div>
                </div>

                <div class="process-step" data-reveal="fade-left" data-reveal-delay="4">
                    <div class="step-header">
                        <div class="step-number">04</div>
                        <h4>AI Correlation &amp; Severity Scoring</h4>
                    </div>
                    <div class="step-body">
                        <p>Cerberus AI correlates findings from SAST, SCA, and DAST phases. Removes false positives, assigns CVSS scores, and maps vulnerabilities to OWASP Top 10 categories.</p>
                        <div class="step-tags">
                            <span class="step-tag">OWASP TOP 10</span>
                            <span class="step-tag">CVSS</span>
                            <span class="step-tag">FALSE POS FILTER</span>
                        </div>
                    </div>
                </div>

                <div class="process-step" data-reveal="fade-left" data-reveal-delay="5">
                    <div class="step-header">
                        <div class="step-number">05</div>
                        <h4>Auto-Remediation &amp; Report</h4>
                    </div>
                    <div class="step-body">
                        <p>LLM-powered patch generation creates Git-ready diffs for each finding. A comprehensive security report with executive summary, risk matrix, and evidence is generated.</p>
                        <div class="step-tags">
                            <span class="step-tag">AUTO-PATCH</span>
                            <span class="step-tag">GIT DIFF</span>
                            <span class="step-tag">PDF REPORT</span>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <div class="section-divider"></div>

    <!-- ═══ CAPABILITIES GRID ═══ -->
    <section id="capabilities" class="bento-section">
        <div class="bento-section-header" data-reveal="fade-up">
            <h2 class="kinetic-headline">Engine Capabilities</h2>
            <p>Every scanning and remediation tool unified in one autonomous DevSecOps platform.</p>
        </div>

        <div class="capabilities-grid" style="margin-top: 60px;">
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="1">
                <div class="cap-number">MODULE 01</div>
                <h4>SQL Injection Detection</h4>
                <p>Multi-vector SQLi testing with blind, error-based, union-based, and time-based payload generation across all input surfaces.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="2">
                <div class="cap-number">MODULE 02</div>
                <h4>XSS &amp; CSRF Protection</h4>
                <p>Reflected, stored, and DOM-based XSS detection with CSP header validation and CSRF token analysis.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="3">
                <div class="cap-number">MODULE 03</div>
                <h4>Secrets Scanner</h4>
                <p>Detects hardcoded API keys, tokens, passwords, and certificates across source code, config files, and environment variables.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="1">
                <div class="cap-number">MODULE 04</div>
                <h4>Attack Path Prediction</h4>
                <p>Graph-based attack path modeling that chains vulnerabilities to predict complex multi-stage exploitation scenarios.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="2">
                <div class="cap-number">MODULE 05</div>
                <h4>Attack Replay Engine</h4>
                <p>Record and replay attack sequences to validate remediation effectiveness and ensure vulnerability closure.</p>
            </div>
            <div class="cap-card" data-reveal="fade-up" data-reveal-delay="3">
                <div class="cap-number">MODULE 06</div>
                <h4>Security Advisor AI</h4>
                <p>Context-aware AI assistant that provides remediation guidance, threat prioritization, and strategic security planning.</p>
            </div>
        </div>
    </section>

    <div class="section-divider"></div>

    <!-- ═══ FOOTER ═══ -->
    <footer class="site-footer" data-reveal="fade-up">
        <div class="footer-brand">
            <svg viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            CERBERUS PRIME
        </div>
        <p class="footer-tagline">Industrial-grade DevSecOps intelligence for the modern software supply chain.</p>
        <div class="footer-links">
            <a href="#features">Architecture</a>
            <a href="#scan-process">Pipeline</a>
            <a href="#capabilities">Modules</a>
            <a href="<?= base_url('pricing.php') ?>">Pricing</a>
            <a href="<?= base_url('index.php') ?>">SecGen Home</a>
            <a href="<?= base_url('login.php') ?>">Launch Platform</a>
        </div>
        <p class="footer-copy">&copy; 2026 SecGen Security — Cerberus Prime. All rights reserved.</p>
    </footer>

    </div><!-- /.page-content -->

    <script src="<?= base_url('assets/js/landing.js') ?>"></script>
    <script src="<?= base_url('assets/js/cerberus-landing-enhanced.js') ?>"></script>
</body>
</html>
