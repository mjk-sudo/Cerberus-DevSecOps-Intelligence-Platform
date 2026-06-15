<?php
// config/constants.php — application-wide constants and enums.

const APP_NAME    = 'CERBERUS';
const APP_VERSION = '1.0.0';
const APP_TAGLINE = 'DevSecOps Platform';

// Severity ladder (highest → lowest)
const SEVERITY_LEVELS = ['critical', 'high', 'medium', 'low', 'info'];

// Severity → score weight (used in security score formula)
const SEVERITY_WEIGHTS = [
    'critical' => 15.0,
    'high'     => 8.0,
    'medium'   => 3.0,
    'low'      => 0.5,
    'info'     => 0.1,
];

// Role hierarchy (highest → lowest privilege)
const ROLE_HIERARCHY = ['admin', 'security_engineer', 'developer', 'viewer'];

// OWASP Top 10 (2021) categories
const OWASP_CATEGORIES = [
    'A01' => 'Broken Access Control',
    'A02' => 'Cryptographic Failures',
    'A03' => 'Injection',
    'A04' => 'Insecure Design',
    'A05' => 'Security Misconfiguration',
    'A06' => 'Vulnerable & Outdated Components',
    'A07' => 'Identification & Authentication Failures',
    'A08' => 'Software & Data Integrity Failures',
    'A09' => 'Security Logging & Monitoring Failures',
    'A10' => 'Server-Side Request Forgery',
];

const SCAN_TYPES = ['sast', 'sca', 'dast', 'secrets', 'full'];

const VULN_STATUSES = ['open', 'confirmed', 'in_progress', 'fixed', 'false_positive', 'wont_fix'];

const STAGE_TYPES = ['source', 'build', 'test', 'sast', 'sca', 'secrets', 'dast', 'deploy'];

// Payment Integration Details (Secured via secrets.php or Environment Variables)
if (file_exists(__DIR__ . '/secrets.php')) {
    require_once __DIR__ . '/secrets.php';
}
define('PAY_EASYPAISA_NUMBER', defined('SECRET_EASYPAISA_NUMBER') ? SECRET_EASYPAISA_NUMBER : (getenv('PAY_EASYPAISA_NUMBER') ?: 'Contact Sales for Payment Details'));
define('PAY_EASYPAISA_NAME', defined('SECRET_EASYPAISA_NAME') ? SECRET_EASYPAISA_NAME : (getenv('PAY_EASYPAISA_NAME') ?: 'SecGen Security'));
define('PAY_NAYAPAY_NUMBER', defined('SECRET_NAYAPAY_NUMBER') ? SECRET_NAYAPAY_NUMBER : (getenv('PAY_NAYAPAY_NUMBER') ?: 'Contact Sales for Payment Details'));
define('PAY_NAYAPAY_NAME', defined('SECRET_NAYAPAY_NAME') ? SECRET_NAYAPAY_NAME : (getenv('PAY_NAYAPAY_NAME') ?: 'SecGen Security'));
