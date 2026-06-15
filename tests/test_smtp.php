<?php
// tests/test_smtp.php — Diagnostic script for verifying SmtpMailer functionality.

ini_set('display_errors', 1);
error_reporting(E_ALL);

require_once __DIR__ . '/../core/SmtpMailer.php';

echo "<h2>=== SecGen SMTP Diagnostics ===</h2>";
$mailer = new SmtpMailer();

if (!$mailer->isConfigured()) {
    echo "<p style='color:red;'>ERROR: Mailer is not configured correctly.</p>";
    exit(1);
}

echo "<p>Mailer configured! Attempting to send test email to mjk2500733@gmail.com...</p>";
$to = 'mjk2500733@gmail.com';
$subject = 'SecGen SMTP Diagnostic Test';
$body = '<h1>Diagnostic Test</h1><p>If you see this, the SMTP configuration is working perfectly.</p>';

$success = $mailer->send($to, $subject, $body);

echo "<h3>Result: " . ($success ? "<span style='color:green;'>SUCCESS! Email sent.</span>" : "<span style='color:red;'>FAILED! Email not sent.</span>") . "</h3>";

echo "<h3>=== RAW SMTP LOG ===</h3>";
echo "<pre style='background:#f4f4f4; padding:15px; border:1px solid #ccc;'>";
foreach ($mailer->getLog() as $entry) {
    echo htmlspecialchars($entry) . "\n";
}
echo "</pre>";
