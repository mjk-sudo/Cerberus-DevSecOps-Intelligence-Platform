<?php
// config/mail.php — SMTP email configuration
// To use Gmail SMTP:
// 1. Go to https://myaccount.google.com/apppasswords
// 2. Generate an App Password for "Mail"
// 3. Paste it below as MAIL_PASSWORD

return [
    'smtp_host'     => getenv('SMTP_HOST') ?: 'smtp.gmail.com',
    'smtp_port'     => (int)(getenv('SMTP_PORT') ?: 587),
    'smtp_secure'   => getenv('SMTP_SECURE') ?: 'tls',
    'smtp_username' => getenv('SMTP_USER') ?: 'PASTE_YOUR_GMAIL_HERE@gmail.com',       // Your Gmail address
    'smtp_password' => getenv('SMTP_PASS') ?: 'PASTE_YOUR_APP_PASSWORD_HERE',           // 16-char App Password (no spaces)
    'from_email'    => getenv('SMTP_FROM_EMAIL') ?: (getenv('SMTP_USER') ?: 'PASTE_YOUR_GMAIL_HERE@gmail.com'),
    'from_name'     => getenv('SMTP_FROM_NAME') ?: 'SecGen Security Platform',
    'reply_to'      => getenv('SMTP_REPLY_TO') ?: 'support@secgen.kesug.com',
];
