<?php
// core/SmtpMailer.php — Compact SMTP mailer for Gmail (no external dependencies)

class SmtpMailer {

    private string $host;
    private int    $port;
    private string $username;
    private string $password;
    private string $fromEmail;
    private string $fromName;
    private string $replyTo;
    private $socket = null;
    private array  $log = [];

    public function __construct() {
        $cfg = require __DIR__ . '/../config/mail.php';
        $this->host      = $cfg['smtp_host'];
        $this->port      = $cfg['smtp_port'];
        $this->username  = $cfg['smtp_username'];
        $this->password  = $cfg['smtp_password'];
        $this->fromEmail = $cfg['from_email'];
        $this->fromName  = $cfg['from_name'];
        $this->replyTo   = $cfg['reply_to'] ?? $this->fromEmail;
    }

    /**
     * Check if SMTP credentials are configured.
     */
    public function isConfigured(): bool {
        return !empty($this->username)
            && $this->username !== 'PASTE_YOUR_GMAIL_HERE@gmail.com'
            && !empty($this->password)
            && $this->password !== 'PASTE_YOUR_APP_PASSWORD_HERE';
    }

    /**
     * Send an email via SMTP.
     */
    public function send(string $to, string $subject, string $htmlBody, string $plainBody = ''): bool {
        if (!$this->isConfigured()) {
            error_log("SmtpMailer: SMTP credentials not configured. Skipping email to $to");
            return false;
        }

        if (empty($plainBody)) {
            $plainBody = strip_tags(str_replace(['<br>', '<br/>', '<br />'], "\n", $htmlBody));
        }

        try {
            // Connect
            $this->socket = @stream_socket_client(
                "tcp://{$this->host}:{$this->port}",
                $errno, $errstr, 15,
                STREAM_CLIENT_CONNECT
            );

            if (!$this->socket) {
                throw new Exception("Connection failed: $errstr ($errno)");
            }

            stream_set_timeout($this->socket, 15);
            $this->getResponse(); // Read greeting

            // EHLO
            $this->sendCommand("EHLO " . gethostname());

            // STARTTLS
            $this->sendCommand("STARTTLS");
            if (!stream_socket_enable_crypto($this->socket, true, STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)) {
                throw new Exception("STARTTLS negotiation failed");
            }

            // EHLO again after TLS
            $this->sendCommand("EHLO " . gethostname());

            // AUTH LOGIN
            $this->sendCommand("AUTH LOGIN");
            $this->sendCommand(base64_encode($this->username));
            $this->sendCommand(base64_encode($this->password));

            // MAIL FROM
            $this->sendCommand("MAIL FROM:<{$this->fromEmail}>");

            // RCPT TO
            $this->sendCommand("RCPT TO:<$to>");

            // DATA
            $this->sendCommand("DATA");

            // Build MIME message
            $boundary = '----=_Part_' . md5(uniqid());
            $headers  = "MIME-Version: 1.0\r\n";
            $headers .= "From: {$this->fromName} <{$this->fromEmail}>\r\n";
            $headers .= "To: $to\r\n";
            $headers .= "Reply-To: {$this->replyTo}\r\n";
            $headers .= "Subject: $subject\r\n";
            $headers .= "Content-Type: multipart/alternative; boundary=\"$boundary\"\r\n";
            $headers .= "X-Mailer: SecGen-SmtpMailer/1.0\r\n";
            $headers .= "\r\n";

            $message  = "--$boundary\r\n";
            $message .= "Content-Type: text/plain; charset=UTF-8\r\n";
            $message .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $message .= $plainBody . "\r\n\r\n";

            $message .= "--$boundary\r\n";
            $message .= "Content-Type: text/html; charset=UTF-8\r\n";
            $message .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $message .= $htmlBody . "\r\n\r\n";

            $message .= "--$boundary--\r\n";

            // Send the email content (escape lone dots)
            $fullMessage = $headers . $message;
            $fullMessage = str_replace("\r\n.\r\n", "\r\n..\r\n", $fullMessage);

            fwrite($this->socket, $fullMessage);
            $this->sendCommand("\r\n.");

            // QUIT
            $this->sendCommand("QUIT");
            fclose($this->socket);
            $this->socket = null;

            error_log("SmtpMailer: Email sent successfully to $to (Subject: $subject)");
            return true;

        } catch (Exception $e) {
            error_log("SmtpMailer ERROR: " . $e->getMessage());
            if ($this->socket) {
                @fclose($this->socket);
                $this->socket = null;
            }
            return false;
        }
    }

    /**
     * Send a command and read the response.
     */
    private function sendCommand(string $command): string {
        fwrite($this->socket, $command . "\r\n");
        $this->log[] = "C: $command";
        return $this->getResponse();
    }

    /**
     * Read server response.
     */
    private function getResponse(): string {
        $response = '';
        while ($line = fgets($this->socket, 512)) {
            $response .= $line;
            // If 4th character is a space, it's the last line of the response
            if (isset($line[3]) && $line[3] === ' ') break;
        }
        $this->log[] = "S: " . trim($response);

        $code = (int)substr($response, 0, 3);
        if ($code >= 400) {
            throw new Exception("SMTP Error ($code): " . trim($response));
        }

        return $response;
    }

    /**
     * Build a professional HTML welcome email.
     */
    public static function buildWelcomeEmail(string $companyName, string $workspace, string $username, string $password, string $planType): string {
        $planLabel = ucfirst($planType);
        return <<<HTML
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#0a0a0f;font-family:'Segoe UI',Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0a0f;padding:40px 20px;">
<tr><td align="center">
<table width="560" cellpadding="0" cellspacing="0" style="background:#111118;border:1px solid rgba(255,255,255,0.06);border-radius:16px;overflow:hidden;">

<!-- Header -->
<tr><td style="background:linear-gradient(135deg,#6366f1,#4f46e5);padding:32px 40px;text-align:center;">
    <h1 style="color:#fff;margin:0;font-size:24px;font-weight:800;letter-spacing:-0.5px;">⬡ SECGEN SECURITY</h1>
    <p style="color:rgba(255,255,255,0.8);margin:8px 0 0;font-size:13px;">Enterprise DevSecOps Platform</p>
</td></tr>

<!-- Body -->
<tr><td style="padding:36px 40px;">
    <h2 style="color:#fff;margin:0 0 8px;font-size:20px;">Welcome aboard, {$companyName}!</h2>
    <p style="color:#a1a1aa;font-size:14px;line-height:1.6;margin:0 0 28px;">
        Your secure workspace has been provisioned successfully. Below are your administrator credentials. Please change your password upon first login.
    </p>

    <!-- Credentials Box -->
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0a0f;border:1px solid rgba(255,255,255,0.05);border-radius:12px;overflow:hidden;margin-bottom:24px;">
        <tr><td style="padding:14px 20px;border-bottom:1px solid rgba(255,255,255,0.04);">
            <span style="color:#8e8e93;font-size:12px;">WORKSPACE ID</span><br>
            <span style="color:#38bdf8;font-size:16px;font-weight:700;font-family:monospace;">{$workspace}</span>
        </td></tr>
        <tr><td style="padding:14px 20px;border-bottom:1px solid rgba(255,255,255,0.04);">
            <span style="color:#8e8e93;font-size:12px;">USERNAME</span><br>
            <span style="color:#fff;font-size:16px;font-weight:700;font-family:monospace;">{$username}</span>
        </td></tr>
        <tr><td style="padding:14px 20px;border-bottom:1px solid rgba(255,255,255,0.04);">
            <span style="color:#8e8e93;font-size:12px;">TEMPORARY PASSWORD</span><br>
            <span style="color:#10b981;font-size:16px;font-weight:700;font-family:monospace;">{$password}</span>
        </td></tr>
        <tr><td style="padding:14px 20px;">
            <span style="color:#8e8e93;font-size:12px;">SUBSCRIPTION PLAN</span><br>
            <span style="color:#f59e0b;font-size:16px;font-weight:700;">{$planLabel}</span>
        </td></tr>
    </table>

    <!-- CTA Button -->
    <table width="100%" cellpadding="0" cellspacing="0">
    <tr><td align="center">
        <a href="https://secgen.kesug.com/login.php" style="display:inline-block;background:#6366f1;color:#fff;padding:14px 40px;border-radius:10px;text-decoration:none;font-weight:700;font-size:15px;">
            Log in to Your Dashboard →
        </a>
    </td></tr>
    </table>

    <!-- Security Notice -->
    <table width="100%" cellpadding="0" cellspacing="0" style="margin-top:28px;background:rgba(239,68,68,0.05);border:1px solid rgba(239,68,68,0.1);border-radius:10px;">
    <tr><td style="padding:14px 18px;">
        <p style="color:#f87171;font-size:12px;margin:0;line-height:1.5;">
            <strong>⚠ Security Notice:</strong> This email contains sensitive credentials. Do not forward it. Change your password immediately after your first login.
        </p>
    </td></tr>
    </table>
</td></tr>

<!-- Footer -->
<tr><td style="padding:20px 40px;border-top:1px solid rgba(255,255,255,0.04);text-align:center;">
    <p style="color:#52525b;font-size:11px;margin:0;">© 2026 SecGen Security · Enterprise DevSecOps Platform<br>This is an automated message. Do not reply directly.</p>
</td></tr>

</table>
</td></tr>
</table>
</body>
</html>
HTML;
    }

    /**
     * Build a professional HTML order rejection / payment failure email.
     */
    public static function buildRejectionEmail(string $companyName, string $paymentMethod, string $reason): string {
        $methodLabel = strtoupper($paymentMethod);
        return <<<HTML
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#0a0a0f;font-family:'Segoe UI',Arial,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0a0f;padding:40px 20px;">
<tr><td align="center">
<table width="560" cellpadding="0" cellspacing="0" style="background:#111118;border:1px solid rgba(255,255,255,0.06);border-radius:16px;overflow:hidden;">

<!-- Header -->
<tr><td style="background:linear-gradient(135deg,#f43f5e,#e11d48);padding:32px 40px;text-align:center;">
    <h1 style="color:#fff;margin:0;font-size:24px;font-weight:800;letter-spacing:-0.5px;">⬡ SECGEN SECURITY</h1>
    <p style="color:rgba(255,255,255,0.8);margin:8px 0 0;font-size:13px;">Workspace Order Status Update</p>
</td></tr>

<!-- Body -->
<tr><td style="padding:36px 40px;">
    <h2 style="color:#fff;margin:0 0 8px;font-size:20px;">Order Status: Declined</h2>
    <p style="color:#a1a1aa;font-size:14px;line-height:1.6;margin:0 0 28px;">
        Hello {$companyName},<br><br>
        Thank you for choosing SecGen. Unfortunately, we were unable to process your workspace subscription request. Below are the details regarding this order update.
    </p>

    <!-- Details Box -->
    <table width="100%" cellpadding="0" cellspacing="0" style="background:#0a0a0f;border:1px solid rgba(255,255,255,0.05);border-radius:12px;overflow:hidden;margin-bottom:24px;">
        <tr><td style="padding:14px 20px;border-bottom:1px solid rgba(255,255,255,0.04);">
            <span style="color:#8e8e93;font-size:12px;">COMPANY / WORKSPACE</span><br>
            <span style="color:#fff;font-size:16px;font-weight:700;">{$companyName}</span>
        </td></tr>
        <tr><td style="padding:14px 20px;border-bottom:1px solid rgba(255,255,255,0.04);">
            <span style="color:#8e8e93;font-size:12px;">PAYMENT METHOD</span><br>
            <span style="color:#38bdf8;font-size:15px;font-weight:700;">{$methodLabel}</span>
        </td></tr>
        <tr><td style="padding:14px 20px;">
            <span style="color:#8e8e93;font-size:12px;">REASON FOR DECLINE</span><br>
            <span style="color:#f87171;font-size:14px;font-weight:600;line-height:1.4;">{$reason}</span>
        </td></tr>
    </table>

    <!-- CTA Button -->
    <table width="100%" cellpadding="0" cellspacing="0">
    <tr><td align="center">
        <a href="https://secgen.kesug.com/checkout.php" style="display:inline-block;background:rgba(255,255,255,0.08);color:#fff;border:1px solid rgba(255,255,255,0.1);padding:14px 40px;border-radius:10px;text-decoration:none;font-weight:700;font-size:15px;">
            Retry Subscription / Checkout →
        </a>
    </td></tr>
    </table>

    <!-- Support Notice -->
    <p style="color:#71717a;font-size:12px;line-height:1.5;margin:28px 0 0;text-align:center;">
        If you believe this was an error or would like to submit an alternative payment receipt, please reply to this email or contact support at <a href="mailto:support@secgen.kesug.com" style="color:#38bdf8;text-decoration:none;">support@secgen.kesug.com</a>.
    </p>
</td></tr>

<!-- Footer -->
<tr><td style="padding:20px 40px;border-top:1px solid rgba(255,255,255,0.04);text-align:center;">
    <p style="color:#52525b;font-size:11px;margin:0;">© 2026 SecGen Security · Enterprise DevSecOps Platform<br>This is an automated security status notification.</p>
</td></tr>

</table>
</td></tr>
</table>
</body>
</html>
HTML;
    }

    /**
     * Get the SMTP transaction log.
     */
    public function getLog(): array {
        return $this->log;
    }
}

