<?php
// hq/payments.php — Secret Super-Admin Dashboard for payments
ini_set('display_errors', 1);
error_reporting(E_ALL);
require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';

// ONLY the master Super-Admin of the Platform (secgen) can access this control center.
Auth::requireSuperAdmin();

// Ensure tables support multi-tenancy
try { Database::execute("ALTER TABLE users ADD COLUMN company_id VARCHAR(100) DEFAULT 'secgen'"); } catch (Exception $e) {}

$message = '';
// Handle approval/rejection
if ($_SERVER['REQUEST_METHOD'] === 'POST' && Auth::verifyCSRF($_POST['csrf_token'] ?? '')) {
    $action = $_POST['action'] ?? '';
    $id = (int)($_POST['payment_id'] ?? 0);
    
    try {
        if ($action === 'approve') {
            $payment = Database::fetch("SELECT * FROM payments WHERE id = ?", [$id]);
            if ($payment && $payment['status'] === 'pending') {
                // 1. Generate Multi-Tenant Credentials
                $companySlug = strtolower(preg_replace('/[^a-z0-9]/i', '', $payment['company_name']));
                $username = 'admin_' . $companySlug;
                
                // Check if user already exists
                $existing = Database::fetch("SELECT id FROM users WHERE username = ? OR email = ?", [$username, $payment['admin_email']]);
                if ($existing) {
                    $message = "<div style='background:#ef4444; color:#fff; padding:15px; border-radius:8px; margin-bottom:20px;'>Error: A user with this username ($username) or email ({$payment['admin_email']}) already exists.</div>";
                } else {
                    $password = bin2hex(random_bytes(4)); // 8 char random password
                    $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
                    
                    // 2. Insert the Customer Admin
                    Database::execute(
                        "INSERT INTO users (username, password_hash, email, full_name, role, company_id) VALUES (?, ?, ?, ?, 'admin', ?)",
                        [$username, $hash, $payment['admin_email'], $payment['company_name'] . ' Admin', $companySlug]
                    );
                    
                    // Calculate Expiration based on Plan
                    $days = 30;
                    if ($payment['plan_type'] === 'quarterly') $days = 90;
                    if ($payment['plan_type'] === 'trial') $days = 14;

                    Database::execute("UPDATE payments SET status = 'approved', company_slug = ?, expires_at = DATE_ADD(NOW(), INTERVAL ? DAY) WHERE id = ?", [$companySlug, $days, $id]);
                    
                    // 3. Send Email using SmtpMailer and high-fidelity HTML template
                    require_once __DIR__ . '/../core/SmtpMailer.php';
                    $mailer = new SmtpMailer();
                    if ($mailer->isConfigured()) {
                        $htmlEmail = SmtpMailer::buildWelcomeEmail(
                            $payment['company_name'],
                            $companySlug,
                            $username,
                            $password,
                            $payment['plan_type']
                        );
                        
                        $mailer->send(
                            $payment['admin_email'],
                            'Welcome to SecGen Security - Your Workspace is Ready',
                            $htmlEmail
                        );
                    } else {
                        error_log("SmtpMailer: SMTP not configured. Manual Welcome Email NOT sent to {$payment['admin_email']}");
                    }
                    
                    // Log for local viewing
                    error_log("PROVISIONED: Company: $companySlug | User: $username | Pass: $password | Email: {$payment['admin_email']}");
                    
                    $message = "<div style='background:#10b981; color:#000; padding:15px; border-radius:8px; margin-bottom:20px; font-weight:600;'>Workspace Provisioned! Email sent to {$payment['admin_email']}. (Local Dev Note: User: $username, Pass: $password, Workspace: $companySlug)</div>";
                }
            }
        } elseif ($action === 'reject') {
            $payment = Database::fetch("SELECT * FROM payments WHERE id = ?", [$id]);
            if ($payment && $payment['status'] === 'pending') {
                Database::execute("UPDATE payments SET status = 'rejected' WHERE id = ?", [$id]);
                
                // Send Rejection Email
                require_once __DIR__ . '/../core/SmtpMailer.php';
                $mailer = new SmtpMailer();
                if ($mailer->isConfigured()) {
                    $htmlEmail = SmtpMailer::buildRejectionEmail(
                        $payment['company_name'],
                        $payment['payment_method'],
                        'The transaction details provided could not be verified by our billing team.'
                    );
                    
                    $mailer->send(
                        $payment['admin_email'],
                        'Update on Your SecGen Security Workspace Order',
                        $htmlEmail
                    );
                }
                
                $message = "<div style='background:#f43f5e; color:#fff; padding:15px; border-radius:8px; margin-bottom:20px; font-weight:600;'>Workspace order declined. Notification email successfully dispatched to {$payment['admin_email']}.</div>";
            }
        }
    } catch (Exception $e) {
        $message = "<div style='background:#ef4444; color:#fff; padding:15px; border-radius:8px; margin-bottom:20px;'>System Error: " . h($e->getMessage()) . "</div>";
    }
}

$payments = Database::fetchAll("SELECT * FROM payments ORDER BY created_at DESC");
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Platform HQ · MISSION CONTROL</title>
    <link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="../assets/css/framework.css">
    <link rel="stylesheet" href="../assets/css/cerberus.css">
    <style>
        body { background: var(--bg-dark); }
        .hq-container { max-width: 1300px; margin: 0 auto; padding: 40px 4%; }
        .hq-header { 
            display: flex; justify-content: space-between; align-items: center; 
            margin-bottom: 60px; padding-bottom: 30px;
            border-bottom: 1px solid var(--border-subtle);
        }
        .hq-title { 
            font-size: 2.2rem; font-weight: 800; letter-spacing: -2px; 
            display: flex; align-items: center; gap: 15px; 
            color: #fff;
        }
        .hq-title span { color: var(--accent-secondary); }
        .cerb-table { background: var(--bg-card); backdrop-filter: blur(20px); border-radius: var(--radius-lg); }
        .badge-pending { background: rgba(234, 179, 8, 0.1); color: #eab308; border: 1px solid rgba(234, 179, 8, 0.3); }
        .badge-approved { background: rgba(16, 185, 129, 0.1); color: #10b981; border: 1px solid rgba(16, 185, 129, 0.3); }
        .badge-rejected { background: rgba(239, 68, 68, 0.1); color: #ef4444; border: 1px solid rgba(239, 68, 68, 0.3); }
    </style>
</head>
<body>
    <div class="cursor-dot"></div>
    <div class="cursor-outline"></div>
    <div class="hq-container">
        <div class="hq-header">
            <div class="hq-title">
                <svg viewBox="0 0 24 24" width="36" height="36" fill="none" stroke="var(--accent-secondary)" stroke-width="2.5"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                MISSION <span>COMMAND</span>
            </div>
            <a href="../pages/dashboard.php" class="btn btn-outline">Exit to Dashboard</a>
        </div>

        <h2 style="margin-bottom: 24px; font-weight:800; letter-spacing:-1px;">Pending Workspace Provisioning</h2>
        <?= $message ?>
        <div class="cerb-card" style="padding:0; overflow:hidden;">
            <div class="table-responsive">
                <table class="cerb-table">
                    <thead>
                        <tr>
                            <th>Tenant ID</th>
                            <th>Company</th>
                            <th>Admin Email</th>
                            <th>Subscription</th>
                            <th>Transaction Intel</th>
                            <th>Status</th>
                            <th style="text-align:right">Command</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if(empty($payments)): ?>
                            <tr><td colspan="7" class="text-center" style="padding: 40px; color: #8b949e">No payments found.</td></tr>
                        <?php else: foreach($payments as $p): ?>
                            <tr>
                                <td>#<?= $p['id'] ?></td>
                                <td style="font-weight: 600; color: #fff;"><?= h($p['company_name']) ?></td>
                                <td><?= h($p['admin_email']) ?></td>
                                <td><?= h($p['plan_type']) ?> <br><span style="color:#a1a1aa">$<?= $p['amount'] ?></span></td>
                                <td>
                                    <span style="text-transform:uppercase; font-size:0.8rem"><?= h($p['payment_method']) ?></span><br>
                                    <span style="color:#10b981; font-family:monospace"><?= h($p['transaction_id'] ?: 'N/A') ?></span>
                                </td>
                                <td>
                                    <span class="badge badge-<?= $p['status'] ?>" style="padding:4px 8px; border-radius:4px; font-size:0.8rem; text-transform:uppercase"><?= $p['status'] ?></span>
                                </td>
                                <td style="text-align:right">
                                    <?php if($p['status'] === 'pending'): ?>
                                    <form method="post" style="display:inline-flex; gap:8px; justify-content:flex-end; width:100%;">
                                        <?= Auth::csrfField() ?>
                                        <input type="hidden" name="payment_id" value="<?= $p['id'] ?>">
                                        <button type="submit" name="action" value="approve" class="btn btn-sm btn-primary" style="background:#10b981; border:none; color:#000">Approve</button>
                                        <button type="submit" name="action" value="reject" class="btn btn-sm btn-ghost" style="border-color: #ef4444; color:#ef4444">Reject</button>
                                    </form>
                                    <?php else: ?>
                                        <span class="badge badge-info">Processed</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
    <script src="../assets/js/framework.js"></script>
</body>
</html>
