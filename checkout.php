<?php
// checkout.php — Subscription Payment Form (Supports automated bSecure Card Checkout + Manual EasyPaisa/NayaPay)
require_once __DIR__ . '/core/Auth.php';
require_once __DIR__ . '/config/constants.php';
require_once __DIR__ . '/core/Database.php';
require_once __DIR__ . '/core/BsecureGateway.php';

$plan = $_GET['plan'] ?? 'monthly';
$prices = ['trial' => 49, 'monthly' => 149, 'quarterly' => 399];
$price = $prices[$plan] ?? 149;

// Ensure database tables support bSecure transactions and multi-tenancy
try {
    Database::execute("CREATE TABLE IF NOT EXISTS payments (
        id INT AUTO_INCREMENT PRIMARY KEY,
        company_name VARCHAR(255) NOT NULL,
        admin_email VARCHAR(255) NOT NULL,
        plan_type VARCHAR(50) NOT NULL,
        amount DECIMAL(10, 2) NOT NULL,
        payment_method VARCHAR(50) NOT NULL,
        transaction_id VARCHAR(255) NULL,
        status ENUM('pending', 'approved', 'rejected') DEFAULT 'pending',
        company_slug VARCHAR(100) NULL,
        expires_at TIMESTAMP NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )");
} catch (Exception $e) {}

$success = isset($_GET['success']) && $_GET['success'] === 'true';
$error = $_GET['error'] ?? '';

$company_slug = $_GET['workspace'] ?? '';
$username = $_GET['username'] ?? '';
$password = $_GET['password'] ?? '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // CSRF protection
    if (!Auth::verifyCSRF($_POST['csrf_token'] ?? '')) {
        $error = 'Security token expired. Please refresh and try again.';
    } else {
    $company = substr(trim($_POST['company'] ?? ''), 0, 255);
    $email = filter_var(trim($_POST['email'] ?? ''), FILTER_SANITIZE_EMAIL);
    $method = trim($_POST['payment_method'] ?? 'card');
    
    // Server-side validation
    if (empty($company) || empty($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = 'Valid company name and email address are required.';
    } elseif (!in_array($method, ['card', 'easypaisa', 'nayapay'])) {
        $error = 'Invalid payment method selected.';
    } else {
    
    if ($method === 'card') {
        // Check if bSecure keys are configured to process live payments
        $bsecureActive = defined('SECRET_BSECURE_CLIENT_SECRET') 
            && SECRET_BSECURE_CLIENT_SECRET !== 'PASTE_YOUR_COPIED_CLIENT_SECRET_HERE' 
            && !empty(SECRET_BSECURE_CLIENT_SECRET);
            
        if ($bsecureActive) {
            // Live/Sandbox API call to bSecure
            $bsecureOrder = BsecureGateway::createCheckoutOrder($company, $email, $plan, $price);
            
            if ($bsecureOrder && !empty($bsecureOrder['checkout_url'])) {
                // Record the pending payment with the bSecure order reference
                Database::insert(
                    "INSERT INTO payments (company_name, admin_email, plan_type, amount, payment_method, transaction_id, status) VALUES (?, ?, ?, ?, 'bsecure', ?, 'pending')", 
                    [$company, $email, $plan, $price, $bsecureOrder['order_reference']]
                );
                
                // Redirect user's browser directly to the official bSecure checkout page
                header("Location: " . $bsecureOrder['checkout_url']);
                exit;
            }
        }
        
        // Fallback: Local Interactive Sandbox Simulator
        $simulatorUrl = "api/bsecure_callback.php?simulator=true&company=" . urlencode($company) . "&email=" . urlencode($email) . "&plan=" . urlencode($plan) . "&price=" . urlencode($price);
        header("Location: " . $simulatorUrl);
        exit;
        
    } else {
        // Manual local checkout logic for EasyPaisa / NayaPay (Requires Super-Admin Manual Approval)
        $tid = '';
        if ($method === 'easypaisa') {
            $tid = trim($_POST['tid'] ?? '');
        } elseif ($method === 'nayapay') {
            $tid = trim($_POST['nayapay_tid'] ?? '');
        }
        
        Database::insert(
            "INSERT INTO payments (company_name, admin_email, plan_type, amount, payment_method, transaction_id, status) VALUES (?, ?, ?, ?, ?, ?, 'pending')", 
            [$company, $email, $plan, $price, $method, $tid]
        );
        
        header("Location: checkout.php?success=true&manual=true");
        exit;
    }
    } // close validation else
    } // close CSRF else
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Checkout · SecGen Security</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="assets/css/cerberus.css">
    <style>
        body { background-color: #050507; color: #fff; font-family: 'Inter', sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
        .checkout-container { background: rgba(15, 15, 20, 0.75); border: 1px solid rgba(255,255,255,0.06); padding: 40px; border-radius: 20px; width: 100%; max-width: 520px; backdrop-filter: blur(25px); box-shadow: 0 20px 50px rgba(0,0,0,0.5); }
        .checkout-header { text-align: center; margin-bottom: 30px; }
        .checkout-header h2 { margin: 0 0 10px 0; font-weight: 800; font-size: 1.9rem; letter-spacing: -0.5px; background: linear-gradient(135deg, #fff, #a1a1aa); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
        .price-tag { font-size: 2.8rem; font-weight: 800; color: #6366f1; text-shadow: 0 0 20px rgba(99, 102, 241, 0.2); margin-bottom: 5px; }
        
        .method-selector { display: flex; gap: 8px; margin-bottom: 25px; background: rgba(0,0,0,0.4); padding: 5px; border-radius: 12px; border: 1px solid rgba(255,255,255,0.03); }
        .method-btn { flex: 1; padding: 12px; border-radius: 9px; border: none; background: transparent; color: #8e8e93; cursor: pointer; font-weight: 600; font-size: 0.9rem; transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1); }
        .method-btn.active { background: #6366f1; color: #fff; box-shadow: 0 4px 12px rgba(99, 102, 241, 0.3); }
 
        .field { margin-bottom: 20px; }
        .field label { display: block; margin-bottom: 8px; color: #a1a1aa; font-size: 0.88rem; font-weight: 500; }
        .input { width: 100%; padding: 13px; border-radius: 10px; border: 1px solid rgba(255,255,255,0.08); background: rgba(0,0,0,0.45); color: #fff; font-size: 1rem; transition: border-color 0.25s; box-sizing: border-box; }
        .input:focus { outline: none; border-color: #6366f1; box-shadow: 0 0 0 2px rgba(99, 102, 241, 0.15); }
        
        .ep-instructions { background: rgba(255, 255, 255, 0.02); padding: 20px; border-radius: 14px; margin-bottom: 20px; border-left: 4px solid #10b981; border: 1px solid rgba(255,255,255,0.04); border-left-width: 4px; }
        .ep-detail { display: flex; justify-content: space-between; margin-bottom: 10px; font-size: 0.95rem; }
        .ep-label { color: #8e8e93; }
        .ep-value { font-weight: 700; color: #fff; font-family: monospace; }
 
        .row { display: flex; gap: 15px; }
        .row .field { flex: 1; }
        
        .success-box { text-align: center; }
        .success-icon { width: 64px; height: 64px; background: rgba(16, 185, 129, 0.1); color: #10b981; border-radius: 50px; display: inline-flex; align-items: center; justify-content: center; margin-bottom: 20px; border: 1px solid rgba(16, 185, 129, 0.2); box-shadow: 0 0 30px rgba(16, 185, 129, 0.15); animation: pulse 2s infinite; }
        
        /* Premium Credential Visualizer Styles */
        .cred-card { background: rgba(0,0,0,0.5); border: 1px solid rgba(255,255,255,0.05); border-radius: 12px; padding: 20px; margin: 25px 0; text-align: left; position: relative; }
        .cred-title { font-size: 0.8rem; text-transform: uppercase; color: #8e8e93; font-weight: 700; letter-spacing: 1px; margin-bottom: 15px; border-bottom: 1px solid rgba(255,255,255,0.05); padding-bottom: 8px; }
        .cred-field { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; background: rgba(255,255,255,0.02); padding: 8px 12px; border-radius: 8px; border: 1px solid rgba(255,255,255,0.03); }
        .cred-field:last-child { margin-bottom: 0; }
        .cred-label { font-size: 0.85rem; color: #a1a1aa; }
        .cred-value { font-family: 'Courier New', monospace; font-size: 0.95rem; font-weight: 700; color: #38bdf8; display: flex; align-items: center; gap: 8px; }
        .copy-btn { background: none; border: none; color: #8e8e93; cursor: pointer; padding: 4px; border-radius: 4px; display: inline-flex; align-items: center; justify-content: center; transition: all 0.2s; }
        .copy-btn:hover { color: #fff; background: rgba(255,255,255,0.1); }
        
        .alert-bar { background: rgba(99, 102, 241, 0.1); border: 1px solid rgba(99, 102, 241, 0.2); color: #818cf8; padding: 14px; border-radius: 10px; font-size: 0.85rem; margin-top: 20px; line-height: 1.4; display: flex; gap: 10px; align-items: center; text-align: left; }
        
        .btn-submit { background: #6366f1; color: #fff; padding: 15px; font-size: 1.05rem; font-weight: 700; border-radius: 10px; border: none; width: 100%; cursor: pointer; transition: all 0.3s; box-shadow: 0 4px 20px rgba(99, 102, 241, 0.25); display: flex; justify-content: center; align-items: center; gap: 10px; }
        .btn-submit:hover { background: #4f46e5; box-shadow: 0 6px 24px rgba(99, 102, 241, 0.35); transform: translateY(-1px); }
        
        .error-banner { background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.2); color: #f87171; padding: 15px; border-radius: 10px; font-size: 0.9rem; margin-bottom: 20px; text-align: center; }
        
        .hidden { display: none; }
        @keyframes pulse {
            0% { transform: scale(1); box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.3); }
            70% { transform: scale(1.03); box-shadow: 0 0 0 10px rgba(16, 185, 129, 0); }
            100% { transform: scale(1); box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
        }
        @media (max-width: 520px) {
            body { padding: 12px; }
            .checkout-container { padding: 24px 18px; border-radius: 16px; }
            .checkout-header h2 { font-size: 1.5rem; }
            .price-tag { font-size: 2.2rem; }
            .method-selector { flex-direction: column; }
            .row { flex-direction: column; gap: 0; }
            .cred-field { flex-direction: column; align-items: flex-start; gap: 6px; }
            .btn-submit { font-size: 0.95rem; padding: 14px; }
        }
    </style>
</head>
<body>

    <div class="checkout-container">
        <?php if ($success): ?>
            <div class="success-box">
                <div class="success-icon">
                    <svg viewBox="0 0 24 24" width="32" height="32" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"></polyline></svg>
                </div>
                
                <?php if (isset($_GET['manual'])): ?>
                    <h2>Subscription Saved!</h2>
                    <p style="color:#a1a1aa; line-height:1.5;">Your payment transaction has been submitted for verification. Your workspace will be provisioned automatically once approved by the administrator.</p>
                    <a href="login.php" class="btn-submit" style="margin-top:25px; text-decoration:none;">Go to Login Portal</a>
                <?php else: ?>
                    <h2>Workspace Provisioned!</h2>
                    <p style="color:#a1a1aa; font-size:0.95rem; margin-bottom:0;">Your secure sandbox environment is now active. Your generated developer details are shown below:</p>
                    
                    <!-- High-Fidelity Credentials Block -->
                    <div class="cred-card">
                        <div class="cred-title">Access Credentials</div>
                        
                        <div class="cred-field">
                            <span class="cred-label">Workspace URL:</span>
                            <span class="cred-value">
                                <span id="val-ws"><?= htmlspecialchars($company_slug) ?>.secgen.com</span>
                                <button type="button" class="copy-btn" onclick="copyText('val-ws', this)" title="Copy Workspace URL">
                                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
                                </button>
                            </span>
                        </div>
                        
                        <div class="cred-field">
                            <span class="cred-label">Username:</span>
                            <span class="cred-value">
                                <span id="val-user"><?= htmlspecialchars($username) ?></span>
                                <button type="button" class="copy-btn" onclick="copyText('val-user', this)" title="Copy Username">
                                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
                                </button>
                            </span>
                        </div>
                        
                        <div class="cred-field">
                            <span class="cred-label">Temporary Password:</span>
                            <span class="cred-value" style="color: #10b981;">
                                <span id="val-pass" data-real="<?= htmlspecialchars($password) ?>">••••••••</span>
                                <button type="button" class="copy-btn" onclick="togglePasswordVisibility(this)" title="Toggle Visibility" style="margin-right: -4px;">
                                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" id="eye-icon"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
                                </button>
                                <button type="button" class="copy-btn" onclick="copyText('val-pass', this)" title="Copy Password">
                                    <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
                                </button>
                            </span>
                        </div>
                    </div>
                    
                    <div class="alert-bar">
                        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" style="flex-shrink:0"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"></path><polyline points="22,6 12,13 2,6"></polyline></svg>
                        <span>A secure welcome email with these details has been dispatched to your email address. Please change your password upon logging in.</span>
                    </div>

                    <a href="login.php" class="btn-submit" style="margin-top:25px; text-decoration:none;">Log in to Platform Control Center &rarr;</a>
                <?php endif; ?>
            </div>
        <?php else: ?>
            <div class="checkout-header">
                <h2>Complete Purchase</h2>
                <div class="price-tag">$<?= $price ?></div>
                <p style="color:#a1a1aa; margin:0; font-size:0.95rem;">Setting up enterprise workspace & audit trails.</p>
            </div>

            <?php if (!empty($error)): ?>
                <div class="error-banner">
                    <strong>Integration Error:</strong> <?= htmlspecialchars($error) ?>
                </div>
            <?php endif; ?>

            <div class="method-selector">
                <button type="button" class="method-btn active" onclick="setMethod('card', this)">Credit/Debit Card</button>
                <button type="button" class="method-btn" onclick="setMethod('easypaisa', this)">EasyPaisa</button>
                <button type="button" class="method-btn" onclick="setMethod('nayapay', this)">NayaPay</button>
            </div>

            <form method="post" id="checkout-form">
                <?= Auth::csrfField() ?>
                <input type="hidden" name="payment_method" id="payment_method" value="card">
                
                <div class="field">
                    <label>Company / Workspace Name</label>
                    <input type="text" name="company" class="input" required placeholder="e.g. Acme Corp">
                </div>
                <div class="field">
                    <label>Admin Email Address</label>
                    <input type="email" name="email" class="input" required placeholder="admin@acme.com">
                </div>

                <!-- Card Form -->
                <div id="card-form">
                    <div style="background:rgba(99, 102, 241, 0.04); border:1px solid rgba(99, 102, 241, 0.15); padding:16px; border-radius:10px; font-size:0.85rem; color:#818cf8; margin-bottom:20px; display:flex; gap:10px; align-items:center;">
                        <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" style="flex-shrink:0"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                        <span>You will be redirected to the secure <strong>bSecure Checkout</strong> portal to complete card processing.</span>
                    </div>
                </div>

                <!-- EasyPaisa Form -->
                <div id="easypaisa-form" class="hidden">
                    <div class="ep-instructions">
                        <p style="margin-top:0; font-size:0.88rem; color:#a1a1aa">Send the equivalent PKR subscription fee to this EasyPaisa merchant account:</p>
                        <div class="ep-detail">
                            <span class="ep-label">Account Number:</span>
                            <span class="ep-value"><?= PAY_EASYPAISA_NUMBER ?></span>
                        </div>
                        <div class="ep-detail">
                            <span class="ep-label">Account Name:</span>
                            <span class="ep-value"><?= PAY_EASYPAISA_NAME ?></span>
                        </div>
                    </div>
                    <div class="field">
                        <label>Transaction ID (TID)</label>
                        <input type="text" class="input" name="tid" placeholder="Enter the 11-digit receipt TID">
                    </div>
                </div>

                <!-- NayaPay Form -->
                <div id="nayapay-form" class="hidden">
                    <div class="ep-instructions" style="border-left-color: #ff5e00;">
                        <p style="margin-top:0; font-size:0.88rem; color:#a1a1aa">Send the equivalent PKR subscription fee to this NayaPay merchant wallet:</p>
                        <div class="ep-detail">
                            <span class="ep-label">Account Number:</span>
                            <span class="ep-value"><?= PAY_NAYAPAY_NUMBER ?></span>
                        </div>
                        <div class="ep-detail">
                            <span class="ep-label">Account Name:</span>
                            <span class="ep-value"><?= PAY_NAYAPAY_NAME ?></span>
                        </div>
                    </div>
                    <div class="field">
                        <label>Transaction ID (TID)</label>
                        <input type="text" class="input" name="nayapay_tid" placeholder="Enter the 11-digit receipt TID">
                    </div>
                </div>

                <button type="submit" class="btn-submit" id="submit-text">
                    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2.5"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect><path d="M7 11V7a5 5 0 0 1 10 0v4"></path></svg>
                    <span>Secure Checkout via bSecure</span>
                </button>
            </form>
        <?php endif; ?>
    </div>

    <script>
        function setMethod(method, btnElement) {
            document.querySelectorAll('.method-btn').forEach(btn => btn.classList.remove('active'));
            btnElement.classList.add('active');
            
            document.getElementById('payment_method').value = method;
            
            document.getElementById('card-form').classList.add('hidden');
            document.getElementById('easypaisa-form').classList.add('hidden');
            document.getElementById('nayapay-form').classList.add('hidden');
            
            const submitBtn = document.getElementById('submit-text');
            
            if (method === 'card') {
                document.getElementById('card-form').classList.remove('hidden');
                submitBtn.querySelector('span').innerText = 'Secure Checkout via bSecure';
            } else if (method === 'easypaisa') {
                document.getElementById('easypaisa-form').classList.remove('hidden');
                submitBtn.querySelector('span').innerText = 'Submit Transaction receipt';
            } else if (method === 'nayapay') {
                document.getElementById('nayapay-form').classList.remove('hidden');
                submitBtn.querySelector('span').innerText = 'Submit Transaction receipt';
            }
        }
        
        function copyText(elementId, btn) {
            const el = document.getElementById(elementId);
            let textToCopy = el.innerText;
            if (el.hasAttribute('data-real')) {
                textToCopy = el.getAttribute('data-real');
            }
            navigator.clipboard.writeText(textToCopy).then(() => {
                const origIcon = btn.innerHTML;
                btn.innerHTML = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="#10b981" stroke-width="2.5"><polyline points="20 6 9 17 4 12"></polyline></svg>';
                setTimeout(() => {
                    btn.innerHTML = origIcon;
                }, 2000);
            });
        }

        function togglePasswordVisibility(btn) {
            const passEl = document.getElementById('val-pass');
            const realPass = passEl.getAttribute('data-real');
            const eyeIcon = document.getElementById('eye-icon');
            
            if (passEl.innerText === '••••••••') {
                passEl.innerText = realPass;
                eyeIcon.innerHTML = '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line>';
            } else {
                passEl.innerText = '••••••••';
                eyeIcon.innerHTML = '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle>';
            }
        }
    </script>
</body>
</html>
