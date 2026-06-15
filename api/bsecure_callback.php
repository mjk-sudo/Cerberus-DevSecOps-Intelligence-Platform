<?php
// api/bsecure_callback.php — Secure redirect callback handler for bSecure payments
ini_set('display_errors', 0);
error_reporting(E_ALL);

require_once __DIR__ . '/../core/Auth.php';
require_once __DIR__ . '/../core/Database.php';
require_once __DIR__ . '/../core/BsecureGateway.php';

// Sanitize all incoming callback parameters
$orderRef = preg_replace('/[^a-zA-Z0-9_\-]/', '', $_GET['order_ref'] ?? $_GET['order_id'] ?? '');
$status   = in_array($_GET['status'] ?? '', ['approved', 'rejected', 'failed']) ? $_GET['status'] : 'approved';
$company  = substr(trim($_GET['company'] ?? ''), 0, 255);
$email    = filter_var(trim($_GET['email'] ?? ''), FILTER_SANITIZE_EMAIL);
$plan     = in_array($_GET['plan'] ?? '', ['trial', 'monthly', 'quarterly']) ? $_GET['plan'] : 'monthly';
$price    = max(0, min(9999, (float)($_GET['price'] ?? 149.00)));

try {
    // 1. Check if this is a Local Simulator Trigger
    if (empty($orderRef) && isset($_GET['simulator'])) {
        // Validate required fields for simulator
        if (empty($company) || empty($email) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            header('Location: ../checkout.php?error=' . urlencode('Company name and valid email are required.'));
            exit;
        }
        $orderRef = 'SIM_' . time() . '_' . bin2hex(random_bytes(4));
        
        // Insert a new pending payment record for simulation
        $paymentId = Database::insert(
            "INSERT INTO payments (company_name, admin_email, plan_type, amount, payment_method, transaction_id, status) VALUES (?, ?, ?, ?, 'bsecure', ?, 'pending')", 
            [$company, $email, $plan, $price, $orderRef]
        );
        
        // Auto-provision the simulated workspace
        $res = BsecureGateway::provisionWorkspace($paymentId);
        
        if ($res && $res['success']) {
            header("Location: ../checkout.php?success=true&workspace=" . urlencode($res['company_slug']) . "&username=" . urlencode($res['username']) . "&password=" . urlencode($res['password']));
            exit;
        } else {
            $err = $res['error'] ?? 'Provisioning failed.';
            die("<pre style='color:#ef4444; background:#000; padding:20px; font-family:monospace'>Simulator Provisioning Error: " . htmlspecialchars($err) . "</pre>");
        }
    }

    // 2. Real bSecure Redirect Flow
    if (!empty($orderRef)) {
        // Look up the existing payment record by the bSecure order reference (stored in transaction_id)
        $payment = Database::fetch("SELECT id, status FROM payments WHERE transaction_id = ?", [$orderRef]);
        
        if (!$payment) {
            // If the record was not created during initial API call, insert it now as pending
            $paymentId = Database::insert(
                "INSERT INTO payments (company_name, admin_email, plan_type, amount, payment_method, transaction_id, status) VALUES (?, ?, ?, ?, 'bsecure', ?, 'pending')", 
                [$company ?: 'Bsecure Company', $email ?: 'bsecure@customer.com', $plan, $price, $orderRef]
            );
        } else {
            $paymentId = (int)$payment['id'];
        }

        // Only provision if the payment is still marked as pending
        if ($payment && $payment['status'] === 'approved') {
            header("Location: ../checkout.php?success=true");
            exit;
        }

        if ($status === 'approved') {
            // Instantly provision workspace
            $res = BsecureGateway::provisionWorkspace($paymentId);
            if ($res && $res['success']) {
                header("Location: ../checkout.php?success=true&workspace=" . urlencode($res['company_slug']) . "&username=" . urlencode($res['username']) . "&password=" . urlencode($res['password']));
                exit;
            } else {
                $err = $res['error'] ?? 'Uniqueness collision.';
                header("Location: ../checkout.php?error=" . urlencode($err));
                exit;
            }
        } else {
            // Retrieve payment info to send notification
            $payment = Database::fetch("SELECT company_name, admin_email, payment_method FROM payments WHERE id = ?", [$paymentId]);
            
            // Mark payment as rejected/failed
            Database::execute("UPDATE payments SET status = 'rejected' WHERE id = ?", [$paymentId]);
            
            if ($payment) {
                require_once __DIR__ . '/../core/SmtpMailer.php';
                $mailer = new SmtpMailer();
                if ($mailer->isConfigured()) {
                    $htmlEmail = SmtpMailer::buildRejectionEmail(
                        $payment['company_name'],
                        $payment['payment_method'],
                        'The payment gateway reported a failed checkout transaction.'
                    );
                    $mailer->send(
                        $payment['admin_email'],
                        'Update on Your SecGen Security Workspace Order',
                        $htmlEmail
                    );
                }
            }
            
            header("Location: ../checkout.php?error=Payment+was+not+completed+successfully");
            exit;
        }
    }

    // Direct access safety check
    header('Location: ../checkout.php?error=' . urlencode('Invalid callback request.'));
    exit;

} catch (Exception $e) {
    error_log("BSECURE CALLBACK CRITICAL SYSTEM EXCEPTION: " . $e->getMessage());
    header('Location: ../checkout.php?error=' . urlencode('A system error occurred during payment processing. Please contact support.'));
    exit;
}
