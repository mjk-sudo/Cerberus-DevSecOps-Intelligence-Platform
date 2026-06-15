<?php
// core/BsecureGateway.php — Production-grade bSecure payments and workspace provisioning module

class BsecureGateway {
    
    /**
     * Resolves the API endpoint base URL depending on the configured mode.
     */
    private static function getBaseUrl(): string {
        $sandbox = defined('BSECURE_SANDBOX') ? BSECURE_SANDBOX : true;
        return $sandbox ? 'https://api.sandbox.bsecure.pk' : 'https://api.bsecure.pk';
    }

    /**
     * Authenticates with bSecure using Client Credentials OAuth2 flow.
     */
    public static function getAccessToken(): ?string {
        if (!defined('SECRET_BSECURE_CLIENT_SECRET') || SECRET_BSECURE_CLIENT_SECRET === 'PASTE_YOUR_COPIED_CLIENT_SECRET_HERE' || empty(SECRET_BSECURE_CLIENT_SECRET)) {
            return null;
        }

        $url = self::getBaseUrl() . '/v1/oauth/token';
        
        $payload = json_encode([
            'client_id' => SECRET_BSECURE_CLIENT_ID,
            'client_secret' => SECRET_BSECURE_CLIENT_SECRET,
            'grant_type' => 'client_credentials'
        ]);

        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_HTTPHEADER, [
            'Content-Type: application/json',
            'Accept: application/json'
        ]);
        curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false); // For local development SSL compatibility
        curl_setopt($ch, CURLOPT_TIMEOUT, 10);
        
        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($httpCode === 200 && $response) {
            $data = json_decode($response, true);
            return $data['access_token'] ?? null;
        }

        return null;
    }

    /**
     * Registers a new subscription order with bSecure and retrieves the secure checkout URL.
     */
    public static function createCheckoutOrder(string $company, string $email, string $plan, float $price): ?array {
        $token = self::getAccessToken();
        
        // If credentials are not present or authentication failed, return null to activate Local Simulation fallback
        if (!$token) {
            return null;
        }

        $url = self::getBaseUrl() . '/v1/order/create';
        $orderId = 'SEC_' . time() . '_' . rand(1000, 9999);

        // Formulate standard bSecure universal order payload
        $payload = json_encode([
            'order_id' => $orderId,
            'order_charge' => [
                'sub_total' => (float)$price,
                'discount' => 0.00,
                'total' => (float)$price
            ],
            'customer' => [
                'name' => $company . ' Admin',
                'email' => $email,
                'country_code' => '92',
                'phone_number' => '3001234567'
            ],
            'cart_items' => [
                [
                    'product_name' => 'SecGen ' . ucfirst($plan) . ' Subscription',
                    'product_price' => (float)$price,
                    'product_quantity' => 1
                ]
            ],
            'shipment_details' => [
                'shipping_address' => 'Digital SaaS Delivery via Email',
                'city' => 'Karachi',
                'country' => 'Pakistan'
            ],
            'store_id' => defined('SECRET_BSECURE_STORE_ID') ? SECRET_BSECURE_STORE_ID : '',
            'merchant_id' => defined('SECRET_BSECURE_MERCHANT_ID') ? SECRET_BSECURE_MERCHANT_ID : ''
        ]);

        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_HTTPHEADER, [
            'Authorization: Bearer ' . $token,
            'Content-Type: application/json',
            'Accept: application/json'
        ]);
        curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
        curl_setopt($ch, CURLOPT_TIMEOUT, 15);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($httpCode === 200 && $response) {
            $data = json_decode($response, true);
            if (!empty($data['checkout_url'])) {
                return [
                    'checkout_url' => $data['checkout_url'],
                    'order_reference' => $data['order_reference'] ?? $orderId,
                    'merchant_order_id' => $orderId
                ];
            }
        }

        return null;
    }

    /**
     * Centralized workspace provisioning engine. 
     * Takes a pending payment, generates tenant credentials, saves to database, and triggers the welcome email.
     */
    public static function provisionWorkspace(int $paymentId): ?array {
        // Enforce safe migrations for company_slug and expires_at columns if not already added
        try { Database::execute("ALTER TABLE payments ADD COLUMN company_slug VARCHAR(100) NULL"); } catch (Exception $e) {}
        try { Database::execute("ALTER TABLE payments ADD COLUMN expires_at TIMESTAMP NULL"); } catch (Exception $e) {}
        try { Database::execute("ALTER TABLE users ADD COLUMN company_id VARCHAR(100) DEFAULT 'secgen'"); } catch (Exception $e) {}

        // Read the payment record
        $payment = Database::fetch("SELECT * FROM payments WHERE id = ?", [$paymentId]);
        if (!$payment || $payment['status'] !== 'pending') {
            return null;
        }

        // 1. Generate Multi-Tenant Credentials
        $companySlug = strtolower(preg_replace('/[^a-z0-9]/i', '', $payment['company_name']));
        $username = 'admin_' . $companySlug;
        
        // Verify username or email uniqueness
        $existing = Database::fetch("SELECT id FROM users WHERE username = ? OR email = ?", [$username, $payment['admin_email']]);
        if ($existing) {
            return [
                'success' => false,
                'error' => 'A tenant administrator with this username (' . $username . ') or email already exists.'
            ];
        }

        $password = bin2hex(random_bytes(4)); // Generate a secure 8-character temporary password
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
        
        // 2. Insert the Customer Admin
        Database::execute(
            "INSERT INTO users (username, password_hash, email, full_name, role, company_id) VALUES (?, ?, ?, ?, 'admin', ?)",
            [$username, $hash, $payment['admin_email'], $payment['company_name'] . ' Admin', $companySlug]
        );
        
        // Calculate Expiration Date based on Subscription Plan
        $days = 30;
        if ($payment['plan_type'] === 'quarterly') $days = 90;
        if ($payment['plan_type'] === 'trial') $days = 14;

        Database::execute(
            "UPDATE payments SET status = 'approved', company_slug = ?, expires_at = DATE_ADD(NOW(), INTERVAL ? DAY) WHERE id = ?", 
            [$companySlug, $days, $paymentId]
        );
        
        // 3. Dispatch Professional Welcome Email via SMTP
        require_once __DIR__ . '/SmtpMailer.php';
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
            error_log("SmtpMailer: SMTP not configured. Email NOT sent to {$payment['admin_email']}");
        }
        
        // Log to local server log for easy developer reference
        error_log("PROVISIONED SUCCESS: Company: $companySlug | Username: $username | Temporary Password: $password | Email: {$payment['admin_email']}");
        
        return [
            'success' => true,
            'company_slug' => $companySlug,
            'username' => $username,
            'password' => $password
        ];
    }
}
