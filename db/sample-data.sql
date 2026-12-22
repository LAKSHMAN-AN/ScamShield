-- SCAMSHIELD Optional Educational Sample Dataset
-- Only inserts sample scans for an existing user if they have no scans yet.
-- Safe to run manually: mysql -u scamshield_user -p scamshield_db < db/sample-data.sql
-- Replace @demo_email below with a registered user email in your database.

SET @demo_email = 'demo@scamshield.local';
SET @demo_user_id = (SELECT id FROM users WHERE email = @demo_email LIMIT 1);

-- Insert sample URL scan (high risk lookalike)
INSERT INTO scans (
    scan_reference, user_id, scan_type, target_preview, target_content, extracted_domain,
    risk_score, risk_level, threat_category, detection_source, external_intel_status,
    summary_explanation, why_what_detected, why_is_dangerous, why_user_affected,
    why_what_to_do, why_how_to_avoid, recommended_action, created_at
)
SELECT
    'SCN-SAMPLE-URL1', @demo_user_id, 'URL',
    'http://secure-verify-paypal.login-check.xyz/account/update',
    'http://secure-verify-paypal.login-check.xyz/account/update',
    'secure-verify-paypal.login-check.xyz',
    86, 'CRITICAL', 'Brand Impersonation & Credential Phishing', 'LOCAL_HEURISTIC_ENGINE', 'UNAVAILABLE',
    'Heuristic risk score 86/100 (CRITICAL). Multiple phishing indicators including HTTP usage, impersonation keyword in subdomain, and suspicious TLD.',
    'An unencrypted HTTP web address using a high-risk domain extension (.xyz) and pretending to be PayPal in a subdomain.',
    'Attacking sites mimic trusted brands to steal passwords, OTPs, and card details. Because the link uses HTTP, data sent is also unencrypted.',
    'Entering your credentials could lead to account takeover, unauthorized payments, or identity theft.',
    'Do not open this link or enter any personal details. If concerned about your account, visit the official website by typing it manually.',
    'Always inspect the main domain just before the final slash and look for official bookmarks instead of clicking links in messages.',
    'BLOCK AND REPORT — Do not visit this URL. Report it to the impersonated organization.',
    DATE_SUB(NOW(), INTERVAL 2 DAY)
WHERE @demo_user_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM scans WHERE scan_reference = 'SCN-SAMPLE-URL1');

-- Insert sample SMS scan (OTP scam)
INSERT INTO scans (
    scan_reference, user_id, scan_type, target_preview, target_content, extracted_domain,
    risk_score, risk_level, threat_category, detection_source, external_intel_status,
    summary_explanation, why_what_detected, why_is_dangerous, why_user_affected,
    why_what_to_do, why_how_to_avoid, recommended_action, created_at
)
SELECT
    'SCN-SAMPLE-SMS1', @demo_user_id, 'SMS',
    'URGENT: Your bank account will be blocked in 2 hours. Share OTP or verify KYC immediately at bit.ly/kyc-fast',
    'URGENT: Your bank account will be blocked in 2 hours. Share OTP or verify KYC immediately at bit.ly/kyc-fast',
    'bit.ly',
    92, 'CRITICAL', 'Fake Bank / OTP Scam', 'LOCAL_HEURISTIC_ENGINE', 'UNAVAILABLE',
    'Heuristic risk score 92/100 (CRITICAL). Detected urgency pressure, KYC threat, OTP solicitation, and shortened URL.',
    'An urgent text message threatening account suspension while asking for an OTP and directing you to a shortened link.',
    'Scammers use panic and shortened links to hide malicious pages and trick victims into handing over one-time passwords.',
    'Sharing your OTP or clicking the fake KYC portal gives criminals immediate access to approve transfers from your account.',
    'Never share OTP codes. Ignore the link, block the sender, and call the number printed on the back of your bank card.',
    'Legitimate banks never ask for OTPs, PINs, or urgent KYC updates through shortened SMS links.',
    'HIGH ALERT — Do not share any OTP and do not tap the shortened link.',
    DATE_SUB(NOW(), INTERVAL 1 DAY)
WHERE @demo_user_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM scans WHERE scan_reference = 'SCN-SAMPLE-SMS1');

-- Insert sample Email scan (credential phishing)
INSERT INTO scans (
    scan_reference, user_id, scan_type, target_preview, target_content, extracted_domain,
    risk_score, risk_level, threat_category, detection_source, external_intel_status,
    summary_explanation, why_what_detected, why_is_dangerous, why_user_affected,
    why_what_to_do, why_how_to_avoid, recommended_action, created_at
)
SELECT
    'SCN-SAMPLE-EML1', @demo_user_id, 'EMAIL',
    'Password Expiry Notice - Confirm your corporate mailbox immediately',
    'Dear User, your corporate password expires today. Please open the attached invoice.html and sign in immediately at http://mail-reset-verify.top/login',
    'mail-reset-verify.top',
    82, 'CRITICAL', 'Credential Harvesting Email', 'LOCAL_HEURISTIC_ENGINE', 'UNAVAILABLE',
    'Heuristic risk score 82/100 (CRITICAL). Generic greeting, urgency deadline, suspicious HTML attachment reference, and unencrypted phishing URL.',
    'An email claiming urgent password expiry, referencing an HTML attachment, and linking to an unfamiliar unencrypted login page.',
    'HTML attachments and fake login portals are widely used to steal mailbox passwords silently.',
    'Attackers could read private emails, reset other linked accounts, and send phishing messages to your contacts.',
    'Do not open the referenced attachment or click links. Report the email to your IT or security team.',
    'Verify sender email domains carefully and manage passwords directly inside your official account settings.',
    'QUARANTINE — Delete or report this email as phishing.',
    DATE_SUB(NOW(), INTERVAL 3 DAY)
WHERE @demo_user_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM scans WHERE scan_reference = 'SCN-SAMPLE-EML1');

-- Insert sample low-risk URL scan
INSERT INTO scans (
    scan_reference, user_id, scan_type, target_preview, target_content, extracted_domain,
    risk_score, risk_level, threat_category, detection_source, external_intel_status,
    summary_explanation, why_what_detected, why_is_dangerous, why_user_affected,
    why_what_to_do, why_how_to_avoid, recommended_action, created_at
)
SELECT
    'SCN-SAMPLE-URL2', @demo_user_id, 'URL',
    'https://docs.github.com/en/get-started',
    'https://docs.github.com/en/get-started',
    'docs.github.com',
    6, 'LOW', 'No Major Heuristic Red Flags', 'LOCAL_HEURISTIC_ENGINE', 'UNAVAILABLE',
    'Heuristic risk score 6/100 (LOW). No major suspicious heuristic patterns detected. Heuristic checks cannot guarantee complete safety.',
    'A standard HTTPS URL with a clean domain structure and no obvious phishing patterns.',
    'Even low-risk URLs can occasionally host compromised content, so stay mindful before entering sensitive data.',
    'Minimal heuristic risk observed, though caution is always smart when clicking unfamiliar links.',
    'Proceed carefully and verify the website name in your browser address bar before signing in.',
    'Use bookmarks for important portals and keep your browser updated.',
    'LOW HEURISTIC RISK — Stay cautious and verify the site context before sharing sensitive info.',
    DATE_SUB(NOW(), INTERVAL 4 DAY)
WHERE @demo_user_id IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM scans WHERE scan_reference = 'SCN-SAMPLE-URL2');
