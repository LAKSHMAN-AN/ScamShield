package com.scamshield.service;

import com.scamshield.config.AppProperties;
import com.scamshield.dto.auth.*;
import com.scamshield.entity.EmailOtp;
import com.scamshield.entity.Role;
import com.scamshield.entity.RoleName;
import com.scamshield.entity.User;
import com.scamshield.exception.ApiException;
import com.scamshield.repository.EmailOtpRepository;
import com.scamshield.repository.RoleRepository;
import com.scamshield.repository.UserRepository;
import com.scamshield.security.JwtService;
import com.scamshield.security.UserPrincipal;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;

@Service
public class AuthService {

    private static final SecureRandom OTP_RANDOM = new SecureRandom();

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final EmailOtpRepository emailOtpRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final AuditLogService auditLogService;
    private final EmailService emailService;
    private final AppProperties appProperties;

    public AuthService(UserRepository userRepository,
                       RoleRepository roleRepository,
                       EmailOtpRepository emailOtpRepository,
                       PasswordEncoder passwordEncoder,
                       AuthenticationManager authenticationManager,
                       JwtService jwtService,
                       AuditLogService auditLogService,
                       EmailService emailService,
                       AppProperties appProperties) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.emailOtpRepository = emailOtpRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.auditLogService = auditLogService;
        this.emailService = emailService;
        this.appProperties = appProperties;
    }

    public Map<String, Object> getOtpStatus() {
        boolean enabled = emailService.isEmailOtpAvailable();
        return Map.of(
                "emailOtpEnabled", enabled,
                "transport", emailService.getActiveTransport(),
                "expiryMinutes", appProperties.getMail().getOtpExpiryMinutes(),
                "resendCooldownSeconds", appProperties.getMail().getOtpResendCooldownSeconds()
        );
    }

    @Transactional
    public Map<String, Object> sendRegistrationOtp(RegisterRequest req, String clientIp) {
        if (!emailService.isEmailOtpAvailable()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "EMAIL_NOT_CONFIGURED",
                    "Email OTP delivery is not configured on this server yet (set MAIL_USERNAME & MAIL_PASSWORD).");
        }
        String normalizedEmail = req.email().trim().toLowerCase();
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new ApiException(HttpStatus.CONFLICT, "EMAIL_EXISTS", "An account with this email already exists.");
        }

        Instant now = Instant.now();
        int cooldown = Math.max(15, appProperties.getMail().getOtpResendCooldownSeconds());
        Optional<EmailOtp> existingOpt = emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc(normalizedEmail);
        if (existingOpt.isPresent()) {
            EmailOtp existing = existingOpt.get();
            long elapsed = Duration.between(existing.getLastSentAt(), now).getSeconds();
            if (elapsed < cooldown) {
                long wait = cooldown - elapsed;
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_COOLDOWN",
                        "Please wait " + wait + " seconds before requesting another OTP.");
            }
            existing.setConsumed(true);
            emailOtpRepository.save(existing);
        }

        String otpCode = String.format("%06d", OTP_RANDOM.nextInt(1_000_000));
        int expiryMins = Math.max(3, appProperties.getMail().getOtpExpiryMinutes());

        EmailOtp record = new EmailOtp();
        record.setEmail(normalizedEmail);
        record.setFullName(req.fullName().trim());
        record.setOrganization(req.organization() == null || req.organization().isBlank() ? null : req.organization().trim());
        record.setPasswordHash(passwordEncoder.encode(req.password()));
        record.setOtpHash(sha256Hex(normalizedEmail + ":" + otpCode));
        record.setExpiresAt(now.plus(Duration.ofMinutes(expiryMins)));
        record.setMaxAttempts(Math.max(3, appProperties.getMail().getOtpMaxAttempts()));
        record.setAttempts(0);
        record.setConsumed(false);
        record.setLastSentAt(now);
        emailOtpRepository.save(record);

        // Sends via SMTP; throws exception & rolls back if delivery fails so no ghost OTP stays active
        emailService.sendRegistrationOtp(normalizedEmail, record.getFullName(), otpCode, expiryMins);

        auditLogService.log(null, normalizedEmail, "OTP_SENT",
                "EMAIL_OTP", null, clientIp, "SUCCESS", "Registration verification OTP sent.");

        return Map.of(
                "email", normalizedEmail,
                "expiryMinutes", expiryMins,
                "resendCooldownSeconds", cooldown
        );
    }

    @Transactional(noRollbackFor = ApiException.class)
    public AuthResponse verifyRegistrationOtp(VerifyOtpRequest req, String clientIp) {
        String normalizedEmail = req.email().trim().toLowerCase();
        String otp = req.otp().trim();

        EmailOtp record = emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc(normalizedEmail)
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "OTP_NOT_FOUND",
                        "No pending OTP found for this email. Please request a new verification code."));

        if (record.getExpiresAt().isBefore(Instant.now())) {
            record.setConsumed(true);
            emailOtpRepository.save(record);
            throw new ApiException(HttpStatus.BAD_REQUEST, "OTP_EXPIRED",
                    "This verification code has expired. Please request a new OTP.");
        }

        if (record.getAttempts() >= record.getMaxAttempts()) {
            record.setConsumed(true);
            emailOtpRepository.save(record);
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_LOCKED",
                    "Too many incorrect attempts. Please request a new OTP.");
        }

        String candidateHash = sha256Hex(normalizedEmail + ":" + otp);
        boolean matches = MessageDigest.isEqual(
                record.getOtpHash().getBytes(StandardCharsets.UTF_8),
                candidateHash.getBytes(StandardCharsets.UTF_8));
        if (!matches) {
            record.setAttempts(record.getAttempts() + 1);
            if (record.getAttempts() >= record.getMaxAttempts()) {
                record.setConsumed(true);
            }
            emailOtpRepository.save(record);
            int remaining = Math.max(0, record.getMaxAttempts() - record.getAttempts());
            auditLogService.log(null, normalizedEmail, "OTP_VERIFY_FAILED",
                    "EMAIL_OTP", String.valueOf(record.getId()), clientIp, "FAILURE",
                    "Incorrect OTP attempt (" + remaining + " left).");
            throw new ApiException(HttpStatus.BAD_REQUEST, "OTP_INVALID",
                    remaining > 0
                            ? "Incorrect OTP code. " + remaining + " attempt(s) remaining."
                            : "Too many incorrect attempts. Please request a new OTP.");
        }

        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            record.setConsumed(true);
            emailOtpRepository.save(record);
            throw new ApiException(HttpStatus.CONFLICT, "EMAIL_EXISTS", "An account with this email already exists.");
        }

        Role userRole = roleRepository.findByName(RoleName.ROLE_USER)
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "ROLE_MISSING", "Default user role is not initialized."));

        record.setConsumed(true);
        emailOtpRepository.save(record);

        User user = new User();
        user.setFullName(record.getFullName());
        user.setEmail(normalizedEmail);
        user.setPasswordHash(record.getPasswordHash());
        user.setOrganization(record.getOrganization());
        user.setRole(userRole);
        user.setEnabled(true);
        user.setAccountLocked(false);
        user.setLastLoginAt(Instant.now());

        User saved = userRepository.save(user);
        UserPrincipal principal = new UserPrincipal(saved);
        String token = jwtService.generateToken(principal);

        auditLogService.log(saved.getId(), saved.getEmail(), "USER_REGISTER_OTP",
                "USER", String.valueOf(saved.getId()), clientIp, "SUCCESS",
                "New user verified email via OTP and registered.");

        return new AuthResponse(token, "Bearer", jwtService.getExpirationMs(), toProfile(saved));
    }

    @Transactional
    public AuthResponse register(RegisterRequest req, String clientIp) {
        if (emailService.isEmailOtpAvailable()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "OTP_VERIFICATION_REQUIRED",
                    "Email OTP verification is enabled. Please verify your email using /api/auth/register/send-otp.");
        }
        String normalizedEmail = req.email().trim().toLowerCase();
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new ApiException(HttpStatus.CONFLICT, "EMAIL_EXISTS", "An account with this email already exists.");
        }

        Role userRole = roleRepository.findByName(RoleName.ROLE_USER)
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "ROLE_MISSING", "Default user role is not initialized."));

        User user = new User();
        user.setFullName(req.fullName().trim());
        user.setEmail(normalizedEmail);
        user.setPasswordHash(passwordEncoder.encode(req.password()));
        user.setOrganization(req.organization() == null || req.organization().isBlank() ? null : req.organization().trim());
        user.setRole(userRole);
        user.setEnabled(true);
        user.setAccountLocked(false);
        user.setLastLoginAt(Instant.now());

        User saved = userRepository.save(user);
        UserPrincipal principal = new UserPrincipal(saved);
        String token = jwtService.generateToken(principal);

        auditLogService.log(saved.getId(), saved.getEmail(), "USER_REGISTER",
                "USER", String.valueOf(saved.getId()), clientIp, "SUCCESS", "New user account registered.");

        return new AuthResponse(token, "Bearer", jwtService.getExpirationMs(), toProfile(saved));
    }

    @Transactional
    public Map<String, Object> sendLoginOtp(LoginRequest req, String clientIp) {
        if (!emailService.isEmailOtpAvailable()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "EMAIL_NOT_CONFIGURED",
                    "Email OTP delivery is not configured on this server yet (set MAIL_USERNAME & MAIL_PASSWORD).");
        }
        String normalizedEmail = req.email().trim().toLowerCase();
        Optional<User> existingUserOpt = userRepository.findByEmailIgnoreCase(normalizedEmail);

        String displayName;
        String passwordHash;
        if (existingUserOpt.isPresent()) {
            // Existing user: validate password first before dispatching 2FA OTP
            try {
                authenticationManager.authenticate(
                        new UsernamePasswordAuthenticationToken(normalizedEmail, req.password()));
            } catch (RuntimeException ex) {
                auditLogService.log(null, normalizedEmail, "USER_LOGIN_FAILED",
                        "USER", null, clientIp, "FAILURE", "Failed password check before login OTP.");
                throw ex;
            }
            User existingUser = existingUserOpt.get();
            displayName = existingUser.getFullName();
            passwordHash = existingUser.getPasswordHash();
        } else {
            // New user signing in for the first time through unified Sign In page
            String provided = req.fullName() == null ? "" : req.fullName().trim();
            displayName = provided.length() >= 2 ? provided : deriveNameFromEmail(normalizedEmail);
            passwordHash = passwordEncoder.encode(req.password());
        }

        Instant now = Instant.now();
        int cooldown = Math.max(15, appProperties.getMail().getOtpResendCooldownSeconds());
        Optional<EmailOtp> prevOpt = emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc(normalizedEmail);
        if (prevOpt.isPresent()) {
            EmailOtp prev = prevOpt.get();
            long elapsed = Duration.between(prev.getLastSentAt(), now).getSeconds();
            if (elapsed < cooldown) {
                long wait = cooldown - elapsed;
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_COOLDOWN",
                        "Please wait " + wait + " seconds before requesting another OTP.");
            }
            prev.setConsumed(true);
            emailOtpRepository.save(prev);
        }

        String otpCode = String.format("%06d", OTP_RANDOM.nextInt(1_000_000));
        int expiryMins = Math.max(3, appProperties.getMail().getOtpExpiryMinutes());

        EmailOtp record = new EmailOtp();
        record.setEmail(normalizedEmail);
        record.setFullName(displayName);
        record.setOrganization(null);
        record.setPasswordHash(passwordHash);
        record.setOtpHash(sha256Hex("login:" + normalizedEmail + ":" + otpCode));
        record.setExpiresAt(now.plus(Duration.ofMinutes(expiryMins)));
        record.setMaxAttempts(Math.max(3, appProperties.getMail().getOtpMaxAttempts()));
        record.setAttempts(0);
        record.setConsumed(false);
        record.setLastSentAt(now);
        emailOtpRepository.save(record);

        emailService.sendRegistrationOtp(normalizedEmail, displayName, otpCode, expiryMins);
        auditLogService.log(existingUserOpt.map(User::getId).orElse(null), normalizedEmail, "LOGIN_OTP_SENT",
                "EMAIL_OTP", null, clientIp, "SUCCESS",
                existingUserOpt.isPresent() ? "Sign-in 2FA OTP dispatched." : "Unified sign-in OTP dispatched for new user.");

        return Map.of(
                "email", normalizedEmail,
                "isNewUser", existingUserOpt.isEmpty(),
                "expiryMinutes", expiryMins,
                "resendCooldownSeconds", cooldown
        );
    }

    @Transactional(noRollbackFor = ApiException.class)
    public AuthResponse verifyLoginOtp(VerifyOtpRequest req, String clientIp) {
        String normalizedEmail = req.email().trim().toLowerCase();
        String otp = req.otp().trim();

        EmailOtp record = emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc(normalizedEmail)
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "OTP_NOT_FOUND",
                        "No pending OTP found for this email. Please request a new code."));

        if (record.getExpiresAt().isBefore(Instant.now())) {
            record.setConsumed(true);
            emailOtpRepository.save(record);
            throw new ApiException(HttpStatus.BAD_REQUEST, "OTP_EXPIRED",
                    "This verification code has expired. Please request a new OTP.");
        }
        if (record.getAttempts() >= record.getMaxAttempts()) {
            record.setConsumed(true);
            emailOtpRepository.save(record);
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_LOCKED",
                    "Too many incorrect attempts. Please request a new OTP.");
        }

        String candidateHash = sha256Hex("login:" + normalizedEmail + ":" + otp);
        boolean matches = MessageDigest.isEqual(
                record.getOtpHash().getBytes(StandardCharsets.UTF_8),
                candidateHash.getBytes(StandardCharsets.UTF_8));
        if (!matches) {
            record.setAttempts(record.getAttempts() + 1);
            if (record.getAttempts() >= record.getMaxAttempts()) record.setConsumed(true);
            emailOtpRepository.save(record);
            int remaining = Math.max(0, record.getMaxAttempts() - record.getAttempts());
            auditLogService.log(null, normalizedEmail, "LOGIN_OTP_FAILED",
                    "EMAIL_OTP", String.valueOf(record.getId()), clientIp, "FAILURE",
                    "Incorrect login OTP attempt (" + remaining + " left).");
            throw new ApiException(HttpStatus.BAD_REQUEST, "OTP_INVALID",
                    remaining > 0
                            ? "Incorrect OTP code. " + remaining + " attempt(s) remaining."
                            : "Too many incorrect attempts. Please request a new OTP.");
        }

        record.setConsumed(true);
        emailOtpRepository.save(record);

        Optional<User> existingOpt = userRepository.findByEmailIgnoreCase(normalizedEmail);
        User user;
        String auditAction;
        if (existingOpt.isPresent()) {
            user = existingOpt.get();
            if (!user.isEnabled() || user.isAccountLocked()) {
                throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_UNAVAILABLE", "This account is disabled or locked.");
            }
            user.setLastLoginAt(Instant.now());
            user = userRepository.save(user);
            auditAction = "USER_LOGIN_OTP";
        } else {
            Role userRole = roleRepository.findByName(RoleName.ROLE_USER)
                    .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "ROLE_MISSING", "Default user role missing."));
            user = new User();
            user.setFullName(record.getFullName());
            user.setEmail(normalizedEmail);
            user.setPasswordHash(record.getPasswordHash());
            user.setRole(userRole);
            user.setEnabled(true);
            user.setAccountLocked(false);
            user.setLastLoginAt(Instant.now());
            user = userRepository.save(user);
            auditAction = "USER_REGISTER_LOGIN_OTP";
        }

        UserPrincipal principal = new UserPrincipal(user);
        String token = jwtService.generateToken(principal);
        auditLogService.log(user.getId(), user.getEmail(), auditAction,
                "USER", String.valueOf(user.getId()), clientIp, "SUCCESS",
                "User verified email OTP via unified Sign In.");
        return new AuthResponse(token, "Bearer", jwtService.getExpirationMs(), toProfile(user));
    }

    @Transactional
    public Map<String, Object> sendPasswordResetOtp(ForgotPasswordSendRequest req, String clientIp) {
        if (!emailService.isEmailOtpAvailable()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "EMAIL_NOT_CONFIGURED",
                    "Email OTP delivery is not configured on this server yet.");
        }
        String normalizedEmail = req.email().trim().toLowerCase();
        User user = userRepository.findByEmailIgnoreCase(normalizedEmail)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "ACCOUNT_NOT_FOUND",
                        "No account found with this email address."));
        if (!user.isEnabled() || user.isAccountLocked()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_UNAVAILABLE",
                    "This account is disabled or locked.");
        }

        Instant now = Instant.now();
        int cooldown = Math.max(15, appProperties.getMail().getOtpResendCooldownSeconds());
        Optional<EmailOtp> prevOpt = emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc(normalizedEmail);
        if (prevOpt.isPresent()) {
            EmailOtp prev = prevOpt.get();
            long elapsed = Duration.between(prev.getLastSentAt(), now).getSeconds();
            if (elapsed < cooldown) {
                long wait = cooldown - elapsed;
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_COOLDOWN",
                        "Please wait " + wait + " seconds before requesting another OTP.");
            }
            prev.setConsumed(true);
            emailOtpRepository.save(prev);
        }

        String otpCode = String.format("%06d", OTP_RANDOM.nextInt(1_000_000));
        int expiryMins = Math.max(3, appProperties.getMail().getOtpExpiryMinutes());

        EmailOtp record = new EmailOtp();
        record.setEmail(normalizedEmail);
        record.setFullName(user.getFullName());
        record.setOrganization(null);
        record.setPasswordHash(user.getPasswordHash());
        record.setOtpHash(sha256Hex("reset:" + normalizedEmail + ":" + otpCode));
        record.setExpiresAt(now.plus(Duration.ofMinutes(expiryMins)));
        record.setMaxAttempts(Math.max(3, appProperties.getMail().getOtpMaxAttempts()));
        record.setAttempts(0);
        record.setConsumed(false);
        record.setLastSentAt(now);
        emailOtpRepository.save(record);

        emailService.sendPasswordResetOtp(normalizedEmail, user.getFullName(), otpCode, expiryMins);
        auditLogService.log(user.getId(), normalizedEmail, "PASSWORD_RESET_OTP_SENT",
                "EMAIL_OTP", null, clientIp, "SUCCESS", "Password reset OTP dispatched.");

        return Map.of(
                "email", normalizedEmail,
                "expiryMinutes", expiryMins,
                "resendCooldownSeconds", cooldown
        );
    }

    @Transactional(noRollbackFor = ApiException.class)
    public void resetPasswordWithOtp(ResetPasswordOtpRequest req, String clientIp) {
        String normalizedEmail = req.email().trim().toLowerCase();
        String otp = req.otp().trim();

        EmailOtp record = emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc(normalizedEmail)
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "OTP_NOT_FOUND",
                        "No pending reset OTP found. Please tap 'Send OTP' first."));

        if (record.getExpiresAt().isBefore(Instant.now())) {
            record.setConsumed(true);
            emailOtpRepository.save(record);
            throw new ApiException(HttpStatus.BAD_REQUEST, "OTP_EXPIRED",
                    "This reset code has expired. Please request a new OTP.");
        }
        if (record.getAttempts() >= record.getMaxAttempts()) {
            record.setConsumed(true);
            emailOtpRepository.save(record);
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_LOCKED",
                    "Too many incorrect attempts. Please request a new OTP.");
        }

        String candidateHash = sha256Hex("reset:" + normalizedEmail + ":" + otp);
        boolean matches = MessageDigest.isEqual(
                record.getOtpHash().getBytes(StandardCharsets.UTF_8),
                candidateHash.getBytes(StandardCharsets.UTF_8));
        if (!matches) {
            record.setAttempts(record.getAttempts() + 1);
            if (record.getAttempts() >= record.getMaxAttempts()) record.setConsumed(true);
            emailOtpRepository.save(record);
            int remaining = Math.max(0, record.getMaxAttempts() - record.getAttempts());
            auditLogService.log(null, normalizedEmail, "PASSWORD_RESET_OTP_FAILED",
                    "EMAIL_OTP", String.valueOf(record.getId()), clientIp, "FAILURE",
                    "Incorrect reset OTP attempt (" + remaining + " left).");
            throw new ApiException(HttpStatus.BAD_REQUEST, "OTP_INVALID",
                    remaining > 0
                            ? "Incorrect OTP code. " + remaining + " attempt(s) remaining."
                            : "Too many incorrect attempts. Please request a new OTP.");
        }

        record.setConsumed(true);
        emailOtpRepository.save(record);

        User user = userRepository.findByEmailIgnoreCase(normalizedEmail)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "ACCOUNT_NOT_FOUND",
                        "No account found with this email address."));
        if (!user.isEnabled() || user.isAccountLocked()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_UNAVAILABLE",
                    "This account is disabled or locked.");
        }

        user.setPasswordHash(passwordEncoder.encode(req.newPassword()));
        userRepository.save(user);
        auditLogService.log(user.getId(), user.getEmail(), "USER_PASSWORD_RESET_OTP",
                "USER", String.valueOf(user.getId()), clientIp, "SUCCESS",
                "Password reset completed via verified Email OTP.");
    }

    @Transactional
    public AuthResponse login(LoginRequest req, String clientIp) {
        if (emailService.isEmailOtpAvailable()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "OTP_VERIFICATION_REQUIRED",
                    "Email OTP verification is enabled. Please use /api/auth/login/send-otp.");
        }
        String normalizedEmail = req.email().trim().toLowerCase();
        try {
            Authentication auth = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(normalizedEmail, req.password()));
            UserPrincipal principal = (UserPrincipal) auth.getPrincipal();

            User user = userRepository.findById(principal.getId())
                    .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid email or password."));
            user.setLastLoginAt(Instant.now());
            userRepository.save(user);

            String token = jwtService.generateToken(principal);
            auditLogService.log(user.getId(), user.getEmail(), "USER_LOGIN",
                    "USER", String.valueOf(user.getId()), clientIp, "SUCCESS", "User authenticated successfully.");

            return new AuthResponse(token, "Bearer", jwtService.getExpirationMs(), toProfile(user));
        } catch (RuntimeException ex) {
            auditLogService.log(null, normalizedEmail, "USER_LOGIN_FAILED",
                    "USER", null, clientIp, "FAILURE", "Failed authentication attempt.");
            throw ex;
        }
    }

    public Map<String, Object> getSetupStatus() {
        long adminCount = userRepository.countByRoleName(RoleName.ROLE_ADMIN);
        boolean tokenConfigured = appProperties.getBootstrap().getSetupToken() != null
                && !appProperties.getBootstrap().getSetupToken().isBlank();
        return Map.of(
                "adminExists", adminCount > 0,
                "setupEndpointEnabled", adminCount == 0 && tokenConfigured
        );
    }

    @Transactional
    public AuthResponse setupInitialAdmin(AdminSetupRequest req, String clientIp) {
        if (userRepository.countByRoleName(RoleName.ROLE_ADMIN) > 0) {
            throw new ApiException(HttpStatus.FORBIDDEN, "SETUP_ALREADY_COMPLETE",
                    "An administrator account already exists. Initial setup is locked.");
        }
        String expectedToken = appProperties.getBootstrap().getSetupToken();
        if (expectedToken == null || expectedToken.isBlank()) {
            throw new ApiException(HttpStatus.FORBIDDEN, "SETUP_DISABLED",
                    "Initial admin setup token is not configured in the server environment.");
        }
        if (!MessageDigest.isEqual(expectedToken.getBytes(StandardCharsets.UTF_8),
                req.setupToken().trim().getBytes(StandardCharsets.UTF_8))) {
            auditLogService.log(null, req.email(), "ADMIN_SETUP_FAILED",
                    "USER", null, clientIp, "FAILURE", "Invalid setup token submitted.");
            throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_SETUP_TOKEN", "Invalid administrator setup token.");
        }
        String email = req.email().trim().toLowerCase();
        if (userRepository.existsByEmailIgnoreCase(email)) {
            throw new ApiException(HttpStatus.CONFLICT, "EMAIL_EXISTS", "An account with this email already exists.");
        }
        Role adminRole = roleRepository.findByName(RoleName.ROLE_ADMIN)
                .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "ROLE_MISSING", "Admin role missing."));

        User admin = new User();
        admin.setFullName(req.fullName().trim());
        admin.setEmail(email);
        admin.setPasswordHash(passwordEncoder.encode(req.password()));
        admin.setOrganization("SCAMSHIELD Security Ops");
        admin.setRole(adminRole);
        admin.setEnabled(true);
        admin.setAccountLocked(false);
        admin.setLastLoginAt(Instant.now());

        User saved = userRepository.save(admin);
        UserPrincipal principal = new UserPrincipal(saved);
        String token = jwtService.generateToken(principal);

        auditLogService.log(saved.getId(), saved.getEmail(), "ADMIN_SETUP",
                "USER", String.valueOf(saved.getId()), clientIp, "SUCCESS",
                "Initial administrator account created via one-time setup token.");

        return new AuthResponse(token, "Bearer", jwtService.getExpirationMs(), toProfile(saved));
    }

    public UserProfileResponse toProfile(User user) {
        return new UserProfileResponse(
                user.getId(),
                user.getFullName(),
                user.getEmail(),
                user.getOrganization(),
                user.getRole().getName().name(),
                user.isEnabled(),
                user.isAccountLocked(),
                user.getLastLoginAt(),
                user.getCreatedAt()
        );
    }

    private String deriveNameFromEmail(String email) {
        int at = email.indexOf('@');
        String raw = at > 0 ? email.substring(0, at) : "User";
        String clean = raw.replaceAll("[^a-zA-Z0-9 ]", " ").trim();
        if (clean.isEmpty()) return "SCAMSHIELD User";
        return Character.toUpperCase(clean.charAt(0)) + clean.substring(1);
    }

    private String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }
}
