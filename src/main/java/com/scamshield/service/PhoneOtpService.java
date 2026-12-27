package com.scamshield.service;

import com.scamshield.config.AppProperties;
import com.scamshield.dto.auth.AuthResponse;
import com.scamshield.dto.auth.FirebasePhoneVerifyRequest;
import com.scamshield.dto.auth.PhoneOtpSendRequest;
import com.scamshield.dto.auth.VerifyPhoneOtpRequest;
import com.scamshield.entity.PhoneOtp;
import com.scamshield.entity.Role;
import com.scamshield.entity.RoleName;
import com.scamshield.entity.User;
import com.scamshield.exception.ApiException;
import com.scamshield.repository.PhoneOtpRepository;
import com.scamshield.repository.RoleRepository;
import com.scamshield.repository.UserRepository;
import com.scamshield.security.JwtService;
import com.scamshield.security.UserPrincipal;
import org.springframework.http.HttpStatus;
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
public class PhoneOtpService {

    private static final SecureRandom OTP_RANDOM = new SecureRandom();

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PhoneOtpRepository phoneOtpRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final BrevoSmsService brevoSmsService;
    private final FirebaseTokenVerifierService firebaseTokenVerifierService;
    private final AuditLogService auditLogService;
    private final AuthService authService;
    private final AppProperties appProperties;

    public PhoneOtpService(UserRepository userRepository,
                           RoleRepository roleRepository,
                           PhoneOtpRepository phoneOtpRepository,
                           PasswordEncoder passwordEncoder,
                           JwtService jwtService,
                           BrevoSmsService brevoSmsService,
                           FirebaseTokenVerifierService firebaseTokenVerifierService,
                           AuditLogService auditLogService,
                           AuthService authService,
                           AppProperties appProperties) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.phoneOtpRepository = phoneOtpRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.brevoSmsService = brevoSmsService;
        this.firebaseTokenVerifierService = firebaseTokenVerifierService;
        this.auditLogService = auditLogService;
        this.authService = authService;
        this.appProperties = appProperties;
    }

    public String normalizeE164(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_PHONE", "Please enter a valid mobile number.");
        }
        String stripped = raw.trim().replaceAll("[\\s\\-\\(\\)]", "");
        String normalized;
        if (stripped.startsWith("+")) {
            normalized = stripped;
        } else if (stripped.startsWith("00") && stripped.length() > 8) {
            normalized = "+" + stripped.substring(2);
        } else if (stripped.matches("^[6-9]\\d{9}$")) {
            // Standard 10-digit Indian mobile number -> +91XXXXXXXXXX
            String cc = appProperties.getSms().getDefaultCountryCode();
            normalized = (cc == null || cc.isBlank() ? "+91" : cc.trim()) + stripped;
        } else if (stripped.matches("^\\d{11,15}$")) {
            normalized = "+" + stripped;
        } else {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_PHONE",
                    "Enter a valid mobile number with country code (e.g. +919876543210 or 9876543210).");
        }
        if (!normalized.matches("^\\+[1-9]\\d{7,14}$")) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_PHONE",
                    "Mobile number must follow international format (e.g. +919876543210).");
        }
        return normalized;
    }

    @Transactional
    public Map<String, Object> sendPhoneOtp(PhoneOtpSendRequest req, String clientIp) {
        if (!brevoSmsService.isSmsOtpAvailable()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "SMS_NOT_CONFIGURED",
                    "Brevo SMS OTP is not enabled yet. Set BREVO_SMS_ENABLED=true and enable 'Transactional SMS' permission + SMS credits in Brevo.");
        }

        String phone = normalizeE164(req.phoneNumber());
        Optional<User> existingOpt = userRepository.findByPhoneNumber(phone);

        String displayName;
        String passwordHash;
        if (existingOpt.isPresent()) {
            User existing = existingOpt.get();
            if (!passwordEncoder.matches(req.password(), existing.getPasswordHash())) {
                auditLogService.log(existing.getId(), existing.getEmail(), "PHONE_LOGIN_FAILED",
                        "USER", String.valueOf(existing.getId()), clientIp, "FAILURE", "Password mismatch before SMS OTP.");
                throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid mobile number or password.");
            }
            displayName = existing.getFullName();
            passwordHash = existing.getPasswordHash();
        } else {
            String provided = req.fullName() == null ? "" : req.fullName().trim();
            displayName = provided.length() >= 2 ? provided : ("User " + phone.substring(Math.max(0, phone.length() - 4)));
            passwordHash = passwordEncoder.encode(req.password());
        }

        Instant now = Instant.now();
        int cooldown = Math.max(15, appProperties.getMail().getOtpResendCooldownSeconds());
        Optional<PhoneOtp> prevOpt = phoneOtpRepository.findTopByPhoneNumberAndConsumedFalseOrderByCreatedAtDesc(phone);
        if (prevOpt.isPresent()) {
            PhoneOtp prev = prevOpt.get();
            long elapsed = Duration.between(prev.getLastSentAt(), now).getSeconds();
            if (elapsed < cooldown) {
                long wait = cooldown - elapsed;
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_COOLDOWN",
                        "Please wait " + wait + " seconds before requesting another SMS OTP.");
            }
            prev.setConsumed(true);
            phoneOtpRepository.save(prev);
        }

        String otpCode = String.format("%06d", OTP_RANDOM.nextInt(1_000_000));
        int expiryMins = Math.max(3, appProperties.getMail().getOtpExpiryMinutes());

        PhoneOtp record = new PhoneOtp();
        record.setPhoneNumber(phone);
        record.setFullName(displayName);
        record.setOrganization(req.organization() == null || req.organization().isBlank() ? null : req.organization().trim());
        record.setPasswordHash(passwordHash);
        record.setOtpHash(sha256Hex("sms:" + phone + ":" + otpCode));
        record.setExpiresAt(now.plus(Duration.ofMinutes(expiryMins)));
        record.setMaxAttempts(Math.max(3, appProperties.getMail().getOtpMaxAttempts()));
        record.setAttempts(0);
        record.setConsumed(false);
        record.setLastSentAt(now);
        phoneOtpRepository.save(record);

        brevoSmsService.sendOtpSms(phone, otpCode, expiryMins);
        auditLogService.log(existingOpt.map(User::getId).orElse(null), phone, "SMS_OTP_SENT",
                "PHONE_OTP", null, clientIp, "SUCCESS",
                existingOpt.isPresent() ? "Sign-in SMS OTP sent via Brevo." : "New user SMS OTP sent via Brevo.");

        return Map.of(
                "phoneNumber", phone,
                "isNewUser", existingOpt.isEmpty(),
                "expiryMinutes", expiryMins,
                "resendCooldownSeconds", cooldown
        );
    }

    @Transactional(noRollbackFor = ApiException.class)
    public AuthResponse verifyPhoneOtp(VerifyPhoneOtpRequest req, String clientIp) {
        String phone = normalizeE164(req.phoneNumber());
        String otp = req.otp().trim();

        PhoneOtp record = phoneOtpRepository.findTopByPhoneNumberAndConsumedFalseOrderByCreatedAtDesc(phone)
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "OTP_NOT_FOUND",
                        "No pending SMS OTP found for this number. Please tap 'Send OTP' first."));

        if (record.getExpiresAt().isBefore(Instant.now())) {
            record.setConsumed(true);
            phoneOtpRepository.save(record);
            throw new ApiException(HttpStatus.BAD_REQUEST, "OTP_EXPIRED",
                    "This SMS OTP has expired. Please request a new code.");
        }
        if (record.getAttempts() >= record.getMaxAttempts()) {
            record.setConsumed(true);
            phoneOtpRepository.save(record);
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "OTP_LOCKED",
                    "Too many incorrect attempts. Please request a new SMS OTP.");
        }

        String candidateHash = sha256Hex("sms:" + phone + ":" + otp);
        boolean matches = MessageDigest.isEqual(
                record.getOtpHash().getBytes(StandardCharsets.UTF_8),
                candidateHash.getBytes(StandardCharsets.UTF_8));
        if (!matches) {
            record.setAttempts(record.getAttempts() + 1);
            if (record.getAttempts() >= record.getMaxAttempts()) record.setConsumed(true);
            phoneOtpRepository.save(record);
            int remaining = Math.max(0, record.getMaxAttempts() - record.getAttempts());
            auditLogService.log(null, phone, "SMS_OTP_FAILED",
                    "PHONE_OTP", String.valueOf(record.getId()), clientIp, "FAILURE",
                    "Incorrect SMS OTP attempt (" + remaining + " left).");
            throw new ApiException(HttpStatus.BAD_REQUEST, "OTP_INVALID",
                    remaining > 0
                            ? "Incorrect SMS OTP. " + remaining + " attempt(s) remaining."
                            : "Too many incorrect attempts. Please request a new OTP.");
        }

        record.setConsumed(true);
        phoneOtpRepository.save(record);

        Optional<User> existingOpt = userRepository.findByPhoneNumber(phone);
        User user;
        String auditAction;
        if (existingOpt.isPresent()) {
            user = existingOpt.get();
            if (!user.isEnabled() || user.isAccountLocked()) {
                throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_UNAVAILABLE", "This account is disabled or locked.");
            }
            user.setLastLoginAt(Instant.now());
            user = userRepository.save(user);
            auditAction = "USER_LOGIN_SMS_OTP";
        } else {
            Role userRole = roleRepository.findByName(RoleName.ROLE_USER)
                    .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "ROLE_MISSING", "Default user role missing."));
            String digits = phone.replaceAll("\\D", "");
            String internalEmail = digits + "@sms.scamshield.local";
            user = new User();
            user.setFullName(record.getFullName());
            user.setEmail(internalEmail);
            user.setPhoneNumber(phone);
            user.setOrganization(record.getOrganization());
            user.setPasswordHash(record.getPasswordHash());
            user.setRole(userRole);
            user.setEnabled(true);
            user.setAccountLocked(false);
            user.setLastLoginAt(Instant.now());
            user = userRepository.save(user);
            auditAction = "USER_REGISTER_SMS_OTP";
        }

        UserPrincipal principal = new UserPrincipal(user);
        String token = jwtService.generateToken(principal);
        auditLogService.log(user.getId(), phone, auditAction,
                "USER", String.valueOf(user.getId()), clientIp, "SUCCESS",
                "User verified mobile number via Brevo SMS OTP.");
        return new AuthResponse(token, "Bearer", jwtService.getExpirationMs(), authService.toProfile(user));
    }

    /**
     * Pre-checks password for existing phone users BEFORE triggering Firebase SMS
     * so we don't waste the free daily SMS quota on wrong passwords.
     */
    @Transactional(readOnly = true)
    public Map<String, Object> precheckPhone(PhoneOtpSendRequest req, String clientIp) {
        String phone = normalizeE164(req.phoneNumber());
        Optional<User> existingOpt = userRepository.findByPhoneNumber(phone);
        if (existingOpt.isPresent()) {
            User existing = existingOpt.get();
            if (!existing.isEnabled() || existing.isAccountLocked()) {
                throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_UNAVAILABLE", "This account is disabled or locked.");
            }
            if (!passwordEncoder.matches(req.password(), existing.getPasswordHash())) {
                auditLogService.log(existing.getId(), existing.getEmail(), "PHONE_LOGIN_FAILED",
                        "USER", String.valueOf(existing.getId()), clientIp, "FAILURE", "Password mismatch before Firebase SMS OTP.");
                throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid mobile number or password.");
            }
            return Map.of("phoneNumber", phone, "isNewUser", false);
        }
        return Map.of("phoneNumber", phone, "isNewUser", true);
    }

    /**
     * Verifies a Firebase Phone Auth ID token and signs in (existing user) or registers (new user).
     */
    @Transactional
    public AuthResponse verifyFirebasePhoneOtp(FirebasePhoneVerifyRequest req, String clientIp) {
        String phone = firebaseTokenVerifierService.verifyPhoneIdToken(req.idToken());
        Optional<User> existingOpt = userRepository.findByPhoneNumber(phone);
        User user;
        String auditAction;
        if (existingOpt.isPresent()) {
            user = existingOpt.get();
            if (!user.isEnabled() || user.isAccountLocked()) {
                throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_UNAVAILABLE", "This account is disabled or locked.");
            }
            if (!passwordEncoder.matches(req.password(), user.getPasswordHash())) {
                auditLogService.log(user.getId(), user.getEmail(), "PHONE_LOGIN_FAILED",
                        "USER", String.valueOf(user.getId()), clientIp, "FAILURE",
                        "Password mismatch after Firebase SMS verification.");
                throw new ApiException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS",
                        "Invalid password for this mobile number.");
            }
            user.setLastLoginAt(Instant.now());
            user = userRepository.save(user);
            auditAction = "USER_LOGIN_FIREBASE_SMS";
        } else {
            Role userRole = roleRepository.findByName(RoleName.ROLE_USER)
                    .orElseThrow(() -> new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "ROLE_MISSING", "Default user role missing."));
            String provided = req.fullName() == null ? "" : req.fullName().trim();
            String displayName = provided.length() >= 2 ? provided : ("User " + phone.substring(Math.max(0, phone.length() - 4)));
            String org = req.organization() == null || req.organization().isBlank() ? null : req.organization().trim();
            String digits = phone.replaceAll("\\D", "");
            user = new User();
            user.setFullName(displayName);
            user.setEmail(digits + "@sms.scamshield.local");
            user.setPhoneNumber(phone);
            user.setOrganization(org);
            user.setPasswordHash(passwordEncoder.encode(req.password()));
            user.setRole(userRole);
            user.setEnabled(true);
            user.setAccountLocked(false);
            user.setLastLoginAt(Instant.now());
            user = userRepository.save(user);
            auditAction = "USER_REGISTER_FIREBASE_SMS";
        }

        UserPrincipal principal = new UserPrincipal(user);
        String token = jwtService.generateToken(principal);
        auditLogService.log(user.getId(), phone, auditAction,
                "USER", String.valueOf(user.getId()), clientIp, "SUCCESS",
                "User verified mobile number via Firebase Phone Auth.");
        return new AuthResponse(token, "Bearer", jwtService.getExpirationMs(), authService.toProfile(user));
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
