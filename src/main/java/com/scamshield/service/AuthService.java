package com.scamshield.service;

import com.scamshield.config.AppProperties;
import com.scamshield.dto.auth.*;
import com.scamshield.entity.Role;
import com.scamshield.entity.RoleName;
import com.scamshield.entity.User;
import com.scamshield.exception.ApiException;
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
import java.time.Instant;
import java.util.Map;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final AuditLogService auditLogService;
    private final AppProperties appProperties;

    public AuthService(UserRepository userRepository,
                       RoleRepository roleRepository,
                       PasswordEncoder passwordEncoder,
                       AuthenticationManager authenticationManager,
                       JwtService jwtService,
                       AuditLogService auditLogService,
                       AppProperties appProperties) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.auditLogService = auditLogService;
        this.appProperties = appProperties;
    }

    @Transactional
    public AuthResponse register(RegisterRequest req, String clientIp) {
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
    public AuthResponse login(LoginRequest req, String clientIp) {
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
}
