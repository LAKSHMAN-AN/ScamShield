package com.scamshield.service;

import com.scamshield.dto.auth.ChangePasswordRequest;
import com.scamshield.dto.auth.UpdateProfileRequest;
import com.scamshield.dto.auth.UserProfileResponse;
import com.scamshield.entity.User;
import com.scamshield.exception.ApiException;
import com.scamshield.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthService authService;
    private final AuditLogService auditLogService;

    public UserService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       AuthService authService,
                       AuditLogService auditLogService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authService = authService;
        this.auditLogService = auditLogService;
    }

    public User getById(Long userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User account not found."));
    }

    public UserProfileResponse getProfile(Long userId) {
        return authService.toProfile(getById(userId));
    }

    @Transactional
    public UserProfileResponse updateProfile(Long userId, UpdateProfileRequest req, String clientIp) {
        User user = getById(userId);
        user.setFullName(req.fullName().trim());
        user.setOrganization(req.organization() == null || req.organization().isBlank() ? null : req.organization().trim());
        User saved = userRepository.save(user);

        auditLogService.log(user.getId(), user.getEmail(), "PROFILE_UPDATE",
                "USER", String.valueOf(user.getId()), clientIp, "SUCCESS", "User updated profile information.");
        return authService.toProfile(saved);
    }

    @Transactional
    public void changePassword(Long userId, ChangePasswordRequest req, String clientIp) {
        User user = getById(userId);
        if (!passwordEncoder.matches(req.currentPassword(), user.getPasswordHash())) {
            auditLogService.log(user.getId(), user.getEmail(), "PASSWORD_CHANGE_FAILED",
                    "USER", String.valueOf(user.getId()), clientIp, "FAILURE", "Current password mismatch.");
            throw new ApiException(HttpStatus.BAD_REQUEST, "WRONG_PASSWORD", "Current password is incorrect.");
        }
        if (passwordEncoder.matches(req.newPassword(), user.getPasswordHash())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "SAME_PASSWORD", "New password must be different from your current password.");
        }
        user.setPasswordHash(passwordEncoder.encode(req.newPassword()));
        userRepository.save(user);

        auditLogService.log(user.getId(), user.getEmail(), "PASSWORD_CHANGE",
                "USER", String.valueOf(user.getId()), clientIp, "SUCCESS", "User changed password.");
    }
}
