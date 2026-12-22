package com.scamshield.service;

import com.scamshield.dto.auth.UserProfileResponse;
import com.scamshield.dto.common.PageResponse;
import com.scamshield.entity.*;
import com.scamshield.exception.ApiException;
import com.scamshield.repository.*;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class AdminService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final ScanRepository scanRepository;
    private final ScanReportRepository reportRepository;
    private final AuditLogRepository auditLogRepository;
    private final AuthService authService;
    private final AuditLogService auditLogService;

    public AdminService(UserRepository userRepository,
                        RoleRepository roleRepository,
                        ScanRepository scanRepository,
                        ScanReportRepository reportRepository,
                        AuditLogRepository auditLogRepository,
                        AuthService authService,
                        AuditLogService auditLogService) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.scanRepository = scanRepository;
        this.reportRepository = reportRepository;
        this.auditLogRepository = auditLogRepository;
        this.authService = authService;
        this.auditLogService = auditLogService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getOverview() {
        long totalUsers = userRepository.count();
        long activeUsers = userRepository.countByEnabledTrue();
        long lockedUsers = userRepository.countByAccountLockedTrue();
        long adminUsers = userRepository.countByRoleName(RoleName.ROLE_ADMIN);
        long totalScans = scanRepository.count();
        long criticalScans = scanRepository.countByRiskLevel(RiskLevel.CRITICAL);
        long highScans = scanRepository.countByRiskLevel(RiskLevel.HIGH);
        long mediumScans = scanRepository.countByRiskLevel(RiskLevel.MEDIUM);
        long lowScans = scanRepository.countByRiskLevel(RiskLevel.LOW);
        long totalReports = reportRepository.count();
        long totalAuditEvents = auditLogRepository.count();

        Map<String, Long> byType = new LinkedHashMap<>();
        for (ScanType t : ScanType.values()) {
            byType.put(t.name(), scanRepository.countByScanType(t));
        }

        List<Map<String, Object>> recentScans = scanRepository.findTop20ByOrderByCreatedAtDesc().stream()
                .map(s -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", s.getId());
                    m.put("scanReference", s.getScanReference());
                    m.put("userEmail", s.getUser().getEmail());
                    m.put("scanType", s.getScanType().name());
                    m.put("targetPreview", s.getTargetPreview());
                    m.put("riskScore", s.getRiskScore());
                    m.put("riskLevel", s.getRiskLevel().name());
                    m.put("threatCategory", s.getThreatCategory());
                    m.put("createdAt", s.getCreatedAt());
                    return m;
                }).toList();

        Map<String, Object> metrics = new LinkedHashMap<>();
        metrics.put("totalUsers", totalUsers);
        metrics.put("activeUsers", activeUsers);
        metrics.put("lockedUsers", lockedUsers);
        metrics.put("adminUsers", adminUsers);
        metrics.put("totalScans", totalScans);
        metrics.put("criticalScans", criticalScans);
        metrics.put("highScans", highScans);
        metrics.put("mediumScans", mediumScans);
        metrics.put("lowScans", lowScans);
        metrics.put("totalReports", totalReports);
        metrics.put("totalAuditEvents", totalAuditEvents);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("metrics", metrics);
        out.put("scansByType", byType);
        out.put("riskDistribution", Map.of("LOW", lowScans, "MEDIUM", mediumScans, "HIGH", highScans, "CRITICAL", criticalScans));
        out.put("recentScans", recentScans);
        return out;
    }

    @Transactional(readOnly = true)
    public PageResponse<UserProfileResponse> listUsers(String q, int page, int size) {
        Page<User> result = userRepository.searchUsers(
                q == null ? "" : q.trim(),
                PageRequest.of(Math.max(0, page), Math.max(1, Math.min(50, size))));
        List<UserProfileResponse> items = result.getContent().stream().map(authService::toProfile).toList();
        return new PageResponse<>(items, result.getNumber(), result.getSize(),
                result.getTotalElements(), result.getTotalPages(), result.hasNext(), result.hasPrevious());
    }

    @Transactional
    public UserProfileResponse updateUserStatus(Long actorId, String actorEmail, Long targetUserId,
                                                Boolean enabled, Boolean locked, String roleName, String clientIp) {
        User target = userRepository.findById(targetUserId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "User not found."));

        if (target.getId().equals(actorId)) {
            if (Boolean.FALSE.equals(enabled) || Boolean.TRUE.equals(locked)) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "SELF_LOCKOUT_BLOCKED",
                        "Administrators cannot disable or lock their own account.");
            }
            if (roleName != null && !roleName.equals("ROLE_ADMIN")) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "SELF_DEMOTION_BLOCKED",
                        "Administrators cannot remove their own ADMIN role.");
            }
        }

        if (enabled != null) target.setEnabled(enabled);
        if (locked != null) target.setAccountLocked(locked);
        if (roleName != null && !roleName.isBlank()) {
            RoleName rn;
            try {
                rn = RoleName.valueOf(roleName.trim().toUpperCase());
            } catch (IllegalArgumentException ex) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "INVALID_ROLE", "Role must be ROLE_USER or ROLE_ADMIN.");
            }
            Role role = roleRepository.findByName(rn)
                    .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "ROLE_MISSING", "Requested role does not exist."));
            target.setRole(role);
        }

        User saved = userRepository.save(target);
        auditLogService.log(actorId, actorEmail, "ADMIN_USER_UPDATE", "USER", String.valueOf(saved.getId()),
                clientIp, "SUCCESS",
                String.format("Updated %s (enabled=%s, locked=%s, role=%s)",
                        saved.getEmail(), saved.isEnabled(), saved.isAccountLocked(), saved.getRole().getName()));
        return authService.toProfile(saved);
    }

    @Transactional(readOnly = true)
    public PageResponse<Map<String, Object>> listAuditLogs(String action, String q, int page, int size) {
        Page<AuditLog> result = auditLogRepository.searchLogs(
                action == null ? "" : action.trim(),
                q == null ? "" : q.trim(),
                PageRequest.of(Math.max(0, page), Math.max(1, Math.min(100, size))));
        List<Map<String, Object>> items = result.getContent().stream().map(a -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", a.getId());
            m.put("actorEmail", a.getActorEmail() == null ? "system" : a.getActorEmail());
            m.put("action", a.getAction());
            m.put("resourceType", a.getResourceType() == null ? "—" : a.getResourceType());
            m.put("resourceId", a.getResourceId() == null ? "—" : a.getResourceId());
            m.put("clientIp", a.getClientIp() == null ? "—" : a.getClientIp());
            m.put("status", a.getStatus());
            m.put("details", a.getDetails() == null ? "" : a.getDetails());
            m.put("createdAt", a.getCreatedAt());
            return m;
        }).toList();
        return new PageResponse<>(items, result.getNumber(), result.getSize(),
                result.getTotalElements(), result.getTotalPages(), result.hasNext(), result.hasPrevious());
    }
}
