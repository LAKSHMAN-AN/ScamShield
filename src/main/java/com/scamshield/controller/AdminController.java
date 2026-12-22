package com.scamshield.controller;

import com.scamshield.dto.auth.UserProfileResponse;
import com.scamshield.dto.common.ApiResponse;
import com.scamshield.dto.common.PageResponse;
import com.scamshield.security.UserPrincipal;
import com.scamshield.service.AdminService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    public record UpdateUserRequest(Boolean enabled, Boolean locked, String role) {}

    private final AdminService adminService;

    public AdminController(AdminService adminService) {
        this.adminService = adminService;
    }

    @GetMapping("/overview")
    public ResponseEntity<ApiResponse<Map<String, Object>>> overview() {
        return ResponseEntity.ok(ApiResponse.ok(adminService.getOverview()));
    }

    @GetMapping("/users")
    public ResponseEntity<ApiResponse<PageResponse<UserProfileResponse>>> users(
            @RequestParam(required = false) String q,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "15") int size) {
        return ResponseEntity.ok(ApiResponse.ok(adminService.listUsers(q, page, size)));
    }

    @PatchMapping("/users/{id}")
    public ResponseEntity<ApiResponse<UserProfileResponse>> updateUser(
            @AuthenticationPrincipal UserPrincipal principal,
            @PathVariable Long id,
            @RequestBody UpdateUserRequest request,
            HttpServletRequest httpReq) {
        UserProfileResponse updated = adminService.updateUserStatus(
                principal.getId(), principal.getEmail(), id,
                request.enabled(), request.locked(), request.role(), httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("User account updated.", updated));
    }

    @GetMapping("/audit-logs")
    public ResponseEntity<ApiResponse<PageResponse<Map<String, Object>>>> auditLogs(
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String q,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size) {
        return ResponseEntity.ok(ApiResponse.ok(adminService.listAuditLogs(action, q, page, size)));
    }
}
