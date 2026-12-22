package com.scamshield.controller;

import com.scamshield.dto.auth.ChangePasswordRequest;
import com.scamshield.dto.auth.UpdateProfileRequest;
import com.scamshield.dto.auth.UserProfileResponse;
import com.scamshield.dto.common.ApiResponse;
import com.scamshield.security.UserPrincipal;
import com.scamshield.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
public class UserController {

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @GetMapping("/profile")
    public ResponseEntity<ApiResponse<UserProfileResponse>> getProfile(@AuthenticationPrincipal UserPrincipal principal) {
        return ResponseEntity.ok(ApiResponse.ok(userService.getProfile(principal.getId())));
    }

    @PutMapping("/profile")
    public ResponseEntity<ApiResponse<UserProfileResponse>> updateProfile(
            @AuthenticationPrincipal UserPrincipal principal,
            @Valid @RequestBody UpdateProfileRequest request,
            HttpServletRequest httpReq) {
        return ResponseEntity.ok(ApiResponse.ok("Profile updated successfully.",
                userService.updateProfile(principal.getId(), request, httpReq.getRemoteAddr())));
    }

    @PutMapping("/password")
    public ResponseEntity<ApiResponse<Void>> changePassword(
            @AuthenticationPrincipal UserPrincipal principal,
            @Valid @RequestBody ChangePasswordRequest request,
            HttpServletRequest httpReq) {
        userService.changePassword(principal.getId(), request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Password updated successfully.", null));
    }
}
