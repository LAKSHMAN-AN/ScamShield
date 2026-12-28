package com.scamshield.controller;

import com.scamshield.dto.auth.*;
import com.scamshield.dto.common.ApiResponse;
import com.scamshield.security.UserPrincipal;
import com.scamshield.service.AuditLogService;
import com.scamshield.service.AuthService;
import com.scamshield.service.BrevoSmsService;
import com.scamshield.service.FirebaseTokenVerifierService;
import com.scamshield.service.PhoneOtpService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;
    private final PhoneOtpService phoneOtpService;
    private final BrevoSmsService brevoSmsService;
    private final FirebaseTokenVerifierService firebaseTokenVerifierService;
    private final AuditLogService auditLogService;

    public AuthController(AuthService authService,
                          PhoneOtpService phoneOtpService,
                          BrevoSmsService brevoSmsService,
                          FirebaseTokenVerifierService firebaseTokenVerifierService,
                          AuditLogService auditLogService) {
        this.authService = authService;
        this.phoneOtpService = phoneOtpService;
        this.brevoSmsService = brevoSmsService;
        this.firebaseTokenVerifierService = firebaseTokenVerifierService;
        this.auditLogService = auditLogService;
    }

    @GetMapping("/otp-status")
    public ResponseEntity<ApiResponse<Map<String, Object>>> otpStatus() {
        Map<String, Object> status = new LinkedHashMap<>(authService.getOtpStatus());
        boolean firebaseReady = firebaseTokenVerifierService.isConfigured();
        boolean brevoReady = brevoSmsService.isSmsOtpAvailable();
        status.put("firebasePhoneEnabled", firebaseReady);
        if (firebaseReady) {
            status.put("firebaseConfig", firebaseTokenVerifierService.getPublicClientConfig());
        }
        status.put("smsOtpEnabled", firebaseReady || brevoReady);
        status.put("smsProvider", firebaseReady ? "FIREBASE" : (brevoReady ? "BREVO" : "NONE"));
        status.put("smsSender", brevoSmsService.getSenderName());
        return ResponseEntity.ok(ApiResponse.ok(status));
    }

    @PostMapping("/phone/precheck")
    public ResponseEntity<ApiResponse<Map<String, Object>>> precheckPhone(@Valid @RequestBody PhoneOtpSendRequest request,
                                                                          HttpServletRequest httpReq) {
        Map<String, Object> result = phoneOtpService.precheckPhone(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok(result));
    }

    @PostMapping("/phone/firebase-verify")
    public ResponseEntity<ApiResponse<AuthResponse>> verifyFirebasePhone(@Valid @RequestBody FirebasePhoneVerifyRequest request,
                                                                         HttpServletRequest httpReq) {
        AuthResponse response = phoneOtpService.verifyFirebasePhoneOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Mobile number verified via Firebase.", response));
    }

    @PostMapping("/phone/send-otp")
    public ResponseEntity<ApiResponse<Map<String, Object>>> sendPhoneOtp(@Valid @RequestBody PhoneOtpSendRequest request,
                                                                         HttpServletRequest httpReq) {
        Map<String, Object> result = phoneOtpService.sendPhoneOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("SMS verification OTP sent to your mobile number.", result));
    }

    @PostMapping("/phone/verify-otp")
    public ResponseEntity<ApiResponse<AuthResponse>> verifyPhoneOtp(@Valid @RequestBody VerifyPhoneOtpRequest request,
                                                                    HttpServletRequest httpReq) {
        AuthResponse response = phoneOtpService.verifyPhoneOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Mobile number verified successfully.", response));
    }

    @PostMapping("/register/send-otp")
    public ResponseEntity<ApiResponse<Map<String, Object>>> sendOtp(@Valid @RequestBody RegisterRequest request,
                                                                    HttpServletRequest httpReq) {
        Map<String, Object> result = authService.sendRegistrationOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Verification OTP sent to your email address.", result));
    }

    @PostMapping("/register/verify-otp")
    public ResponseEntity<ApiResponse<AuthResponse>> verifyOtp(@Valid @RequestBody VerifyOtpRequest request,
                                                               HttpServletRequest httpReq) {
        AuthResponse response = authService.verifyRegistrationOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.ok("Email verified and account created successfully.", response));
    }

    @PostMapping("/register")
    public ResponseEntity<ApiResponse<AuthResponse>> register(@Valid @RequestBody RegisterRequest request,
                                                              HttpServletRequest httpReq) {
        AuthResponse response = authService.register(request, httpReq.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.ok("Account created successfully.", response));
    }

    @PostMapping("/login/send-otp")
    public ResponseEntity<ApiResponse<Map<String, Object>>> sendLoginOtp(@Valid @RequestBody LoginRequest request,
                                                                         HttpServletRequest httpReq) {
        Map<String, Object> result = authService.sendLoginOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Verification OTP sent to your email address.", result));
    }

    @PostMapping("/login/verify-otp")
    public ResponseEntity<ApiResponse<AuthResponse>> verifyLoginOtp(@Valid @RequestBody VerifyOtpRequest request,
                                                                    HttpServletRequest httpReq) {
        AuthResponse response = authService.verifyLoginOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Email verified and signed in successfully.", response));
    }

    @PostMapping("/forgot-password/send-otp")
    public ResponseEntity<ApiResponse<Map<String, Object>>> sendForgotPasswordOtp(
            @Valid @RequestBody ForgotPasswordSendRequest request,
            HttpServletRequest httpReq) {
        Map<String, Object> result = authService.sendPasswordResetOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Password reset OTP sent to your email address.", result));
    }

    @PostMapping("/forgot-password/reset")
    public ResponseEntity<ApiResponse<Void>> resetPasswordWithOtp(
            @Valid @RequestBody ResetPasswordOtpRequest request,
            HttpServletRequest httpReq) {
        authService.resetPasswordWithOtp(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Password updated successfully. You can now sign in.", null));
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse<AuthResponse>> login(@Valid @RequestBody LoginRequest request,
                                                           HttpServletRequest httpReq) {
        AuthResponse response = authService.login(request, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Signed in successfully.", response));
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Void>> logout(@AuthenticationPrincipal UserPrincipal principal,
                                                    HttpServletRequest httpReq) {
        if (principal != null) {
            auditLogService.log(principal.getId(), principal.getEmail(), "USER_LOGOUT",
                    "USER", String.valueOf(principal.getId()), httpReq.getRemoteAddr(), "SUCCESS", "User signed out.");
        }
        return ResponseEntity.ok(ApiResponse.ok("Signed out successfully.", null));
    }

    @GetMapping("/me")
    public ResponseEntity<ApiResponse<Map<String, Object>>> me(@AuthenticationPrincipal UserPrincipal principal) {
        return ResponseEntity.ok(ApiResponse.ok(Map.of(
                "id", principal.getId(),
                "fullName", principal.getFullName(),
                "email", principal.getEmail(),
                "role", principal.getRoleName()
        )));
    }

    @GetMapping("/setup-status")
    public ResponseEntity<ApiResponse<Map<String, Object>>> setupStatus() {
        return ResponseEntity.ok(ApiResponse.ok(authService.getSetupStatus()));
    }

    @PostMapping("/setup-admin")
    public ResponseEntity<ApiResponse<AuthResponse>> setupAdmin(@Valid @RequestBody AdminSetupRequest request,
                                                                HttpServletRequest httpReq) {
        AuthResponse response = authService.setupInitialAdmin(request, httpReq.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.ok("Initial administrator created.", response));
    }
}
