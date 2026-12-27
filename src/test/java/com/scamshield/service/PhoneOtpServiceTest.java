package com.scamshield.service;

import com.scamshield.config.AppProperties;
import com.scamshield.dto.auth.FirebasePhoneVerifyRequest;
import com.scamshield.dto.auth.PhoneOtpSendRequest;
import com.scamshield.dto.auth.UserProfileResponse;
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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class PhoneOtpServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private RoleRepository roleRepository;
    @Mock private PhoneOtpRepository phoneOtpRepository;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private JwtService jwtService;
    @Mock private BrevoSmsService brevoSmsService;
    @Mock private FirebaseTokenVerifierService firebaseTokenVerifierService;
    @Mock private AuditLogService auditLogService;
    @Mock private AuthService authService;

    private PhoneOtpService service;

    @BeforeEach
    void setUp() {
        service = new PhoneOtpService(userRepository, roleRepository, phoneOtpRepository,
                passwordEncoder, jwtService, brevoSmsService, firebaseTokenVerifierService,
                auditLogService, authService, new AppProperties());
    }

    @Test
    void normalizesIndianAndInternationalNumbersToE164() {
        assertThat(service.normalizeE164("9876543210")).isEqualTo("+919876543210");
        assertThat(service.normalizeE164("+91 98765-43210")).isEqualTo("+919876543210");
        assertThat(service.normalizeE164("+1 415 555 0199")).isEqualTo("+14155550199");
        assertThatThrownBy(() -> service.normalizeE164("12345"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("valid mobile number");
    }

    @Test
    void sendsAndVerifiesSmsOtpForNewUser() {
        when(brevoSmsService.isSmsOtpAvailable()).thenReturn(true);
        when(userRepository.findByPhoneNumber("+919876543210")).thenReturn(Optional.empty());
        when(phoneOtpRepository.findTopByPhoneNumberAndConsumedFalseOrderByCreatedAtDesc("+919876543210"))
                .thenReturn(Optional.empty());
        when(passwordEncoder.encode("StrongPass99")).thenReturn("$2a$12$hashed");

        ArgumentCaptor<PhoneOtp> otpCap = ArgumentCaptor.forClass(PhoneOtp.class);
        when(phoneOtpRepository.save(otpCap.capture())).thenAnswer(inv -> inv.getArgument(0));
        ArgumentCaptor<String> codeCap = ArgumentCaptor.forClass(String.class);

        var sendRes = service.sendPhoneOtp(
                new PhoneOtpSendRequest("9876543210", "StrongPass99", "Lakshmanan", "SCAMSHIELD"), "127.0.0.1");
        assertThat(sendRes.get("phoneNumber")).isEqualTo("+919876543210");
        assertThat(sendRes.get("isNewUser")).isEqualTo(true);
        verify(brevoSmsService).sendOtpSms(eq("+919876543210"), codeCap.capture(), eq(10));

        String code = codeCap.getValue();
        PhoneOtp stored = otpCap.getValue();
        assertThat(code).matches("^\\d{6}$");
        assertThat(stored.getOtpHash()).isNotEqualTo(code);

        when(phoneOtpRepository.findTopByPhoneNumberAndConsumedFalseOrderByCreatedAtDesc("+919876543210"))
                .thenReturn(Optional.of(stored));
        when(roleRepository.findByName(RoleName.ROLE_USER)).thenReturn(Optional.of(new Role(RoleName.ROLE_USER, "User")));
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId(55L);
            return u;
        });
        when(jwtService.generateToken(any())).thenReturn("jwt-sms-token");
        when(jwtService.getExpirationMs()).thenReturn(86400000L);
        when(authService.toProfile(any(User.class))).thenReturn(
                new UserProfileResponse(55L, "Lakshmanan", "919876543210@sms.scamshield.local", "SCAMSHIELD", "ROLE_USER", true, false, Instant.now(), Instant.now()));

        var res = service.verifyPhoneOtp(new VerifyPhoneOtpRequest("9876543210", code), "127.0.0.1");
        assertThat(res.token()).isEqualTo("jwt-sms-token");
        assertThat(stored.isConsumed()).isTrue();
    }

    @Test
    void rejectsWrongSmsOtpAndDecrementsAttempts() {
        PhoneOtp stored = new PhoneOtp();
        stored.setPhoneNumber("+919876543210");
        stored.setOtpHash("0000000000000000000000000000000000000000000000000000000000000000");
        stored.setExpiresAt(Instant.now().plusSeconds(300));
        stored.setAttempts(0);
        stored.setMaxAttempts(5);
        stored.setConsumed(false);

        when(phoneOtpRepository.findTopByPhoneNumberAndConsumedFalseOrderByCreatedAtDesc("+919876543210"))
                .thenReturn(Optional.of(stored));

        assertThatThrownBy(() -> service.verifyPhoneOtp(new VerifyPhoneOtpRequest("+919876543210", "111111"), "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("Incorrect SMS OTP");
        assertThat(stored.getAttempts()).isEqualTo(1);
    }

    @Test
    void rejectsWhenBrevoSmsIsNotEnabled() {
        when(brevoSmsService.isSmsOtpAvailable()).thenReturn(false);
        assertThatThrownBy(() -> service.sendPhoneOtp(
                new PhoneOtpSendRequest("+919876543210", "StrongPass99", "Test", null), "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("BREVO_SMS_ENABLED");
    }

    @Test
    void verifiesFirebasePhoneIdTokenAndRegistersNewUser() {
        when(firebaseTokenVerifierService.verifyPhoneIdToken("valid-firebase-id-token-value"))
                .thenReturn("+919876543210");
        when(userRepository.findByPhoneNumber("+919876543210")).thenReturn(Optional.empty());
        when(roleRepository.findByName(RoleName.ROLE_USER)).thenReturn(Optional.of(new Role(RoleName.ROLE_USER, "User")));
        when(passwordEncoder.encode("StrongPass99")).thenReturn("$2a$12$hashed");
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId(88L);
            return u;
        });
        when(jwtService.generateToken(any())).thenReturn("jwt-firebase-token");
        when(jwtService.getExpirationMs()).thenReturn(86400000L);
        when(authService.toProfile(any(User.class))).thenReturn(
                new UserProfileResponse(88L, "Lakshmanan", "919876543210@sms.scamshield.local", "SCAMSHIELD", "ROLE_USER", true, false, Instant.now(), Instant.now()));

        var res = service.verifyFirebasePhoneOtp(
                new FirebasePhoneVerifyRequest("valid-firebase-id-token-value", "StrongPass99", "Lakshmanan", "SCAMSHIELD"),
                "127.0.0.1");
        assertThat(res.token()).isEqualTo("jwt-firebase-token");
        verify(auditLogService).log(eq(88L), eq("+919876543210"), eq("USER_REGISTER_FIREBASE_SMS"),
                eq("USER"), eq("88"), eq("127.0.0.1"), eq("SUCCESS"), anyString());
    }

    @Test
    void precheckRejectsWrongPasswordForExistingPhoneUser() {
        User existing = new User();
        existing.setId(12L);
        existing.setEmail("919876543210@sms.scamshield.local");
        existing.setPhoneNumber("+919876543210");
        existing.setPasswordHash("$2a$12$stored");
        existing.setEnabled(true);
        existing.setAccountLocked(false);

        when(userRepository.findByPhoneNumber("+919876543210")).thenReturn(Optional.of(existing));
        when(passwordEncoder.matches("WrongPass123", "$2a$12$stored")).thenReturn(false);

        assertThatThrownBy(() -> service.precheckPhone(
                new PhoneOtpSendRequest("9876543210", "WrongPass123", null, null), "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("Invalid mobile number or password");
    }
}
