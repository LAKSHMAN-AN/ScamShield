package com.scamshield.service;

import com.scamshield.config.AppProperties;
import com.scamshield.dto.auth.ForgotPasswordSendRequest;
import com.scamshield.dto.auth.LoginRequest;
import com.scamshield.dto.auth.RegisterRequest;
import com.scamshield.dto.auth.ResetPasswordOtpRequest;
import com.scamshield.dto.auth.VerifyOtpRequest;
import com.scamshield.entity.EmailOtp;
import com.scamshield.entity.Role;
import com.scamshield.entity.RoleName;
import com.scamshield.entity.User;
import com.scamshield.exception.ApiException;
import com.scamshield.repository.EmailOtpRepository;
import com.scamshield.repository.RoleRepository;
import com.scamshield.repository.UserRepository;
import com.scamshield.security.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private RoleRepository roleRepository;
    @Mock private EmailOtpRepository emailOtpRepository;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private AuthenticationManager authenticationManager;
    @Mock private JwtService jwtService;
    @Mock private AuditLogService auditLogService;
    @Mock private EmailService emailService;

    private AuthService authService;

    @BeforeEach
    void setUp() {
        authService = new AuthService(userRepository, roleRepository, emailOtpRepository,
                passwordEncoder, authenticationManager, jwtService, auditLogService,
                emailService, new AppProperties());
    }

    @Test
    void registersNewUserDirectlyWhenSmtpNotConfigured() {
        when(emailService.isEmailOtpAvailable()).thenReturn(false);
        when(userRepository.existsByEmailIgnoreCase("alex@example.com")).thenReturn(false);
        when(roleRepository.findByName(RoleName.ROLE_USER)).thenReturn(Optional.of(new Role(RoleName.ROLE_USER, "User")));
        when(passwordEncoder.encode("StrongPass123")).thenReturn("$2a$12$hashedvalue");
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId(7L);
            return u;
        });
        when(jwtService.generateToken(any())).thenReturn("jwt-token-sample");
        when(jwtService.getExpirationMs()).thenReturn(86400000L);

        var res = authService.register(new RegisterRequest("Alex Mercer", "alex@example.com", "StrongPass123", "Cyber Lab"), "127.0.0.1");
        assertThat(res.token()).isEqualTo("jwt-token-sample");
        assertThat(res.user().email()).isEqualTo("alex@example.com");
        assertThat(res.user().role()).isEqualTo("ROLE_USER");
    }

    @Test
    void blocksDirectRegisterBypassWhenEmailOtpIsEnabled() {
        when(emailService.isEmailOtpAvailable()).thenReturn(true);
        assertThatThrownBy(() -> authService.register(
                new RegisterRequest("Bypass User", "bypass@example.com", "StrongPass123", null), "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("OTP verification");
    }

    @Test
    void sendsAndVerifiesEmailOtpSuccessfully() {
        when(emailService.isEmailOtpAvailable()).thenReturn(true);
        when(userRepository.existsByEmailIgnoreCase("newuser@example.com")).thenReturn(false);
        when(emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc("newuser@example.com"))
                .thenReturn(Optional.empty());
        when(passwordEncoder.encode("MyNewPass99")).thenReturn("$2a$12$hashed");

        ArgumentCaptor<EmailOtp> savedOtpCap = ArgumentCaptor.forClass(EmailOtp.class);
        when(emailOtpRepository.save(savedOtpCap.capture())).thenAnswer(inv -> inv.getArgument(0));
        ArgumentCaptor<String> sentCodeCap = ArgumentCaptor.forClass(String.class);

        authService.sendRegistrationOtp(
                new RegisterRequest("Priya", "newuser@example.com", "MyNewPass99", "College"), "127.0.0.1");

        verify(emailService).sendRegistrationOtp(eq("newuser@example.com"), eq("Priya"), sentCodeCap.capture(), eq(10));
        String realOtp = sentCodeCap.getValue();
        assertThat(realOtp).matches("^\\d{6}$");

        EmailOtp stored = savedOtpCap.getValue();
        assertThat(stored.getOtpHash()).isNotEqualTo(realOtp); // Never stored in plaintext!

        when(emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc("newuser@example.com"))
                .thenReturn(Optional.of(stored));
        when(roleRepository.findByName(RoleName.ROLE_USER)).thenReturn(Optional.of(new Role(RoleName.ROLE_USER, "User")));
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId(11L);
            return u;
        });
        when(jwtService.generateToken(any())).thenReturn("jwt-verified");
        when(jwtService.getExpirationMs()).thenReturn(86400000L);

        var res = authService.verifyRegistrationOtp(new VerifyOtpRequest("newuser@example.com", realOtp), "127.0.0.1");
        assertThat(res.token()).isEqualTo("jwt-verified");
        assertThat(res.user().email()).isEqualTo("newuser@example.com");
        assertThat(stored.isConsumed()).isTrue();
    }

    @Test
    void rejectsWrongOtpAndIncrementsAttempts() {
        EmailOtp stored = new EmailOtp();
        stored.setEmail("user@example.com");
        stored.setOtpHash("0000000000000000000000000000000000000000000000000000000000000000");
        stored.setExpiresAt(Instant.now().plusSeconds(300));
        stored.setAttempts(0);
        stored.setMaxAttempts(5);
        stored.setConsumed(false);

        when(emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc("user@example.com"))
                .thenReturn(Optional.of(stored));

        assertThatThrownBy(() -> authService.verifyRegistrationOtp(
                new VerifyOtpRequest("user@example.com", "123456"), "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("Incorrect OTP");
        assertThat(stored.getAttempts()).isEqualTo(1);
    }

    @Test
    void unifiedLoginSendsAndVerifiesOtpForNewUser() {
        when(emailService.isEmailOtpAvailable()).thenReturn(true);
        when(userRepository.findByEmailIgnoreCase("visitor@gmail.com")).thenReturn(Optional.empty());
        when(emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc("visitor@gmail.com"))
                .thenReturn(Optional.empty());
        when(passwordEncoder.encode("VisitorPass99")).thenReturn("$2a$12$hashed");

        ArgumentCaptor<EmailOtp> otpCap = ArgumentCaptor.forClass(EmailOtp.class);
        when(emailOtpRepository.save(otpCap.capture())).thenAnswer(inv -> inv.getArgument(0));
        ArgumentCaptor<String> codeCap = ArgumentCaptor.forClass(String.class);

        var sendRes = authService.sendLoginOtp(
                new LoginRequest("visitor@gmail.com", "VisitorPass99", "Karthik"), "127.0.0.1");
        assertThat(sendRes.get("isNewUser")).isEqualTo(true);
        verify(emailService).sendRegistrationOtp(eq("visitor@gmail.com"), eq("Karthik"), codeCap.capture(), eq(10));

        EmailOtp stored = otpCap.getValue();
        when(emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc("visitor@gmail.com"))
                .thenReturn(Optional.of(stored));
        when(roleRepository.findByName(RoleName.ROLE_USER)).thenReturn(Optional.of(new Role(RoleName.ROLE_USER, "User")));
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId(21L);
            return u;
        });
        when(jwtService.generateToken(any())).thenReturn("jwt-unified");
        when(jwtService.getExpirationMs()).thenReturn(86400000L);

        var verifyRes = authService.verifyLoginOtp(new VerifyOtpRequest("visitor@gmail.com", codeCap.getValue()), "127.0.0.1");
        assertThat(verifyRes.token()).isEqualTo("jwt-unified");
        assertThat(verifyRes.user().fullName()).isEqualTo("Karthik");
    }

    @Test
    void rejectsDuplicateEmailRegistration() {
        when(emailService.isEmailOtpAvailable()).thenReturn(false);
        when(userRepository.existsByEmailIgnoreCase("dup@example.com")).thenReturn(true);
        assertThatThrownBy(() -> authService.register(
                new RegisterRequest("Dup User", "dup@example.com", "StrongPass123", null), "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("already exists");
    }

    @Test
    void sendsAndResetsPasswordViaEmailOtp() {
        User existing = new User();
        existing.setId(9L);
        existing.setFullName("Lakshmanan");
        existing.setEmail("user@example.com");
        existing.setPasswordHash("$2a$12$oldhash");
        existing.setEnabled(true);
        existing.setAccountLocked(false);

        when(emailService.isEmailOtpAvailable()).thenReturn(true);
        when(userRepository.findByEmailIgnoreCase("user@example.com")).thenReturn(Optional.of(existing));
        when(emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc("user@example.com"))
                .thenReturn(Optional.empty());

        ArgumentCaptor<EmailOtp> otpCap = ArgumentCaptor.forClass(EmailOtp.class);
        when(emailOtpRepository.save(otpCap.capture())).thenAnswer(inv -> inv.getArgument(0));
        ArgumentCaptor<String> codeCap = ArgumentCaptor.forClass(String.class);

        authService.sendPasswordResetOtp(new ForgotPasswordSendRequest("user@example.com"), "127.0.0.1");
        verify(emailService).sendPasswordResetOtp(eq("user@example.com"), eq("Lakshmanan"), codeCap.capture(), eq(10));

        EmailOtp stored = otpCap.getValue();
        when(emailOtpRepository.findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc("user@example.com"))
                .thenReturn(Optional.of(stored));
        when(passwordEncoder.encode("NewStrongPass99")).thenReturn("$2a$12$newhash");

        authService.resetPasswordWithOtp(
                new ResetPasswordOtpRequest("user@example.com", codeCap.getValue(), "NewStrongPass99"), "127.0.0.1");

        assertThat(existing.getPasswordHash()).isEqualTo("$2a$12$newhash");
        assertThat(stored.isConsumed()).isTrue();
    }
}
