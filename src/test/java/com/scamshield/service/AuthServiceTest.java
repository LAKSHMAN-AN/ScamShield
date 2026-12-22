package com.scamshield.service;

import com.scamshield.config.AppProperties;
import com.scamshield.dto.auth.RegisterRequest;
import com.scamshield.entity.Role;
import com.scamshield.entity.RoleName;
import com.scamshield.entity.User;
import com.scamshield.exception.ApiException;
import com.scamshield.repository.RoleRepository;
import com.scamshield.repository.UserRepository;
import com.scamshield.security.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private RoleRepository roleRepository;
    @Mock private PasswordEncoder passwordEncoder;
    @Mock private AuthenticationManager authenticationManager;
    @Mock private JwtService jwtService;
    @Mock private AuditLogService auditLogService;

    private AuthService authService;

    @BeforeEach
    void setUp() {
        authService = new AuthService(userRepository, roleRepository, passwordEncoder,
                authenticationManager, jwtService, auditLogService, new AppProperties());
    }

    @Test
    void registersNewUserWithBcryptHashAndJwt() {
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
    void rejectsDuplicateEmailRegistration() {
        when(userRepository.existsByEmailIgnoreCase("dup@example.com")).thenReturn(true);
        assertThatThrownBy(() -> authService.register(
                new RegisterRequest("Dup User", "dup@example.com", "StrongPass123", null), "127.0.0.1"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("already exists");
    }
}
