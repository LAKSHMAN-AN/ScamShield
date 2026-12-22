package com.scamshield.config;

import com.scamshield.entity.Role;
import com.scamshield.entity.RoleName;
import com.scamshield.entity.User;
import com.scamshield.repository.RoleRepository;
import com.scamshield.repository.UserRepository;
import com.scamshield.service.AuditLogService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class AdminBootstrapRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrapRunner.class);

    private final AppProperties appProperties;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditLogService auditLogService;

    public AdminBootstrapRunner(AppProperties appProperties,
                                UserRepository userRepository,
                                RoleRepository roleRepository,
                                PasswordEncoder passwordEncoder,
                                AuditLogService auditLogService) {
        this.appProperties = appProperties;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditLogService = auditLogService;
    }

    @Override
    public void run(ApplicationArguments args) {
        try {
            // Ensure roles exist even if running against a fresh H2 test DB
            Role userRole = roleRepository.findByName(RoleName.ROLE_USER)
                    .orElseGet(() -> roleRepository.save(new Role(RoleName.ROLE_USER, "Standard SCAMSHIELD user")));
            Role adminRole = roleRepository.findByName(RoleName.ROLE_ADMIN)
                    .orElseGet(() -> roleRepository.save(new Role(RoleName.ROLE_ADMIN, "SCAMSHIELD administrator")));

            long adminCount = userRepository.countByRoleName(RoleName.ROLE_ADMIN);
            if (adminCount > 0) {
                return;
            }

            String email = appProperties.getBootstrap().getAdminEmail();
            String password = appProperties.getBootstrap().getAdminPassword();
            String name = appProperties.getBootstrap().getAdminName();

            if (email != null && !email.isBlank() && password != null && password.length() >= 10) {
                if (userRepository.existsByEmailIgnoreCase(email.trim())) {
                    return;
                }
                User admin = new User();
                admin.setFullName((name == null || name.isBlank()) ? "Platform Administrator" : name.trim());
                admin.setEmail(email.trim().toLowerCase());
                admin.setPasswordHash(passwordEncoder.encode(password));
                admin.setOrganization("SCAMSHIELD Security Ops");
                admin.setRole(adminRole);
                admin.setEnabled(true);
                admin.setAccountLocked(false);
                User saved = userRepository.save(admin);

                auditLogService.log(saved.getId(), saved.getEmail(), "ADMIN_BOOTSTRAP",
                        "USER", String.valueOf(saved.getId()), "127.0.0.1", "SUCCESS",
                        "Initial administrator account provisioned from environment configuration.");
                log.info("Initial ADMIN account provisioned via environment config for {}", saved.getEmail());
            } else {
                log.warn("No ADMIN account exists yet. Set SCAMSHIELD_BOOTSTRAP_ADMIN_EMAIL and SCAMSHIELD_BOOTSTRAP_ADMIN_PASSWORD in .env, or set SCAMSHIELD_SETUP_TOKEN and call POST /api/auth/setup-admin.");
            }
        } catch (Exception ex) {
            log.warn("Admin bootstrap check skipped due to startup state: {}", ex.getMessage());
        }
    }
}
