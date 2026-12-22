package com.scamshield.repository;

import com.scamshield.entity.EmailOtp;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface EmailOtpRepository extends JpaRepository<EmailOtp, Long> {
    Optional<EmailOtp> findTopByEmailIgnoreCaseAndConsumedFalseOrderByCreatedAtDesc(String email);
}
