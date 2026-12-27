package com.scamshield.repository;

import com.scamshield.entity.PhoneOtp;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface PhoneOtpRepository extends JpaRepository<PhoneOtp, Long> {
    Optional<PhoneOtp> findTopByPhoneNumberAndConsumedFalseOrderByCreatedAtDesc(String phoneNumber);
}
