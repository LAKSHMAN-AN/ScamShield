package com.scamshield.repository;

import com.scamshield.entity.ScanReport;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface ScanReportRepository extends JpaRepository<ScanReport, Long> {
    Page<ScanReport> findByUserIdOrderByGeneratedAtDesc(Long userId, Pageable pageable);
    Optional<ScanReport> findByIdAndUserId(Long id, Long userId);
    Optional<ScanReport> findByScanIdAndUserId(Long scanId, Long userId);
    long countByUserId(Long userId);
}
