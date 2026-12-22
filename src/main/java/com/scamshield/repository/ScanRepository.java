package com.scamshield.repository;

import com.scamshield.entity.RiskLevel;
import com.scamshield.entity.Scan;
import com.scamshield.entity.ScanType;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface ScanRepository extends JpaRepository<Scan, Long> {

    Optional<Scan> findByIdAndUserId(Long id, Long userId);
    Optional<Scan> findByScanReference(String scanReference);

    long countByUserId(Long userId);
    long countByUserIdAndRiskLevel(Long userId, RiskLevel riskLevel);
    long countByUserIdAndRiskLevelIn(Long userId, List<RiskLevel> levels);
    long countByUserIdAndScanType(Long userId, ScanType scanType);
    long countByUserIdAndScanTypeAndRiskLevelIn(Long userId, ScanType scanType, List<RiskLevel> levels);

    long countByRiskLevel(RiskLevel riskLevel);
    long countByRiskLevelIn(List<RiskLevel> levels);
    long countByScanType(ScanType scanType);

    List<Scan> findTop10ByUserIdOrderByCreatedAtDesc(Long userId);
    List<Scan> findTop20ByOrderByCreatedAtDesc();
    List<Scan> findByUserIdAndCreatedAtAfterOrderByCreatedAtAsc(Long userId, Instant since);
    List<Scan> findByCreatedAtAfterOrderByCreatedAtAsc(Instant since);

    @Query("""
        SELECT s FROM Scan s
        WHERE s.user.id = :userId
          AND (:type IS NULL OR s.scanType = :type)
          AND (:riskLevel IS NULL OR s.riskLevel = :riskLevel)
          AND (:fromDate IS NULL OR s.createdAt >= :fromDate)
          AND (:toDate IS NULL OR s.createdAt <= :toDate)
          AND (:q IS NULL OR :q = '' OR
               LOWER(s.targetPreview) LIKE LOWER(CONCAT('%', :q, '%')) OR
               LOWER(s.threatCategory) LIKE LOWER(CONCAT('%', :q, '%')) OR
               LOWER(s.scanReference) LIKE LOWER(CONCAT('%', :q, '%')) OR
               LOWER(COALESCE(s.extractedDomain, '')) LIKE LOWER(CONCAT('%', :q, '%')))
        ORDER BY s.createdAt DESC
    """)
    Page<Scan> searchUserScans(
            @Param("userId") Long userId,
            @Param("q") String q,
            @Param("type") ScanType type,
            @Param("riskLevel") RiskLevel riskLevel,
            @Param("fromDate") Instant fromDate,
            @Param("toDate") Instant toDate,
            Pageable pageable
    );

    @Query("""
        SELECT s.threatCategory, COUNT(s) FROM Scan s
        WHERE s.user.id = :userId
        GROUP BY s.threatCategory
        ORDER BY COUNT(s) DESC
    """)
    List<Object[]> countCategoriesByUser(@Param("userId") Long userId);

    @Query("""
        SELECT s.threatCategory, COUNT(s) FROM Scan s
        GROUP BY s.threatCategory
        ORDER BY COUNT(s) DESC
    """)
    List<Object[]> countAllCategories();

    @Query("""
        SELECT s.extractedDomain, COUNT(s), AVG(s.riskScore), MAX(s.riskScore)
        FROM Scan s
        WHERE s.extractedDomain IS NOT NULL AND s.extractedDomain <> ''
        GROUP BY s.extractedDomain
        ORDER BY MAX(s.riskScore) DESC, COUNT(s) DESC
    """)
    List<Object[]> topDomains(Pageable pageable);

    @Query("""
        SELECT s FROM Scan s
        WHERE s.riskLevel IN ('HIGH', 'CRITICAL')
        ORDER BY s.createdAt DESC
    """)
    List<Scan> findRecentHighRiskScans(Pageable pageable);
}
