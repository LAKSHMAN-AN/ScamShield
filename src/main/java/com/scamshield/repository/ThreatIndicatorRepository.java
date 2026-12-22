package com.scamshield.repository;

import com.scamshield.entity.ThreatIndicator;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.util.List;

public interface ThreatIndicatorRepository extends JpaRepository<ThreatIndicator, Long> {
    List<ThreatIndicator> findByScanIdOrderByScoreImpactDesc(Long scanId);

    @Query("""
        SELECT t.ruleCode, t.title, t.category, COUNT(t)
        FROM ThreatIndicator t
        GROUP BY t.ruleCode, t.title, t.category
        ORDER BY COUNT(t) DESC
    """)
    List<Object[]> findTopTriggeredRules(Pageable pageable);
}
