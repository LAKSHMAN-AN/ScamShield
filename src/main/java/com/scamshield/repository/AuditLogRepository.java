package com.scamshield.repository;

import com.scamshield.entity.AuditLog;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface AuditLogRepository extends JpaRepository<AuditLog, Long> {

    @Query("""
        SELECT a FROM AuditLog a
        WHERE (:action IS NULL OR :action = '' OR a.action = :action)
          AND (:q IS NULL OR :q = '' OR
               LOWER(COALESCE(a.actorEmail, '')) LIKE LOWER(CONCAT('%', :q, '%')) OR
               LOWER(COALESCE(a.action, '')) LIKE LOWER(CONCAT('%', :q, '%')) OR
               LOWER(COALESCE(a.details, '')) LIKE LOWER(CONCAT('%', :q, '%')))
        ORDER BY a.createdAt DESC
    """)
    Page<AuditLog> searchLogs(@Param("action") String action, @Param("q") String q, Pageable pageable);
}
