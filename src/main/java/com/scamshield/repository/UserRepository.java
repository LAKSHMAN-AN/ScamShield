package com.scamshield.repository;

import com.scamshield.entity.RoleName;
import com.scamshield.entity.User;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long> {
    Optional<User> findByEmailIgnoreCase(String email);
    boolean existsByEmailIgnoreCase(String email);
    Optional<User> findByPhoneNumber(String phoneNumber);
    boolean existsByPhoneNumber(String phoneNumber);
    long countByRoleName(RoleName roleName);
    long countByEnabledTrue();
    long countByAccountLockedTrue();

    @Query("""
        SELECT u FROM User u
        WHERE (:q IS NULL OR :q = '' OR
               LOWER(u.fullName) LIKE LOWER(CONCAT('%', :q, '%')) OR
               LOWER(u.email) LIKE LOWER(CONCAT('%', :q, '%')) OR
               LOWER(COALESCE(u.organization, '')) LIKE LOWER(CONCAT('%', :q, '%')))
        ORDER BY u.createdAt DESC
    """)
    Page<User> searchUsers(@Param("q") String q, Pageable pageable);
}
