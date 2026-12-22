package com.scamshield.service;

import com.scamshield.entity.AuditLog;
import com.scamshield.repository.AuditLogRepository;
import com.scamshield.util.UrlSanitizer;
import org.springframework.stereotype.Service;

@Service
public class AuditLogService {

    private final AuditLogRepository auditLogRepository;

    public AuditLogService(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    public void log(Long actorUserId, String actorEmail, String action,
                    String resourceType, String resourceId, String clientIp,
                    String status, String details) {
        try {
            AuditLog entry = new AuditLog();
            entry.setActorUserId(actorUserId);
            entry.setActorEmail(actorEmail);
            entry.setAction(action);
            entry.setResourceType(resourceType);
            entry.setResourceId(resourceId);
            entry.setClientIp(UrlSanitizer.clientIpSafe(clientIp));
            entry.setStatus(status == null ? "SUCCESS" : status);
            entry.setDetails(details == null ? null : (details.length() > 495 ? details.substring(0, 495) : details));
            auditLogRepository.save(entry);
        } catch (Exception ignored) {
            // Audit logging must not crash user-facing operations if DB hiccups transiently
        }
    }
}
