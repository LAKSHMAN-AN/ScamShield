package com.scamshield.service;

import com.scamshield.config.AppProperties;
import org.springframework.stereotype.Service;

import javax.sql.DataSource;
import java.lang.management.ManagementFactory;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@Service
public class HealthService {

    private final DataSource dataSource;
    private final AppProperties appProperties;
    private final Instant startedAt = Instant.now();

    public HealthService(DataSource dataSource, AppProperties appProperties) {
        this.dataSource = dataSource;
        this.appProperties = appProperties;
    }

    public Map<String, Object> checkHealth() {
        boolean dbConnected = false;
        String dbVersion = "unknown";
        String dbError = null;
        long dbLatencyMs = -1;

        long t0 = System.nanoTime();
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT 1, VERSION()")) {
            if (rs.next()) {
                dbConnected = true;
                dbVersion = rs.getString(2);
            }
            dbLatencyMs = Math.round((System.nanoTime() - t0) / 1_000_000.0);
        } catch (Exception ex) {
            dbError = "Database connection unavailable";
        }

        long uptimeSeconds = ManagementFactory.getRuntimeMXBean().getUptime() / 1000L;

        Map<String, Object> db = new LinkedHashMap<>();
        db.put("status", dbConnected ? "UP" : "DOWN");
        db.put("engine", dbConnected ? dbVersion : "unavailable");
        db.put("latencyMs", dbLatencyMs);
        if (dbError != null) db.put("detail", dbError);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("status", dbConnected ? "UP" : "DEGRADED");
        payload.put("application", appProperties.getName());
        payload.put("version", appProperties.getVersion());
        payload.put("tagline", appProperties.getTagline());
        payload.put("startedAt", startedAt.toString());
        payload.put("uptimeSeconds", uptimeSeconds);
        payload.put("uptimeFormatted", formatUptime(uptimeSeconds));
        payload.put("database", db);
        payload.put("timestamp", Instant.now().toString());
        return payload;
    }

    private String formatUptime(long seconds) {
        long days = seconds / 86400;
        long hours = (seconds % 86400) / 3600;
        long mins = (seconds % 3600) / 60;
        long secs = seconds % 60;
        if (days > 0) return String.format("%dd %dh %dm", days, hours, mins);
        if (hours > 0) return String.format("%dh %dm %ds", hours, mins, secs);
        if (mins > 0) return String.format("%dm %ds", mins, secs);
        return String.format("%ds", secs);
    }
}
