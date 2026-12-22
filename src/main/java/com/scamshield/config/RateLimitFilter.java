package com.scamshield.config;

import com.scamshield.util.UrlSanitizer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private record WindowBucket(long windowMinute, AtomicInteger count) {}

    private final AppProperties appProperties;
    private final Map<String, WindowBucket> buckets = new ConcurrentHashMap<>();

    public RateLimitFilter(AppProperties appProperties) {
        this.appProperties = appProperties;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        if (!path.startsWith("/api/") || path.equals("/api/health")) {
            filterChain.doFilter(request, response);
            return;
        }

        String tier;
        int limit;
        if (path.startsWith("/api/auth/")) {
            tier = "AUTH";
            limit = appProperties.getRateLimit().getAuthPerMinute();
        } else if (path.startsWith("/api/scans/")) {
            tier = "SCAN";
            limit = appProperties.getRateLimit().getScanPerMinute();
        } else {
            tier = "GEN";
            limit = appProperties.getRateLimit().getGeneralPerMinute();
        }

        String ip = UrlSanitizer.clientIpSafe(request.getRemoteAddr());
        long currentMinute = Instant.now().getEpochSecond() / 60L;
        String key = tier + ":" + ip;

        WindowBucket bucket = buckets.compute(key, (k, existing) -> {
            if (existing == null || existing.windowMinute() != currentMinute) {
                return new WindowBucket(currentMinute, new AtomicInteger(1));
            }
            existing.count().incrementAndGet();
            return existing;
        });

        int remaining = Math.max(0, limit - bucket.count().get());
        response.setHeader("X-RateLimit-Remaining", String.valueOf(remaining));

        if (bucket.count().get() > limit) {
            response.setStatus(429);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write("{\"success\":false,\"code\":\"RATE_LIMIT_EXCEEDED\",\"message\":\"Too many requests. Please slow down and retry in a minute.\"}");
            return;
        }

        filterChain.doFilter(request, response);
    }

    @Scheduled(fixedRate = 300_000L)
    public void cleanupOldBuckets() {
        long cutoff = (Instant.now().getEpochSecond() / 60L) - 2L;
        buckets.entrySet().removeIf(e -> e.getValue().windowMinute() < cutoff);
    }
}
