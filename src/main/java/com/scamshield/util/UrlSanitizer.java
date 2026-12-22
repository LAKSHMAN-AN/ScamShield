package com.scamshield.util;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class UrlSanitizer {

    private static final Pattern URL_EXTRACTOR = Pattern.compile(
            "(?i)\\b((?:https?://|www\\.)[^\\s<>\"'\\)\\]]+|(?:[a-z0-9-]+\\.)+(?:com|org|net|in|xyz|top|click|site|info|shop|link|ly|ru|tk|ml|ga|cf|gq|live|online|club|buzz|vip|co|io|biz|me|cc|app|support|security|online)(?:/[^\\s<>\"'\\)\\]]*)?)"
    );

    private UrlSanitizer() {}

    public static String normalizeUrlCandidate(String raw) {
        if (raw == null) return "";
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) return "";
        if (!trimmed.matches("(?i)^[a-z][a-z0-9+.-]*://.*")) {
            return "http://" + trimmed;
        }
        return trimmed;
    }

    public static String extractHostSafely(String raw) {
        try {
            URI uri = URI.create(normalizeUrlCandidate(raw).replace(" ", "%20"));
            String host = uri.getHost();
            if (host != null && !host.isBlank()) {
                return host.toLowerCase();
            }
            // Handle malformed authority with @ or special chars
            String authority = uri.getRawAuthority();
            if (authority != null && !authority.isBlank()) {
                int atIdx = authority.lastIndexOf('@');
                String afterAt = atIdx >= 0 ? authority.substring(atIdx + 1) : authority;
                int colonIdx = afterAt.indexOf(':');
                return (colonIdx >= 0 ? afterAt.substring(0, colonIdx) : afterAt).toLowerCase();
            }
        } catch (Exception ignored) {
            // Fallback regex extraction without connecting anywhere
        }
        Pattern hostFallback = Pattern.compile("(?i)^(?:https?://)?(?:[^/@]+@)?([^/:?#]+)");
        Matcher m = hostFallback.matcher(raw.trim());
        return m.find() ? m.group(1).toLowerCase() : "";
    }

    public static List<String> extractUrlsFromText(String text) {
        if (text == null || text.isBlank()) return List.of();
        Set<String> urls = new LinkedHashSet<>();
        Matcher matcher = URL_EXTRACTOR.matcher(text);
        while (matcher.find()) {
            String candidate = matcher.group(1).replaceAll("[.,;:!?]+$", "");
            if (candidate.length() >= 4 && !candidate.contains("@")) {
                urls.add(candidate);
            } else if (candidate.toLowerCase().startsWith("http://") || candidate.toLowerCase().startsWith("https://")) {
                urls.add(candidate);
            }
        }
        return new ArrayList<>(urls);
    }

    public static String preview(String value, int maxLen) {
        if (value == null) return "";
        String clean = value.replaceAll("\\s+", " ").trim();
        if (clean.length() <= maxLen) return clean;
        return clean.substring(0, maxLen - 3) + "...";
    }

    public static String clientIpSafe(String remoteAddr) {
        if (remoteAddr == null || remoteAddr.isBlank()) return "unknown";
        return remoteAddr.length() > 60 ? remoteAddr.substring(0, 60) : remoteAddr;
    }

    public static String defang(String url) {
        if (url == null) return "";
        return url.replaceAll("(?i)^http://", "hxxp://")
                .replaceAll("(?i)^https://", "hxxps://");
    }
}
