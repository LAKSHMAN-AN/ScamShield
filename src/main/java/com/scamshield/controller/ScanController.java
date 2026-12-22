package com.scamshield.controller;

import com.scamshield.dto.common.ApiResponse;
import com.scamshield.dto.common.PageResponse;
import com.scamshield.dto.scan.*;
import com.scamshield.entity.RiskLevel;
import com.scamshield.entity.ScanType;
import com.scamshield.security.UserPrincipal;
import com.scamshield.service.ScanService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;

@RestController
@RequestMapping("/api/scans")
public class ScanController {

    private final ScanService scanService;

    public ScanController(ScanService scanService) {
        this.scanService = scanService;
    }

    @PostMapping("/url")
    public ResponseEntity<ApiResponse<ScanResponse>> scanUrl(
            @AuthenticationPrincipal UserPrincipal principal,
            @Valid @RequestBody UrlScanRequest request,
            HttpServletRequest httpReq) {
        ScanResponse response = scanService.scanUrl(principal.getId(), principal.getEmail(), request, httpReq.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("URL analysis completed.", response));
    }

    @PostMapping("/sms")
    public ResponseEntity<ApiResponse<ScanResponse>> scanSms(
            @AuthenticationPrincipal UserPrincipal principal,
            @Valid @RequestBody SmsScanRequest request,
            HttpServletRequest httpReq) {
        ScanResponse response = scanService.scanSms(principal.getId(), principal.getEmail(), request, httpReq.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("SMS analysis completed.", response));
    }

    @PostMapping("/email")
    public ResponseEntity<ApiResponse<ScanResponse>> scanEmail(
            @AuthenticationPrincipal UserPrincipal principal,
            @Valid @RequestBody EmailScanRequest request,
            HttpServletRequest httpReq) {
        ScanResponse response = scanService.scanEmail(principal.getId(), principal.getEmail(), request, httpReq.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("Email phishing analysis completed.", response));
    }

    @PostMapping(value = "/qr", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<ApiResponse<ScanResponse>> scanQr(
            @AuthenticationPrincipal UserPrincipal principal,
            @RequestPart("file") MultipartFile file,
            HttpServletRequest httpReq) {
        ScanResponse response = scanService.scanQr(principal.getId(), principal.getEmail(), file, httpReq.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("QR code analyzed safely offline.", response));
    }

    @GetMapping
    public ResponseEntity<ApiResponse<PageResponse<ScanSummaryDto>>> history(
            @AuthenticationPrincipal UserPrincipal principal,
            @RequestParam(required = false) String q,
            @RequestParam(required = false) ScanType type,
            @RequestParam(required = false) RiskLevel riskLevel,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate fromDate,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate toDate,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "12") int size) {
        Instant from = fromDate == null ? null : fromDate.atStartOfDay().toInstant(ZoneOffset.UTC);
        Instant to = toDate == null ? null : toDate.plusDays(1).atStartOfDay().toInstant(ZoneOffset.UTC).minusMillis(1);
        return ResponseEntity.ok(ApiResponse.ok(
                scanService.getHistory(principal.getId(), q, type, riskLevel, from, to, page, size)));
    }

    @GetMapping("/{id}")
    public ResponseEntity<ApiResponse<ScanResponse>> detail(
            @AuthenticationPrincipal UserPrincipal principal,
            @PathVariable Long id) {
        boolean isAdmin = "ROLE_ADMIN".equals(principal.getRoleName());
        return ResponseEntity.ok(ApiResponse.ok(scanService.getScanDetail(principal.getId(), isAdmin, id)));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<ApiResponse<Void>> delete(
            @AuthenticationPrincipal UserPrincipal principal,
            @PathVariable Long id,
            HttpServletRequest httpReq) {
        boolean isAdmin = "ROLE_ADMIN".equals(principal.getRoleName());
        scanService.deleteScan(principal.getId(), principal.getEmail(), isAdmin, id, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Scan record deleted.", null));
    }
}
