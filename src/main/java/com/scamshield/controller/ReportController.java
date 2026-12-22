package com.scamshield.controller;

import com.scamshield.dto.common.ApiResponse;
import com.scamshield.dto.common.PageResponse;
import com.scamshield.security.UserPrincipal;
import com.scamshield.service.PdfReportService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/reports")
public class ReportController {

    private final PdfReportService pdfReportService;

    public ReportController(PdfReportService pdfReportService) {
        this.pdfReportService = pdfReportService;
    }

    @GetMapping
    public ResponseEntity<ApiResponse<PageResponse<Map<String, Object>>>> list(
            @AuthenticationPrincipal UserPrincipal principal,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "12") int size) {
        return ResponseEntity.ok(ApiResponse.ok(pdfReportService.listUserReports(principal.getId(), page, size)));
    }

    @GetMapping("/scan/{scanId}/pdf")
    public ResponseEntity<byte[]> downloadPdf(
            @AuthenticationPrincipal UserPrincipal principal,
            @PathVariable Long scanId,
            HttpServletRequest httpReq) {
        boolean isAdmin = "ROLE_ADMIN".equals(principal.getRoleName());
        PdfReportService.GeneratedPdf pdf = pdfReportService.generateAndRecord(
                principal.getId(), principal.getEmail(), isAdmin, scanId, httpReq.getRemoteAddr());
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + pdf.fileName() + "\"")
                .body(pdf.bytes());
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<ApiResponse<Void>> delete(
            @AuthenticationPrincipal UserPrincipal principal,
            @PathVariable Long id,
            HttpServletRequest httpReq) {
        pdfReportService.deleteReport(principal.getId(), principal.getEmail(), id, httpReq.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.ok("Report record removed.", null));
    }
}
