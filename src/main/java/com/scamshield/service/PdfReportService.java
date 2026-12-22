package com.scamshield.service;

import com.scamshield.dto.common.PageResponse;
import com.scamshield.entity.*;
import com.scamshield.exception.ApiException;
import com.scamshield.repository.ScanReportRepository;
import com.scamshield.repository.ScanRepository;
import com.scamshield.repository.UserRepository;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.*;

@Service
public class PdfReportService {

    public record GeneratedPdf(String fileName, byte[] bytes, String reportReference) {}

    private static final Color NAVY = new Color(10, 17, 36);
    private static final Color CARD_BG = new Color(241, 245, 249);
    private static final Color CYAN = new Color(0, 180, 216);
    private static final Color TEXT_DARK = new Color(20, 29, 47);
    private static final Color TEXT_MUTED = new Color(90, 104, 128);
    private static final Color SAFE_GREEN = new Color(16, 185, 129);
    private static final Color WARN_ORANGE = new Color(245, 158, 11);
    private static final Color HIGH_RED = new Color(239, 68, 68);
    private static final Color CRITICAL_CRIMSON = new Color(185, 28, 28);

    private final ScanRepository scanRepository;
    private final ScanReportRepository reportRepository;
    private final UserRepository userRepository;
    private final AuditLogService auditLogService;

    public PdfReportService(ScanRepository scanRepository,
                            ScanReportRepository reportRepository,
                            UserRepository userRepository,
                            AuditLogService auditLogService) {
        this.scanRepository = scanRepository;
        this.reportRepository = reportRepository;
        this.userRepository = userRepository;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public GeneratedPdf generateAndRecord(Long userId, String userEmail, boolean isAdmin, Long scanId, String clientIp) {
        Scan scan = isAdmin
                ? scanRepository.findById(scanId).orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "SCAN_NOT_FOUND", "Scan not found."))
                : scanRepository.findByIdAndUserId(scanId, userId).orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "SCAN_NOT_FOUND", "Scan not found."));

        byte[] pdfBytes = buildPdfBytes(scan);
        String fileName = "SCAMSHIELD-" + scan.getScanReference() + ".pdf";

        ScanReport report = reportRepository.findByScanIdAndUserId(scan.getId(), scan.getUser().getId())
                .orElseGet(() -> {
                    ScanReport r = new ScanReport();
                    r.setReportReference("RPT-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase());
                    r.setScan(scan);
                    r.setUser(scan.getUser());
                    r.setFileName(fileName);
                    return r;
                });
        report.setFileSizeBytes(pdfBytes.length);
        report.setDownloadCount(report.getDownloadCount() + 1);
        ScanReport saved = reportRepository.save(report);

        auditLogService.log(userId, userEmail, "REPORT_DOWNLOAD", "REPORT", saved.getReportReference(),
                clientIp, "SUCCESS", "Generated PDF security report for " + scan.getScanReference() + ".");

        return new GeneratedPdf(fileName, pdfBytes, saved.getReportReference());
    }

    @Transactional(readOnly = true)
    public PageResponse<Map<String, Object>> listUserReports(Long userId, int page, int size) {
        Page<ScanReport> result = reportRepository.findByUserIdOrderByGeneratedAtDesc(
                userId, PageRequest.of(Math.max(0, page), Math.max(1, Math.min(50, size))));
        List<Map<String, Object>> items = result.getContent().stream().map(r -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId());
            m.put("reportReference", r.getReportReference());
            m.put("scanId", r.getScan().getId());
            m.put("scanReference", r.getScan().getScanReference());
            m.put("scanType", r.getScan().getScanType().name());
            m.put("targetPreview", r.getScan().getTargetPreview());
            m.put("riskScore", r.getScan().getRiskScore());
            m.put("riskLevel", r.getScan().getRiskLevel().name());
            m.put("fileName", r.getFileName());
            m.put("fileSizeBytes", r.getFileSizeBytes());
            m.put("downloadCount", r.getDownloadCount());
            m.put("generatedAt", r.getGeneratedAt());
            return m;
        }).toList();
        return new PageResponse<>(items, result.getNumber(), result.getSize(),
                result.getTotalElements(), result.getTotalPages(), result.hasNext(), result.hasPrevious());
    }

    @Transactional
    public void deleteReport(Long userId, String userEmail, Long reportId, String clientIp) {
        ScanReport report = reportRepository.findByIdAndUserId(reportId, userId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "REPORT_NOT_FOUND", "Report not found."));
        String ref = report.getReportReference();
        reportRepository.delete(report);
        auditLogService.log(userId, userEmail, "REPORT_DELETE", "REPORT", ref, clientIp, "SUCCESS", "Deleted report metadata " + ref + ".");
    }

    /** Public for unit testing PDF rendering without requiring DB. */
    public byte[] buildPdfBytes(Scan scan) {
        try (PDDocument doc = new PDDocument(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PDType1Font bold = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
            PDType1Font regular = new PDType1Font(Standard14Fonts.FontName.HELVETICA);

            float margin = 42f;
            float pageW = PDRectangle.A4.getWidth();
            float pageH = PDRectangle.A4.getHeight();
            float contentW = pageW - 2 * margin;

            PDPage page = new PDPage(PDRectangle.A4);
            doc.addPage(page);
            PDPageContentStream cs = new PDPageContentStream(doc, page);

            // Branded Header Banner
            cs.setNonStrokingColor(NAVY);
            cs.addRect(0, pageH - 96, pageW, 96);
            cs.fill();
            cs.setNonStrokingColor(CYAN);
            cs.addRect(0, pageH - 99, pageW, 3);
            cs.fill();

            cs.beginText();
            cs.setNonStrokingColor(Color.WHITE);
            cs.setFont(bold, 22);
            cs.newLineAtOffset(margin, pageH - 46);
            cs.showText("SCAMSHIELD");
            cs.endText();

            cs.beginText();
            cs.setNonStrokingColor(new Color(148, 224, 246));
            cs.setFont(regular, 10);
            cs.newLineAtOffset(margin, pageH - 66);
            cs.showText("CYBER FRAUD INTELLIGENCE & PROTECTION REPORT");
            cs.endText();

            cs.beginText();
            cs.setNonStrokingColor(new Color(203, 213, 225));
            cs.setFont(regular, 9);
            cs.newLineAtOffset(margin, pageH - 82);
            cs.showText("Think Before You Click. Stay One Step Ahead.");
            cs.endText();

            String dateStr = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'")
                    .withZone(ZoneOffset.UTC)
                    .format(scan.getCreatedAt() == null ? java.time.Instant.now() : scan.getCreatedAt());

            cs.beginText();
            cs.setNonStrokingColor(Color.WHITE);
            cs.setFont(bold, 10);
            cs.newLineAtOffset(pageW - margin - 165, pageH - 44);
            cs.showText("Scan ID: " + safePdf(scan.getScanReference()));
            cs.endText();

            cs.beginText();
            cs.setNonStrokingColor(new Color(203, 213, 225));
            cs.setFont(regular, 9);
            cs.newLineAtOffset(pageW - margin - 165, pageH - 62);
            cs.showText("Date: " + dateStr);
            cs.newLineAtOffset(0, -14);
            cs.showText("Type: " + scan.getScanType().name() + " SCAN");
            cs.endText();

            float y = pageH - 122;

            // Risk Score Card
            Color riskColor = colorForRisk(scan.getRiskLevel());
            cs.setNonStrokingColor(CARD_BG);
            cs.addRect(margin, y - 70, contentW, 70);
            cs.fill();
            cs.setNonStrokingColor(riskColor);
            cs.addRect(margin, y - 70, 6, 70);
            cs.fill();

            cs.beginText();
            cs.setNonStrokingColor(TEXT_MUTED);
            cs.setFont(bold, 9);
            cs.newLineAtOffset(margin + 18, y - 18);
            cs.showText("HEURISTIC RISK ASSESSMENT");
            cs.endText();

            cs.beginText();
            cs.setNonStrokingColor(riskColor);
            cs.setFont(bold, 24);
            cs.newLineAtOffset(margin + 18, y - 48);
            cs.showText(scan.getRiskScore() + " / 100");
            cs.endText();

            cs.beginText();
            cs.setNonStrokingColor(riskColor);
            cs.setFont(bold, 12);
            cs.newLineAtOffset(margin + 130, y - 34);
            cs.showText(safePdf(scan.getRiskLevel().getLabel()));
            cs.endText();

            cs.beginText();
            cs.setNonStrokingColor(TEXT_DARK);
            cs.setFont(regular, 10);
            cs.newLineAtOffset(margin + 130, y - 50);
            cs.showText("Category: " + safePdf(truncate(scan.getThreatCategory(), 58)));
            cs.endText();

            // Progress bar inside card
            float barX = margin + contentW - 140;
            float barW = 124;
            cs.setNonStrokingColor(new Color(226, 232, 240));
            cs.addRect(barX, y - 42, barW, 10);
            cs.fill();
            cs.setNonStrokingColor(riskColor);
            cs.addRect(barX, y - 42, barW * (Math.max(0, Math.min(100, scan.getRiskScore())) / 100f), 10);
            cs.fill();

            y -= 92;

            // Analyzed Target
            y = drawSectionHeader(cs, bold, "ANALYZED TARGET & SOURCE", margin, y, contentW);
            y = drawWrappedText(cs, regular, 9.5f, TEXT_DARK, "Target: " + scan.getTargetPreview(), margin, y, contentW, 13f);
            if (scan.getExtractedDomain() != null && !scan.getExtractedDomain().isBlank()) {
                y = drawWrappedText(cs, regular, 9.5f, TEXT_DARK, "Extracted Domain / Host: " + scan.getExtractedDomain(), margin, y, contentW, 13f);
            }
            y = drawWrappedText(cs, regular, 9f, TEXT_MUTED, "Engine: " + scan.getDetectionSource() + "   |   External Intel: " + scan.getExternalIntelStatus(), margin, y, contentW, 13f);
            y = drawWrappedText(cs, regular, 9f, TEXT_DARK, scan.getSummaryExplanation(), margin, y - 2, contentW, 13f);
            y -= 10;

            // Threat Indicators
            y = drawSectionHeader(cs, bold, "DETECTED THREAT INDICATORS (" + scan.getIndicators().size() + ")", margin, y, contentW);
            if (scan.getIndicators().isEmpty()) {
                y = drawWrappedText(cs, regular, 9.5f, SAFE_GREEN, "No major heuristic red flags were triggered. Always verify context independently.", margin, y, contentW, 13f);
            } else {
                List<ThreatIndicator> sorted = scan.getIndicators().stream()
                        .sorted(Comparator.comparingInt(ThreatIndicator::getScoreImpact).reversed())
                        .toList();
                for (ThreatIndicator ind : sorted) {
                    if (y < 110) {
                        cs.close();
                        page = new PDPage(PDRectangle.A4);
                        doc.addPage(page);
                        cs = new PDPageContentStream(doc, page);
                        y = pageH - 50;
                    }
                    cs.beginText();
                    cs.setNonStrokingColor(TEXT_DARK);
                    cs.setFont(bold, 9.5f);
                    cs.newLineAtOffset(margin + 6, y);
                    cs.showText(safePdf("[" + ind.getSeverity() + " +" + ind.getScoreImpact() + "] " + ind.getTitle()));
                    cs.endText();
                    y -= 12;
                    y = drawWrappedText(cs, regular, 8.8f, TEXT_MUTED, ind.getExplanation(), margin + 12, y, contentW - 16, 12f);
                    y -= 4;
                }
            }
            y -= 6;

            // WHY IS THIS DANGEROUS? Explainer
            if (y < 210) {
                cs.close();
                page = new PDPage(PDRectangle.A4);
                doc.addPage(page);
                cs = new PDPageContentStream(doc, page);
                y = pageH - 50;
            }
            y = drawSectionHeader(cs, bold, "WHY IS THIS DANGEROUS? (BEGINNER-FRIENDLY EXPLAINER)", margin, y, contentW);
            y = drawLabeledParagraph(cs, bold, regular, "What was detected: ", scan.getWhyWhatDetected(), margin, y, contentW);
            y = drawLabeledParagraph(cs, bold, regular, "Why it is dangerous: ", scan.getWhyIsDangerous(), margin, y, contentW);
            y = drawLabeledParagraph(cs, bold, regular, "How you could be affected: ", scan.getWhyUserAffected(), margin, y, contentW);
            y = drawLabeledParagraph(cs, bold, regular, "What you should do now: ", scan.getWhyWhatToDo(), margin, y, contentW);
            y = drawLabeledParagraph(cs, bold, regular, "How to avoid this in the future: ", scan.getWhyHowToAvoid(), margin, y, contentW);

            // Recommended Action Box
            y -= 8;
            if (y < 95) {
                cs.close();
                page = new PDPage(PDRectangle.A4);
                doc.addPage(page);
                cs = new PDPageContentStream(doc, page);
                y = pageH - 50;
            }
            cs.setNonStrokingColor(new Color(236, 253, 245));
            if (scan.getRiskLevel() == RiskLevel.HIGH || scan.getRiskLevel() == RiskLevel.CRITICAL) {
                cs.setNonStrokingColor(new Color(254, 242, 242));
            } else if (scan.getRiskLevel() == RiskLevel.MEDIUM) {
                cs.setNonStrokingColor(new Color(255, 251, 235));
            }
            cs.addRect(margin, y - 42, contentW, 44);
            cs.fill();
            cs.setNonStrokingColor(riskColor);
            cs.addRect(margin, y - 42, 4, 44);
            cs.fill();
            cs.beginText();
            cs.setNonStrokingColor(TEXT_DARK);
            cs.setFont(bold, 9);
            cs.newLineAtOffset(margin + 12, y - 14);
            cs.showText("RECOMMENDED ACTION");
            cs.endText();
            drawWrappedText(cs, regular, 8.8f, TEXT_DARK, scan.getRecommendedAction(), margin + 12, y - 27, contentW - 20, 11.5f);

            // Footer Disclaimer
            cs.beginText();
            cs.setNonStrokingColor(TEXT_MUTED);
            cs.setFont(regular, 7.5f);
            cs.newLineAtOffset(margin, 26);
            cs.showText("Disclaimer: SCAMSHIELD heuristic scores are explainable rule-based assessments, not statistical probabilities or 100% safety guarantees.");
            cs.endText();

            cs.close();
            doc.save(out);
            return out.toByteArray();
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "PDF_GENERATION_FAILED", "Failed to generate PDF security report.");
        }
    }

    private float drawSectionHeader(PDPageContentStream cs, PDType1Font bold, String title, float x, float y, float width) throws IOException {
        cs.beginText();
        cs.setNonStrokingColor(NAVY);
        cs.setFont(bold, 10.5f);
        cs.newLineAtOffset(x, y);
        cs.showText(safePdf(title));
        cs.endText();
        cs.setStrokingColor(CYAN);
        cs.setLineWidth(1f);
        cs.moveTo(x, y - 4);
        cs.lineTo(x + width, y - 4);
        cs.stroke();
        return y - 18;
    }

    private float drawLabeledParagraph(PDPageContentStream cs, PDType1Font bold, PDType1Font regular,
                                       String label, String body, float x, float y, float width) throws IOException {
        cs.beginText();
        cs.setNonStrokingColor(TEXT_DARK);
        cs.setFont(bold, 9);
        cs.newLineAtOffset(x + 4, y);
        cs.showText(safePdf(label));
        cs.endText();
        float after = drawWrappedText(cs, regular, 8.8f, TEXT_MUTED, body, x + 8, y - 12, width - 12, 11.8f);
        return after - 4;
    }

    private float drawWrappedText(PDPageContentStream cs, PDType1Font font, float size, Color color,
                                  String text, float x, float y, float maxWidth, float leading) throws IOException {
        String clean = safePdf(text == null ? "" : text);
        List<String> lines = wrap(clean, font, size, maxWidth);
        cs.beginText();
        cs.setNonStrokingColor(color);
        cs.setFont(font, size);
        cs.newLineAtOffset(x, y);
        for (int i = 0; i < lines.size(); i++) {
            cs.showText(lines.get(i));
            if (i < lines.size() - 1) cs.newLineAtOffset(0, -leading);
        }
        cs.endText();
        return y - (lines.size() * leading);
    }

    private List<String> wrap(String text, PDType1Font font, float size, float maxWidth) throws IOException {
        List<String> lines = new ArrayList<>();
        String[] words = text.split("\\s+");
        StringBuilder current = new StringBuilder();
        for (String w : words) {
            String candidate = current.isEmpty() ? w : current + " " + w;
            float wWidth = font.getStringWidth(candidate) / 1000f * size;
            if (wWidth > maxWidth && !current.isEmpty()) {
                lines.add(current.toString());
                current = new StringBuilder(w);
            } else {
                current = new StringBuilder(candidate);
            }
        }
        if (!current.isEmpty()) lines.add(current.toString());
        if (lines.isEmpty()) lines.add("");
        return lines;
    }

    private Color colorForRisk(RiskLevel level) {
        return switch (level) {
            case LOW -> SAFE_GREEN;
            case MEDIUM -> WARN_ORANGE;
            case HIGH -> HIGH_RED;
            case CRITICAL -> CRITICAL_CRIMSON;
        };
    }

    /** Strip non-WinAnsi characters so PDFBox Standard14 fonts never throw encoding errors. */
    private String safePdf(String input) {
        if (input == null) return "";
        String normalized = input
                .replace("—", "-")
                .replace("–", "-")
                .replace("•", "*")
                .replace("“", "\"")
                .replace("”", "\"")
                .replace("’", "'")
                .replace("≠", "!=")
                .replace("\r", " ")
                .replace("\n", " ")
                .replace("\t", " ");
        StringBuilder sb = new StringBuilder(normalized.length());
        for (char c : normalized.toCharArray()) {
            sb.append((c >= 32 && c <= 126) || (c >= 160 && c <= 255) ? c : ' ');
        }
        return sb.toString().replaceAll("\\s+", " ").trim();
    }

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }
}
