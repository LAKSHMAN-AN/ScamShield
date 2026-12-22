package com.scamshield.controller;

import com.scamshield.dto.common.ApiResponse;
import com.scamshield.service.ThreatIntelService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api/intel")
public class ThreatIntelController {

    private final ThreatIntelService threatIntelService;

    public ThreatIntelController(ThreatIntelService threatIntelService) {
        this.threatIntelService = threatIntelService;
    }

    @GetMapping("/status")
    public ResponseEntity<ApiResponse<Map<String, Object>>> status() {
        return ResponseEntity.ok(ApiResponse.ok(threatIntelService.getExternalStatus()));
    }

    @GetMapping("/overview")
    public ResponseEntity<ApiResponse<Map<String, Object>>> overview() {
        return ResponseEntity.ok(ApiResponse.ok(threatIntelService.getThreatIntelOverview()));
    }
}
