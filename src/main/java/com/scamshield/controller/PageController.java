package com.scamshield.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Clean bookmarkable routes for all 14 SCAMSHIELD frontend pages.
 * Serves the static HTML pages directly from classpath:/static/ so hard refreshes always work.
 */
@Controller
public class PageController {

    @GetMapping({"/", "/home"})
    public String home() { return "forward:/index.html"; }

    @GetMapping("/login")
    public String login() { return "forward:/login.html"; }

    @GetMapping("/register")
    public String register() { return "forward:/register.html"; }

    @GetMapping("/dashboard")
    public String dashboard() { return "forward:/dashboard.html"; }

    @GetMapping("/url-scanner")
    public String urlScanner() { return "forward:/url-scanner.html"; }

    @GetMapping("/sms-detector")
    public String smsDetector() { return "forward:/sms-detector.html"; }

    @GetMapping("/email-detector")
    public String emailDetector() { return "forward:/email-detector.html"; }

    @GetMapping("/qr-scanner")
    public String qrScanner() { return "forward:/qr-scanner.html"; }

    @GetMapping("/threat-intel")
    public String threatIntel() { return "forward:/threat-intel.html"; }

    @GetMapping("/history")
    public String history() { return "forward:/history.html"; }

    @GetMapping("/reports")
    public String reports() { return "forward:/reports.html"; }

    @GetMapping("/profile")
    public String profile() { return "forward:/profile.html"; }

    @GetMapping("/admin")
    public String admin() { return "forward:/admin.html"; }

    @GetMapping("/about")
    public String about() { return "forward:/about.html"; }
}
