package com.scamshield.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.scamshield.config.AppProperties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.mail.javamail.JavaMailSender;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class EmailServiceTest {

    @SuppressWarnings("unchecked")
    private EmailService createService(AppProperties props) {
        ObjectProvider<JavaMailSender> provider = mock(ObjectProvider.class);
        return new EmailService(provider, props, new ObjectMapper());
    }

    @Test
    void prefersGmailAppsScriptWebhookOverBrevoAndSmtp() {
        AppProperties props = new AppProperties();
        props.getMail().setWebhookUrl("https://script.google.com/macros/s/abc123/exec");
        props.getMail().setWebhookSecret("super-secret-value");
        props.getMail().setBrevoApiKey("xkeysib-sample");
        props.getMail().setFrom("owner@gmail.com");

        EmailService service = createService(props);
        assertThat(service.isEmailOtpAvailable()).isTrue();
        assertThat(service.getActiveTransport()).isEqualTo("GMAIL_APPS_SCRIPT");
    }

    @Test
    void fallsBackToBrevoWhenWebhookNotFullyConfigured() {
        AppProperties props = new AppProperties();
        props.getMail().setWebhookUrl("https://script.google.com/macros/s/abc123/exec");
        // Missing webhookSecret -> must not select webhook
        props.getMail().setBrevoApiKey("xkeysib-sample");
        props.getMail().setFrom("owner@gmail.com");

        EmailService service = createService(props);
        assertThat(service.isEmailOtpAvailable()).isTrue();
        assertThat(service.getActiveTransport()).isEqualTo("BREVO_HTTPS");
    }
}
