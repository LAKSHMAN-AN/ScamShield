package com.scamshield.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.scamshield.config.AppProperties;
import com.scamshield.exception.ApiException;
import io.jsonwebtoken.Jwts;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Date;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FirebaseTokenVerifierServiceTest {

    private static KeyPair keyPair;
    private static KeyPair otherKeyPair;
    private static final String PROJECT_ID = "scamshield-demo";
    private static final String KID = "test-google-kid-1";

    @BeforeAll
    static void initKeys() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        keyPair = gen.generateKeyPair();
        otherKeyPair = gen.generateKeyPair();
    }

    private AppProperties configuredProps() {
        AppProperties props = new AppProperties();
        props.getFirebase().setEnabled(true);
        props.getFirebase().setApiKey("AIzaSyFakeTestKeyForUnitTestsOnly");
        props.getFirebase().setProjectId(PROJECT_ID);
        props.getFirebase().setMaxAuthAgeSeconds(900);
        return props;
    }

    private FirebaseTokenVerifierService verifierWithKey(AppProperties props) {
        return new FirebaseTokenVerifierService(props, new ObjectMapper(),
                () -> new FirebaseTokenVerifierService.CachedCertBundle(
                        Map.of(KID, keyPair.getPublic()),
                        Instant.now().plusSeconds(3600)));
    }

    private String mintToken(KeyPair kp, String kid, String issuer, String audience,
                             String provider, String phone, long authTimeEpochSec, long expOffsetSec) {
        Instant now = Instant.now();
        var builder = Jwts.builder()
                .header().keyId(kid).and()
                .issuer(issuer)
                .audience().add(audience).and()
                .subject("firebase-uid-12345")
                .issuedAt(Date.from(now.minusSeconds(10)))
                .expiration(Date.from(now.plusSeconds(expOffsetSec)))
                .claim("auth_time", authTimeEpochSec)
                .claim("firebase", Map.of("sign_in_provider", provider));
        if (phone != null) {
            builder.claim("phone_number", phone);
        }
        return builder.signWith(kp.getPrivate(), Jwts.SIG.RS256).compact();
    }

    @Test
    void acceptsValidPhoneIdToken() {
        var verifier = verifierWithKey(configuredProps());
        String token = mintToken(keyPair, KID,
                "https://securetoken.google.com/" + PROJECT_ID, PROJECT_ID,
                "phone", "+919876543210", Instant.now().minusSeconds(30).getEpochSecond(), 3600);

        assertThat(verifier.verifyPhoneIdToken(token)).isEqualTo("+919876543210");
    }

    @Test
    void rejectsWrongProviderAndWrongSignatureAndOldAuthTime() {
        var verifier = verifierWithKey(configuredProps());

        String wrongProvider = mintToken(keyPair, KID,
                "https://securetoken.google.com/" + PROJECT_ID, PROJECT_ID,
                "password", "+919876543210", Instant.now().minusSeconds(30).getEpochSecond(), 3600);
        assertThatThrownBy(() -> verifier.verifyPhoneIdToken(wrongProvider))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("SMS Phone verification");

        String wrongSig = mintToken(otherKeyPair, KID,
                "https://securetoken.google.com/" + PROJECT_ID, PROJECT_ID,
                "phone", "+919876543210", Instant.now().minusSeconds(30).getEpochSecond(), 3600);
        assertThatThrownBy(() -> verifier.verifyPhoneIdToken(wrongSig))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("invalid or expired");

        String staleAuth = mintToken(keyPair, KID,
                "https://securetoken.google.com/" + PROJECT_ID, PROJECT_ID,
                "phone", "+919876543210", Instant.now().minusSeconds(1800).getEpochSecond(), 3600);
        assertThatThrownBy(() -> verifier.verifyPhoneIdToken(staleAuth))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void rejectsWrongAudienceAndUnconfigured() {
        var verifier = verifierWithKey(configuredProps());
        String wrongAud = mintToken(keyPair, KID,
                "https://securetoken.google.com/" + PROJECT_ID, "different-project",
                "phone", "+919876543210", Instant.now().minusSeconds(30).getEpochSecond(), 3600);
        assertThatThrownBy(() -> verifier.verifyPhoneIdToken(wrongAud))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("invalid or expired");

        var unconfigured = new FirebaseTokenVerifierService(new AppProperties(), new ObjectMapper(),
                () -> new FirebaseTokenVerifierService.CachedCertBundle(Map.of(), Instant.now().plusSeconds(60)));
        assertThatThrownBy(() -> unconfigured.verifyPhoneIdToken("a.b.c"))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("FIREBASE_API_KEY");
    }
}
