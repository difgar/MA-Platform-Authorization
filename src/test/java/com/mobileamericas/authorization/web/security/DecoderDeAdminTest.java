package com.mobileamericas.authorization.web.security;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;

import java.time.Instant;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** El decoder de la API de admin con el emisor fijado, como en producción (AUTH_ISSUER). */
class DecoderDeAdminTest {

    private static final String EMISOR = "https://auth.mobile-americas.com/authorization-api";

    private static RSAKey clave;
    private static JwtDecoder decoder;

    @BeforeAll
    static void preparar() throws Exception {
        clave = new RSAKeyGenerator(2048).keyID("k1").generate();
        decoder = AdminApiSecurityConfig.decoderDeAdmin(new ImmutableJWKSet<>(new JWKSet(clave)), EMISOR);
    }

    private static String token(String emisor, List<String> aud, Instant expira) throws Exception {
        var claims = new JWTClaimsSet.Builder()
                .subject("usuario1@x.com").issuer(emisor).audience(aud)
                .issueTime(Date.from(expira.minusSeconds(3600)))
                .expirationTime(Date.from(expira)).build();
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), claims);
        jwt.sign(new RSASSASigner(clave));
        return jwt.serialize();
    }

    private static Instant enUnaHora() {
        return Instant.now().plusSeconds(3600);
    }

    @Test
    void emisor_y_audiencia_correctos_decodifica() throws Exception {
        var jwt = decoder.decode(token(EMISOR, List.of("admin"), enUnaHora()));

        assertThat(jwt.getIssuer().toString()).isEqualTo(EMISOR);
        assertThat(jwt.getAudience()).contains("admin");
    }

    @Test
    void emisor_distinto_se_rechaza() throws Exception {
        var token = token("https://otro.example.com", List.of("admin"), enUnaHora());

        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(JwtValidationException.class);
    }

    @Test
    void token_caducado_se_rechaza() throws Exception {
        var token = token(EMISOR, List.of("admin"), Instant.now().minusSeconds(600));

        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(JwtValidationException.class);
    }

    @Test
    void audiencia_sin_admin_se_rechaza() throws Exception {
        var token = token(EMISOR, List.of("fgf"), enUnaHora());

        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(JwtValidationException.class);
    }
}
