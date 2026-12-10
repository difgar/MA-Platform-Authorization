package com.mobileamericas.authorization.web.security;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.security.web.util.UrlUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.List;

/**
 * La cadena de la API de administración (/v1/admin/**, relativo al context
 * path): bearer de este mismo emisor con {@code aud = admin}, sin sesión, sin
 * CSRF, sin CORS (la UI llega por el mismo origen, admin.; spec §5) y sin
 * oauth2Login.
 *
 * Las tres cadenas de {@link SecurityConfig} NO se tocan. Esta va con
 * {@code @Order(1)}, igual que la del authorization server: sus rutas no se
 * solapan (/oauth2/**, /.well-known/**, /userinfo, /connect/**), así que el
 * orden entre ellas da igual. Lo que importa es ir antes que la cadena de
 * cierre ({@code @Order(2)}, {@code anyRequest()}), que si no la absorbería y
 * mandaría a Google a quien llega sin token.
 *
 * El decodificador se construye aquí y NO se publica como {@code @Bean
 * JwtDecoder}: el authorization server protege /userinfo con el que Boot
 * autoconfigura a partir del {@link JWKSource}, y un bean propio lo
 * sustituiría.
 *
 * Que el usuario siga siendo admin·admin se comprueba después, en la base y
 * en cada petición (GestionDeUsuarios): aquí solo se exige el token y, por
 * método, el permiso.
 */
@Configuration
class AdminApiSecurityConfig {

    static final String AUDIENCIA = "admin";

    @Bean
    @Order(1)
    SecurityFilterChain adminApiFilterChain(HttpSecurity http,
                                            JWKSource<SecurityContext> claves,
                                            AuthorizationServerSettings ajustes) throws Exception {
        var decoder = decoderDeAdmin(claves, ajustes.getIssuer());
        return http
                .securityMatcher("/v1/admin/**")
                .authorizeHttpRequests(a -> a.anyRequest().authenticated())
                .oauth2ResourceServer(rs -> rs.jwt(j -> j
                        .decoder(decoder)
                        .jwtAuthenticationConverter(permisosSinPrefijo())))
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityContext(c -> c.securityContextRepository(new NullSecurityContextRepository()))
                .requestCache(c -> c.requestCache(new NullRequestCache()))
                .csrf(c -> c.disable())
                // Spring aplica CORS solo si hay un CorsConfigurationSource único en el
                // contexto, y lo hay (el de las otras cadenas). Aquí no debe haberlo.
                .cors(c -> c.disable())
                .build();
    }

    static JwtDecoder decoderDeAdmin(JWKSource<SecurityContext> claves, String emisor) {
        var decoder = NimbusJwtDecoder.withJwkSource(claves).build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefault(),
                validadorDeEmisor(emisor),
                new JwtClaimValidator<List<String>>(JwtClaimNames.AUD,
                        aud -> aud != null && aud.contains(AUDIENCIA))));
        return decoder;
    }

    /**
     * Con el emisor fijado (producción: AUTH_ISSUER es obligatorio), es
     * {@code createDefaultWithIssuer(emisor)} sin más.
     *
     * Sin él, el authorization server deriva el 'iss' de CADA petición
     * (AuthorizationServerContextFilter), así que aquí se deriva igual, de la
     * petición en curso: ese es el caso de la suite de integración, donde el
     * puerto no se conoce al construir el contexto. Sin petición en curso, el
     * token se rechaza.
     */
    private static OAuth2TokenValidator<Jwt> validadorDeEmisor(String emisor) {
        if (StringUtils.hasText(emisor)) {
            return new JwtIssuerValidator(emisor);
        }
        return jwt -> {
            var atributos = RequestContextHolder.getRequestAttributes();
            if (!(atributos instanceof ServletRequestAttributes servlet)) {
                return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token",
                        "No se puede comprobar el emisor sin petición en curso", null));
            }
            return new JwtIssuerValidator(emisorDe(servlet.getRequest())).validate(jwt);
        };
    }

    /** La misma derivación que AuthorizationServerContextFilter#resolveIssuer. */
    private static String emisorDe(HttpServletRequest peticion) {
        return UriComponentsBuilder.fromUriString(UrlUtils.buildFullRequestUrl(peticion))
                .replacePath(peticion.getContextPath())
                .replaceQuery(null)
                .fragment(null)
                .build()
                .toUriString();
    }

    private static JwtAuthenticationConverter permisosSinPrefijo() {
        var autoridades = new JwtGrantedAuthoritiesConverter();
        autoridades.setAuthoritiesClaimName("permissions");
        autoridades.setAuthorityPrefix("");
        var conversor = new JwtAuthenticationConverter();
        conversor.setJwtGrantedAuthoritiesConverter(autoridades);
        return conversor;
    }
}
