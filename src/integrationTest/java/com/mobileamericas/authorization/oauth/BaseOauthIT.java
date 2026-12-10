package com.mobileamericas.authorization.oauth;

import com.mobileamericas.authorization.BaseIT;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import java.net.URLDecoder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Base de las pruebas de integración del flujo OAuth: registra el proveedor
 * OIDC simulado y sabe recorrer el login sin navegador.
 *
 * Los helpers viven aquí, y no dentro de la prueba que los estrenó, porque el
 * validador de acceso y el flujo completo (tareas 7 y 8) los consumen tal
 * cual: duplicarlos sería mantener tres copias del mismo login.
 *
 * El proveedor se registra con {@code @DynamicPropertySource} y no en el yml:
 * {@code issuer-uri} se resuelve al CONSTRUIR el contexto -descargando el
 * documento de descubrimiento- y el puerto del simulado no se conoce hasta
 * arrancarlo. En el yml de integrationTest sólo está lo que no depende del
 * puerto (client-id, client-secret, scope).
 */
public abstract class BaseOauthIT extends BaseIT {

    /**
     * El reto PKCE que usa {@link #pedirAutorizacion(String, String)} cuando
     * quien llama no aporta uno: el par del apéndice B del RFC 7636 (verifier
     * {@code dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk}).
     *
     * No es decorativo: todo cliente de auth_app exige PKCE
     * (requireProofKey(true)), así que una petición a /oauth2/authorize sin
     * code_challenge se rechaza por 'invalid_request' ANTES de mirar si hay
     * sesión, y cualquier prueba sobre la autorización pasaría o fallaría por
     * el motivo equivocado.
     */
    protected static final String RETO_POR_DEFECTO = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /**
     * Nunca sigue las redirecciones: todo lo que estas pruebas comprueban vive
     * en la cabecera Location, y seguirla la borraría (además de intentar
     * conectarse de verdad a https://admin.mobile-americas.com).
     */
    private static final SecureRandom ALEATORIO = new SecureRandom();
    protected static final ObjectMapper JSON = new ObjectMapper();

    protected static final HttpClient CLIENTE = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @DynamicPropertySource
    static void proveedorSimulado(DynamicPropertyRegistry registro) {
        registro.add("spring.security.oauth2.client.provider.google.issuer-uri",
                () -> GoogleSimulado.arrancar().issuerUri());
    }

    /** El mismo registro (auth_app) contra el que /oauth2/authorize valida la redirección. */
    @Autowired
    protected RegisteredClientRepository clientes;

    @Value("${local.server.port}")
    protected int puerto;

    protected String urlBase() {
        return "http://localhost:" + puerto;
    }

    /** Recorre el login completo con Google y devuelve la cookie de la sesión establecida. */
    protected String iniciarSesionCon(String email) {
        return iniciarSesion(email, true);
    }

    /** Igual, pero el proveedor no da el email como verificado. */
    protected String iniciarSesionConEmailSinVerificar(String email) {
        return iniciarSesion(email, false);
    }

    /**
     * El login en los tres pasos que no necesitan HTML ni navegador, tal y como
     * los dejó preparados {@link GoogleSimulado}.
     *
     * @throws IllegalStateException si el login no llega a establecer sesión,
     *         con el cuerpo de la respuesta del servicio dentro del mensaje:
     *         es por ahí por donde las pruebas de rechazo leen el motivo, que
     *         sólo conoce el servidor.
     */
    private String iniciarSesion(String email, boolean emailVerificado) {
        // Paso 1: el servicio guarda la petición de autorización en una sesión
        // nueva y redirige al proveedor.
        var aGoogle = get(urlBase() + "/oauth2/authorization/google", null);
        var location = aGoogle.headers().firstValue("Location").orElseThrow(() -> new IllegalStateException(
                "GET /oauth2/authorization/google no redirigió a ningún proveedor (HTTP "
                        + aGoogle.statusCode() + "): sin oauth2Login no hay login que iniciar. "
                        + aGoogle.body()));
        var cookies = aplicarCookies("", aGoogle);

        // Paso 2: el simulado hace de Google y emite un código para esta identidad.
        var vuelta = GoogleSimulado.arrancar().callbackPara(location, email, emailVerificado);

        // Paso 3: con la cookie del paso 1 -sin ella Spring no encuentra la
        // petición guardada y no puede validar state ni nonce-, el servicio
        // canjea el código, pide userinfo y establece la sesión.
        var callback = get(vuelta, cookies);
        if (callback.statusCode() != 302) {
            throw new IllegalStateException("el login no estableció sesión (HTTP "
                    + callback.statusCode() + "): " + callback.body());
        }
        // La protección contra fijación de sesión cambia el identificador al
        // autenticar, así que la cookie que vale es la del paso 3, no la del 1.
        return aplicarCookies(cookies, callback);
    }

    /**
     * Pide un código de autorización con la sesión que trae la cookie.
     * Devuelve la respuesta SIN seguir la redirección: el Location intacto es
     * lo que afirman las pruebas del validador y del flujo completo.
     */
    protected ResponseEntity<String> pedirAutorizacion(String cookie, String clientId) {
        return pedirAutorizacion(cookie, clientId, RETO_POR_DEFECTO);
    }

    /** Igual, con un reto PKCE propio: quien vaya a canjear el código necesita su verifier. */
    protected ResponseEntity<String> pedirAutorizacion(String cookie, String clientId, String reto) {
        return comoResponseEntity(get(urlDeAutorizacion(clientId, reto), cookie));
    }

    /**
     * La URL de /oauth2/authorize que usa pedirAutorizacion, para quien
     * necesite pedirla a mano (por ejemplo sin cookie, para ver a dónde manda
     * al navegador que llega sin sesión).
     */
    protected String urlDeAutorizacion(String clientId, String reto) {
        return urlBase() + "/oauth2/authorize?response_type=code"
                + "&client_id=" + codificar(clientId)
                + "&redirect_uri=" + codificar(redirectUriDe(clientId))
                + "&scope=openid"
                + "&code_challenge=" + codificar(reto)
                + "&code_challenge_method=S256";
    }

    /**
     * GET sin seguir redirecciones, con la cookie indicada si la hay.
     *
     * Accept: text/html porque quien recorre este flujo es un navegador, y el
     * entry point que manda al login está acotado a ese tipo: sin la cabecera,
     * el helper dependería de que un Accept ausente ('*&#47;*') siga contando
     * como compatible con text/html.
     */
    protected HttpResponse<String> get(String url, String cookie) {
        var peticion = HttpRequest.newBuilder(URI.create(url)).header("Accept", "text/html").GET();
        if (cookie != null) {
            peticion.header("Cookie", cookie);
        }
        try {
            return CLIENTE.send(peticion.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrumpido pidiendo " + url, e);
        }
    }

    protected static ResponseEntity<String> comoResponseEntity(HttpResponse<String> respuesta) {
        var builder = ResponseEntity.status(respuesta.statusCode());
        respuesta.headers().map().forEach((nombre, valores) -> {
            // Las pseudo-cabeceras de HTTP/2 (':status') no son cabeceras HTTP
            // válidas para HttpHeaders y harían fallar la conversión.
            if (!nombre.startsWith(":")) {
                builder.header(nombre, valores.toArray(String[]::new));
            }
        });
        return builder.body(respuesta.body());
    }

    /**
     * Los Set-Cookie de una respuesta aplicados sobre la cabecera Cookie que
     * se tenía, y devueltos como una cabecera nueva lista para el siguiente
     * get. Una cookie con valor vacío es un borrado (así se cierra una
     * sesión), no una cookie más: guardarla dejaría viva la que el servidor
     * acaba de invalidar.
     */
    protected static String aplicarCookies(String cabecera, HttpResponse<?> respuesta) {
        var cookies = parsear(cabecera);
        for (var setCookie : respuesta.headers().allValues("set-cookie")) {
            var par = setCookie.split(";", 2)[0];
            var igual = par.indexOf('=');
            if (igual <= 0) {
                continue;
            }
            var nombre = par.substring(0, igual).trim();
            var valor = par.substring(igual + 1).trim();
            if (valor.isEmpty() || "\"\"".equals(valor)) {
                cookies.remove(nombre);
            } else {
                cookies.put(nombre, valor);
            }
        }
        return cookies.entrySet().stream()
                .map(c -> c.getKey() + "=" + c.getValue())
                .collect(Collectors.joining("; "));
    }

    private static Map<String, String> parsear(String cabecera) {
        var cookies = new LinkedHashMap<String, String>();
        if (cabecera == null || cabecera.isBlank()) {
            return cookies;
        }
        for (var cookie : cabecera.split(";")) {
            var igual = cookie.indexOf('=');
            if (igual > 0) {
                cookies.put(cookie.substring(0, igual).trim(), cookie.substring(igual + 1).trim());
            }
        }
        return cookies;
    }

    protected String redirectUriDe(String clientId) {
        var cliente = clientes.findByClientId(clientId);
        if (cliente == null) {
            throw new IllegalArgumentException(
                    "auth_app no ofrece ningún cliente activo llamado '" + clientId + "'");
        }
        return cliente.getRedirectUris().iterator().next();
    }

    protected static String codificar(String valor) {
        return URLEncoder.encode(valor, UTF_8);
    }

    // --- PKCE ------------------------------------------------------------

    /**
     * 32 bytes de entropía en base64url sin relleno, es decir 43 caracteres:
     * el MÍNIMO que admite el RFC 7636 (43-128), no el máximo. El generador
     * de Spring usa 96 bytes / 128 caracteres; lo que comparten es el
     * formato, no la longitud, y 43 caracteres aleatorios bastan de sobra
     * para lo que esta prueba comprueba.
     *
     * Uno por prueba, no una constante compartida: dos canjes con el mismo
     * verifier no distinguirían "el reto se comprobó" de "el reto da igual".
     */
    protected static String generarVerifier() {
        var bytes = new byte[32];
        ALEATORIO.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** El reto S256 del verifier, que es el único método que acepta el registro. */
    protected static String retoDe(String verifier) {
        try {
            var resumen = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(resumen);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("esta JVM no tiene SHA-256", e);
        }
    }

    // --- Código y canje --------------------------------------------------

    /**
     * El 'code' de la Location con la que /oauth2/authorize devuelve al
     * cliente. Falla con la Location entera dentro del mensaje si no lo trae:
     * ahí es donde viaja el 'error' de OAuth que explica por qué no hay código.
     */
    protected String extraerCodigo(ResponseEntity<String> autorizacion) {
        var location = autorizacion.getHeaders().getLocation();
        if (location == null) {
            throw new IllegalStateException("la autorización no redirigió a ningún sitio (HTTP "
                    + autorizacion.getStatusCode() + "): " + autorizacion.getBody());
        }
        var code = parametros(location.getRawQuery()).get("code");
        if (code == null) {
            throw new IllegalStateException("la autorización no emitió código: " + location);
        }
        return code;
    }

    /** Canjea el código y devuelve la respuesta del endpoint de token. */
    protected Map<String, String> canjear(String code, String verifier, String clientId) {
        var respuesta = pedirToken(code, verifier, clientId);
        if (respuesta.statusCode() != 200) {
            throw new IllegalStateException("el canje falló (HTTP " + respuesta.statusCode()
                    + "): " + respuesta.body());
        }
        return leerJson(respuesta.body());
    }

    /**
     * Igual, pero para el canje que NO debe emitir nada: devuelve el cuerpo
     * del error. Si el endpoint responde 200, revienta aquí en vez de dejar
     * que la aserción falle por "no contiene la clave error", que no diría que
     * lo que pasó es que se emitió un token.
     */
    protected Map<String, String> canjearEsperandoError(String code, String verifier, String clientId) {
        var respuesta = pedirToken(code, verifier, clientId);
        if (respuesta.statusCode() == 200) {
            throw new IllegalStateException("el canje SÍ emitió token cuando no debía: "
                    + respuesta.body());
        }
        return leerJson(respuesta.body());
    }

    /**
     * El access token de un usuario para una app, recorriendo el flujo entero
     * desde el login.
     */
    protected String tokenPara(String email, String clientId) {
        return tokensDe(iniciarSesionCon(email), clientId).get("access_token");
    }

    /** Los tokens que se lleva la sesión que trae la cookie, para esa app. */
    protected Map<String, String> tokensDe(String cookie, String clientId) {
        var verifier = generarVerifier();
        var code = extraerCodigo(pedirAutorizacion(cookie, clientId, retoDe(verifier)));
        return canjear(code, verifier, clientId);
    }

    /**
     * POST /oauth2/token sin credenciales de cliente: todos los clientes de
     * auth_app son públicos (SPAs), y lo que prueba que quien canjea es quien
     * pidió el código es el code_verifier, no un secreto.
     */
    private HttpResponse<String> pedirToken(String code, String verifier, String clientId) {
        return postFormulario(urlBase() + "/oauth2/token", Map.of(
                "grant_type", "authorization_code",
                "code", code,
                "redirect_uri", redirectUriDe(clientId),
                "client_id", clientId,
                "code_verifier", verifier));
    }

    // --- Decodificación --------------------------------------------------

    /**
     * Los claims de un JWT emitido por el servicio, verificando firma, emisor
     * y vigencia pero SIN mirar la audiencia: quien decodifica aquí es la
     * prueba que quiere leer lo que hay dentro, no el resource server de una
     * aplicación concreta. Ese es {@link #decoderQueExige(String)}.
     */
    protected Map<String, Object> decodificar(String token) {
        return decoderQue(null).decode(token).getClaims();
    }

    /**
     * El decodificador de un resource server que sólo acepta tokens suyos,
     * construido como lo construye Spring Boot a partir de
     * {@code spring.security.oauth2.resourceserver.jwt.audiences}: los
     * validadores por defecto del emisor MÁS un JwtClaimValidator sobre 'aud'.
     *
     * Reconstruirlo aquí, y no dar por bueno un NimbusJwtDecoder pelado, es la
     * diferencia entre probar el aislamiento entre aplicaciones y probar que
     * la firma es válida: un decodificador sin el validador de audiencia
     * acepta el token de CUALQUIER app de este emisor.
     */
    protected JwtDecoder decoderQueExige(String clientId) {
        return decoderQue(new JwtClaimValidator<List<String>>(
                JwtClaimNames.AUD, audiencia -> audiencia != null && audiencia.contains(clientId)));
    }

    /**
     * Las dos claves que necesita un consumidor -jwks_uri e issuer- salen del
     * documento de descubrimiento, no de una constante: es de ahí de donde las
     * saca un consumidor real, y así la prueba no fija por su cuenta un emisor
     * que el framework deriva de la petición.
     */
    private JwtDecoder decoderQue(OAuth2TokenValidator<Jwt> ademasDeLoHabitual) {
        var metadatos = descubrimiento();
        var porDefecto = JwtValidators.createDefaultWithIssuer((String) metadatos.get("issuer"));

        var decoder = NimbusJwtDecoder.withJwkSetUri((String) metadatos.get("jwks_uri")).build();
        decoder.setJwtValidator(ademasDeLoHabitual == null
                ? porDefecto
                : new DelegatingOAuth2TokenValidator<>(porDefecto, ademasDeLoHabitual));
        return decoder;
    }

    // --- Auxiliares HTTP y JSON ------------------------------------------

    /** El documento de descubrimiento ya parseado. */
    protected Map<String, Object> descubrimiento() {
        var respuesta = get(urlBase() + "/.well-known/openid-configuration", null);
        if (respuesta.statusCode() != 200) {
            throw new IllegalStateException("el documento de descubrimiento no se sirve (HTTP "
                    + respuesta.statusCode() + "): " + respuesta.body());
        }
        return JSON.readValue(respuesta.body(), new TypeReference<Map<String, Object>>() {});
    }

    /**
     * POST de formulario con el mismo cliente HTTP que el resto de la suite
     * (el que no sigue redirecciones), y Accept: application/json porque quien
     * canjea un código es código, no un navegador.
     */
    private HttpResponse<String> postFormulario(String url, Map<String, String> campos) {
        var cuerpo = campos.entrySet().stream()
                .map(campo -> codificar(campo.getKey()) + "=" + codificar(campo.getValue()))
                .collect(Collectors.joining("&"));
        var peticion = HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(cuerpo, UTF_8))
                .build();
        try {
            return CLIENTE.send(peticion, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrumpido pidiendo " + url, e);
        }
    }

    /**
     * La respuesta del endpoint de token como mapa de cadenas: 'expires_in' es
     * un número en el JSON y Jackson lo convierte, lo que evita tener que
     * castear en cada aserción el único campo que no se mira.
     */
    private static Map<String, String> leerJson(String cuerpo) {
        return JSON.readValue(cuerpo, new TypeReference<Map<String, String>>() {});
    }

    /** Los parámetros de una query string, ya decodificados. */
    private static Map<String, String> parametros(String consulta) {
        var parametros = new LinkedHashMap<String, String>();
        if (consulta == null || consulta.isBlank()) {
            return parametros;
        }
        for (var par : consulta.split("&")) {
            var igual = par.indexOf('=');
            if (igual > 0) {
                parametros.put(URLDecoder.decode(par.substring(0, igual), UTF_8),
                        URLDecoder.decode(par.substring(igual + 1), UTF_8));
            }
        }
        return parametros;
    }
}
