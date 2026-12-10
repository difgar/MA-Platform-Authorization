package com.mobileamericas.authorization.oauth;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import tools.jackson.core.type.TypeReference;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.InstanceOfAssertFactories.LIST;

/**
 * El flujo entero de extremo a extremo -login federado, código con PKCE, canje
 * y token emitido de verdad- y la propiedad central del rediseño: un token de
 * una aplicación no vale en otra.
 *
 * Es la ÚNICA prueba de la fase que decodifica un JWT realmente emitido. El
 * customizador de claims (tarea 6) se prueba invocándolo a mano, y se cablea
 * por detección automática del framework: si ese bean dejara de cablearse, sus
 * pruebas unitarias seguirían todas en verde y el token real saldría sin
 * 'roles' ni 'permissions'. De ahí que aquí se afirmen los claims y no sólo
 * que el token existe.
 */
public abstract class FlujoCompletoIT extends BaseOauthIT {

    @Test
    void del_login_al_token_con_pkce() {
        var verifier = generarVerifier();
        var cookie = iniciarSesionCon("usuario1@pendiente.local");

        var code = extraerCodigo(pedirAutorizacion(cookie, "admin", retoDe(verifier)));
        var token = canjear(code, verifier, "admin");

        var claims = decodificar(token.get("access_token"));
        assertThat(claims.get("aud")).isEqualTo(List.of("admin"));
        assertThat(claims.get("permissions")).asInstanceOf(LIST).contains("usuarios:borrar");
        assertThat(token).containsKey("id_token");
        assertThat(token).doesNotContainKey("refresh_token");   // cliente público

        // El resto del contrato de claims, que ninguna otra prueba puede ver
        // porque ninguna otra llega a un token emitido por el framework.
        assertThat(claims).containsKeys("uid", "sub", "email", "roles", "permissions");
        // 'uid' es auth_user.id y es el ÚNICO identificador que no cambia: se
        // afirma contra el UUID sembrado por V2, no contra lo que devuelva el
        // propio token, o la prueba sería tautológica.
        assertThat(claims.get("uid")).isEqualTo("d0000000-0000-4000-8000-000000000001");
        // El 'sub' lo pone el framework con Authentication.getName(), que es el
        // email normalizado que fija UsuarioOidcService, NO el UUID de
        // auth_user. Se afirma aquí porque es el identificador con el que un
        // resource server va a auditar, y ninguna otra prueba lo ve.
        assertThat(claims.get("sub")).isEqualTo("usuario1@pendiente.local");
        assertThat(claims.get("email")).isEqualTo("usuario1@pendiente.local");
        assertThat(claims.get("roles")).asInstanceOf(LIST).containsExactly("admin");
        // "scope mínimo" es una restricción global de la fase, y este es el
        // único sitio donde se puede comprobar sobre un token ya firmado:
        // 'openid' y nada más. Los permisos viajan en 'permissions', no
        // inflando el scope.
        assertThat(claims.get("scope")).isEqualTo(List.of("openid"));
        // admin@admin es el comodín '*:*'. Que aquí lleguen los 56 permisos
        // concretos de la app (14 recursos x 4 verbos: 3 de V2, 8 de V11 y 3 de V12) y NINGÚN comodín es lo
        // que demuestra que AccessGrant expandió antes de firmar: un resource
        // server estándar compara cadenas, no sabe interpretar '*'.
        assertThat(claims.get("permissions")).asInstanceOf(LIST)
                .hasSize(56)
                .doesNotContain("*:*", "*:borrar", "admin:usuarios:borrar");
        // El TTL, sobre un token EMITIDO. RegistroDeClientesIT afirma el
        // TokenSettings que sale de auth_app.access_ttl_seconds, que es la
        // configuración; que el token firmado dure de verdad eso -y no el
        // valor por defecto de 5 minutos del framework- sólo se ve aquí.
        assertThat(Duration.between((Instant) claims.get("iat"), (Instant) claims.get("exp")))
                .isEqualTo(Duration.ofHours(2));

        var identidad = decodificar(token.get("id_token"));
        assertThat(identidad.get("aud")).isEqualTo(List.of("admin"));
        assertThat(identidad.get("sub")).isEqualTo("usuario1@pendiente.local");
        assertThat(identidad.get("email")).isEqualTo("usuario1@pendiente.local");
        assertThat(identidad.get("uid")).isEqualTo("d0000000-0000-4000-8000-000000000001");
        // 'apps' es cross-app a propósito: el access token está atado a un 'aud'
        // y no puede decir nada de las demás. usuario1 tiene admin@admin y
        // user@fgf, así que entra en las dos. Ordenado, para que el consumidor
        // no dependa del orden de las filas.
        // Cada entrada lleva el destino, no sólo el nombre: si el panel tuviera
        // que mantener su propio mapa nombre->dominio, sería un segundo
        // registro que debe concordar con auth_app sin que nada los compare.
        assertThat(identidad.get("apps")).isEqualTo(List.of(
                Map.of("name", "admin", "url", "https://admin.mobile-americas.com"),
                Map.of("name", "fgf", "url", "https://fgf.mobile-americas.com")));
        // Los permisos van SÓLO en el access token: un ID token es un documento
        // que el navegador puede guardar y que sobrevive horas a un cambio de rol.
        assertThat(identidad).doesNotContainKeys("roles", "permissions");
        // auth_user.full_name es NULL para usuario1 y el proveedor simulado no
        // manda avatar: un claim AUSENTE, no uno a null, que induciría a creer
        // que el dato se conoce y está vacío.
        assertThat(identidad).doesNotContainKeys("name", "picture");
    }

    /**
     * /userinfo con un token emitido de verdad, que es la única forma de saber
     * si ese endpoint sirve claims.
     *
     * Hasta ahora lo único que lo miraba era DescubrimientoIT, que comprueba
     * que la URL SE ANUNCIA en el documento de descubrimiento; anunciar un
     * endpoint no cuesta nada y no demuestra que responda. Esta prueba recorre
     * el flujo entero y llama al endpoint anunciado con el access token.
     *
     * Quién autentica ese bearer, que no es evidente leyendo SecurityConfig:
     * la cadena @Order(1) no declara ningún .oauth2ResourceServer(...), pero
     * OAuth2AuthorizationServerConfigurer.init() llama a
     * http.oauth2ResourceServer(rs -> rs.jwt(...)) por su cuenta en cuanto el
     * OidcConfigurer trae el endpoint UserInfo (verificado en el bytecode de
     * spring-security-config 7.1.1), y el JwtDecoder lo autoconfigura Boot a
     * partir del bean JWKSource. Sin ese filtro, el anyRequest().authenticated()
     * de la cadena respondería 401 a toda llamada -el filtro del endpoint se
     * inserta DESPUÉS del AuthorizationFilter- y /userinfo estaría anunciado y
     * muerto. Esta prueba es lo que distingue un caso del otro.
     *
     * Y se afirma que el único claim que vuelve es 'sub': el mapeador por
     * defecto (OidcUserInfoAuthenticationProvider$DefaultOidcUserInfoMapper,
     * también verificado en bytecode) parte de los claims del ID token y se
     * queda con los que pide el scope del access token -'sub' siempre,
     * 'email'/'email_verified' con el scope 'email', los de perfil con
     * 'profile'-. Con el scope mínimo de esta fase ('openid' y nada más),
     * /userinfo NO devuelve el correo: quien lo necesite lo tiene en el ID
     * token. Si alguien amplía los scopes o pone un userInfoMapper propio,
     * esta aserción le obliga a decidirlo a propósito.
     */
    @Test
    void el_userinfo_devuelve_claims_con_un_token_emitido() {
        var token = tokenPara("usuario1@pendiente.local", "admin");

        assertThat(pedirUserInfo(null).statusCode())
                .as("sin token no se sirven los claims de nadie")
                .isEqualTo(401);
        // Un token que no verifica contra el JWKS tampoco entra: lo que
        // autentica es la firma, no la presencia de la cabecera.
        assertThat(pedirUserInfo(token.substring(0, token.length() - 4) + "AAAA").statusCode())
                .as("una firma que no cuadra no puede valer lo mismo que una que sí")
                .isEqualTo(401);

        var conToken = pedirUserInfo(token);

        assertThat(conToken.statusCode())
                .as("con un token emitido por este mismo servidor: %s", conToken.body())
                .isEqualTo(200);
        var claims = JSON.readValue(conToken.body(), new TypeReference<Map<String, Object>>() {});
        assertThat(claims).containsEntry("sub", "usuario1@pendiente.local");
        assertThat(claims)
                .as("con scope 'openid' el mapeador por defecto sólo deja pasar 'sub'; "
                        + "el correo viaja en el ID token, no aquí")
                .containsOnlyKeys("sub");
    }

    /**
     * GET al userinfo_endpoint que anuncia el descubrimiento -no a una ruta
     * fijada aquí-, con el access token como bearer si lo hay.
     */
    private HttpResponse<String> pedirUserInfo(String accessToken) {
        var peticion = HttpRequest.newBuilder(URI.create((String) descubrimiento().get("userinfo_endpoint")))
                .header("Accept", "application/json")
                .GET();
        if (accessToken != null) {
            peticion.header("Authorization", "Bearer " + accessToken);
        }
        try {
            return CLIENTE.send(peticion.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrumpido pidiendo /userinfo", e);
        }
    }

    /**
     * La otra rama de 'name', la que del_login_al_token_con_pkce no puede ver:
     * usuario1 y usuario2 tienen full_name NULL en el seed, así que un
     * customizador que NUNCA emitiera 'name' pasaría igual con sólo la prueba
     * de la ausencia.
     *
     * El nombre afirmado es el de auth_user y NO el que manda el proveedor
     * -GoogleSimulado devuelve en userinfo la parte local del email, aquí
     * "connombre"-, así que esta aserción distingue además de dónde sale el
     * claim: de nuestra base de datos, no de Google.
     *
     * Fila propia con su propio email, como hace AccesoAlClienteIT: las
     * pruebas de esta clase comparten contenedor, y así ninguna pisa a otra ni
     * depende del orden en que JUnit las ejecute.
     */
    @Test
    void el_id_token_trae_el_nombre_cuando_el_usuario_lo_tiene() {
        insertarUsuarioConNombreYRolEnAdmin("connombre@pendiente.local", "Ada Lovelace");

        var tokens = tokensDe(iniciarSesionCon("connombre@pendiente.local"), "admin");

        assertThat(decodificar(tokens.get("id_token")).get("name")).isEqualTo("Ada Lovelace");
    }

    @Test
    void el_canje_exige_el_verifier_correcto() {
        var cookie = iniciarSesionCon("usuario1@pendiente.local");
        var code = extraerCodigo(pedirAutorizacion(cookie, "admin", retoDe(generarVerifier())));

        assertThat(canjearEsperandoError(code, generarVerifier(), "admin"))
                .containsEntry("error", "invalid_grant");
    }

    /**
     * La propiedad central del rediseño: el token que emite auth para una
     * aplicación no sirve en otra, aunque quien lo lleva tenga cuenta en las
     * dos. usuario2 tiene admin@fgf y analyst@admin (ver V2__datos_iniciales.sql),
     * así que el token de fgf está firmado por el mismo emisor y con la misma
     * clave que uno de admin: lo único que lo distingue es el 'aud'.
     *
     * Por eso el decodificador se construye COMO LO HARÍA UN CONSUMIDOR REAL,
     * con el validador de audiencia que instala
     * spring.security.oauth2.resourceserver.jwt.audiences. Sin él, el token
     * de fgf se verifica sin problema -firma válida, emisor correcto, en
     * vigor- y esta prueba pasaría por el motivo equivocado, que es peor que
     * no tenerla.
     */
    @Test
    void un_token_de_una_app_no_vale_en_otra() {
        var token = tokenPara("usuario2@pendiente.local", "fgf");

        var decoderDeAdmin = decoderQueExige("admin");

        assertThatThrownBy(() -> decoderDeAdmin.decode(token))
                .isInstanceOf(JwtValidationException.class);
        // El control positivo, sin el cual un predicado invertido dejaría esta
        // prueba en verde: el mismo decodificador SÍ acepta un token de admin.
        // Mismo usuario, que tiene rol en las dos apps, para que lo único que
        // cambie entre los dos tokens sea la audiencia.
        assertThatNoException().isThrownBy(
                () -> decoderDeAdmin.decode(tokenPara("usuario2@pendiente.local", "admin")));
    }

    @Test
    void el_logout_mata_la_sesion_sso_y_obliga_a_volver_a_autenticarse() {
        var cookie = iniciarSesionCon("usuario1@pendiente.local");
        // Con sesión viva, /authorize devuelve código sin preguntar nada.
        assertThat(pedirAutorizacion(cookie, "admin").getHeaders().getLocation().toString())
                .contains("code=");

        var salida = cerrarSesion(cookie, "admin");

        assertThat(salida.getHeaders().getLocation().toString())
                .startsWith("https://admin.mobile-americas.com/");
        // Y ahora la misma cookie ya no sirve: /authorize manda a Google.
        assertThat(pedirAutorizacion(cookie, "admin").getHeaders().getLocation().toString())
                .doesNotContain("code=")
                .contains("/oauth2/authorization/google");
    }

    /**
     * La otra mitad del logout, y pesa tanto como la primera: una lista de
     * redirecciones de salida sin validar es un redirect abierto, servido
     * desde la pantalla que el usuario acaba de reconocer como fiable.
     *
     * Y no basta por sí sola: si el mapeo de post_logout_redirect_uris se
     * rompiera y la lista del cliente quedara VACÍA, un dominio ajeno también
     * se rechazaría y esta prueba seguiría verde. Lo que cierra ese hueco es
     * la prueba de arriba, que exige que la redirección registrada SÍ funcione.
     */
    @Test
    void el_logout_no_acepta_una_redireccion_no_registrada() {
        var cookie = iniciarSesionCon("usuario1@pendiente.local");

        // post_logout_redirect_uri fuera de auth_app: no debe redirigir ahí.
        var salida = cerrarSesionHacia(cookie, "admin", "https://evil.example/");

        // El código, primero: sin esta línea el satisfiesAnyOf de abajo pasaría
        // también con un 500 -que no tiene Location y por tanto cumple la
        // primera rama-, es decir con el endpoint reventando en vez de
        // rechazando. El rechazo correcto es el error de OAuth.
        assertThat(salida.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(salida.getHeaders().getLocation())
                .satisfiesAnyOf(
                        loc -> assertThat(loc).isNull(),
                        loc -> assertThat(loc.toString()).doesNotContain("evil.example"));
    }

    /**
     * El rol es admin@admin (el comodín '*:*'): sin un rol real en la app, el
     * validador de /authorize rechazaría el login antes de emitir nada y la
     * prueba fallaría por un motivo que no tiene que ver con el nombre.
     */
    private void insertarUsuarioConNombreYRolEnAdmin(String email, String nombre) {
        var id = UUID.randomUUID().toString();
        jdbc.sql("""
                        INSERT INTO auth_user (id, email, full_name, active, created_at, updated_at)
                        VALUES (:id, :email, :nombre, TRUE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                        """)
                .param("id", id)
                .param("email", email)
                .param("nombre", nombre)
                .update();
        jdbc.sql("""
                        INSERT INTO auth_user_role (user_id, role_id)
                        VALUES (:userId, 'c0000000-0000-4000-8000-000000000001')
                        """)
                .param("userId", id)
                .update();
    }

    // --- Logout ----------------------------------------------------------

    /**
     * Cierra la sesión SSO por el end_session_endpoint, hacia la redirección
     * que auth_app tiene registrada para esa app.
     */
    protected ResponseEntity<String> cerrarSesion(String cookie, String clientId) {
        return cerrarSesionHacia(cookie, clientId, postLogoutRegistradaDe(clientId));
    }

    /**
     * Igual, hacia donde diga quien llama: es lo que permite comprobar que una
     * redirección NO registrada no se sirve.
     *
     * El id_token_hint no es adorno: sin él el endpoint no sabe qué cliente
     * cierra sesión y no tiene contra qué lista validar la redirección. Se
     * obtiene recorriendo el flujo con la misma cookie, que es exactamente lo
     * que ha hecho la SPA antes de ofrecer el botón de salir.
     */
    protected ResponseEntity<String> cerrarSesionHacia(String cookie, String clientId, String destino) {
        var idToken = tokensDe(cookie, clientId).get("id_token");
        var url = (String) descubrimiento().get("end_session_endpoint")
                + "?id_token_hint=" + codificar(idToken)
                + "&client_id=" + codificar(clientId)
                + "&post_logout_redirect_uri=" + codificar(destino);
        return comoResponseEntity(get(url, cookie));
    }

    /**
     * La redirección de salida que auth_app tiene registrada para la app, leída
     * del mismo registro contra el que valida el framework.
     *
     * Falla con un mensaje propio si no hay ninguna: una lista vacía rechaza
     * cualquier destino, también uno legítimo, y sin este aviso el síntoma
     * sería un 400 de OAuth que no dice nada de la columna que lo causó.
     */
    private String postLogoutRegistradaDe(String clientId) {
        var registradas = clientes.findByClientId(clientId).getPostLogoutRedirectUris();
        if (registradas.isEmpty()) {
            throw new IllegalStateException("el cliente '" + clientId + "' no tiene ninguna "
                    + "post_logout_redirect_uri registrada en auth_app: nadie podría salir a su sitio");
        }
        return registradas.iterator().next();
    }

}
