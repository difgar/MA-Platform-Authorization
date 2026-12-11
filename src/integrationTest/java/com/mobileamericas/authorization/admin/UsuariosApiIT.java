package com.mobileamericas.authorization.admin;

import com.mobileamericas.authorization.oauth.BaseOauthIT;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import tools.jackson.core.type.TypeReference;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * La API /v1/admin de gestión de usuarios, por HTTP de verdad y con tokens
 * emitidos de verdad: la cadena de seguridad propia (aud=admin, permisos del
 * claim 'permissions'), el rol admin·admin comprobado en la base en cada
 * petición, y el contrato JSON que consume la UI.
 *
 * Usuarios de V2: usuario1 = admin·admin + user·fgf; usuario2 = analyst·admin
 * (*:leer, así que tiene usuarios:leer) + admin·fgf.
 *
 * Las pruebas comparten base: las que la modifican crean sus propios usuarios
 * o dejan los de V2 como estaban.
 */
public abstract class UsuariosApiIT extends BaseOauthIT {

    private static final String USUARIO1 = "usuario1@pendiente.local";
    private static final String USUARIO2 = "usuario2@pendiente.local";
    private static final String ID_USUARIO1 = "d0000000-0000-4000-8000-000000000001";
    private static final String ID_USUARIO2 = "d0000000-0000-4000-8000-000000000002";
    private static final String ROL_ADMIN_ADMIN = "c0000000-0000-4000-8000-000000000001";
    private static final String ROL_USER_FGF = "c0000000-0000-4000-8000-000000000005";

    // --- Cadena de seguridad --------------------------------------------

    @Test
    void sin_token_401() {
        assertThat(api("GET", "/usuarios", null, null, null).statusCode()).isEqualTo(401);
    }

    @Test
    void token_firmado_por_otra_clave_401() throws Exception {
        var legitimo = tokenPara(USUARIO1, "admin");
        assertThat(api("GET", "/usuarios", legitimo, null, null).statusCode())
                .as("control: el token legítimo sí entra").isEqualTo(200);

        // Mismos claims y mismo kid; solo cambia la clave que firma.
        var original = SignedJWT.parse(legitimo);
        var otraClave = new RSAKeyGenerator(2048).keyID(original.getHeader().getKeyID()).generate();
        var falso = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(otraClave.getKeyID()).build(), original.getJWTClaimsSet());
        falso.sign(new RSASSASigner(otraClave));

        assertThat(api("GET", "/usuarios", falso.serialize(), null, null).statusCode()).isEqualTo(401);
    }

    @Test
    void token_de_otra_app_con_usuarios_editar_no_entra() {
        var deFgf = tokenPara(USUARIO2, "fgf");
        assertThat(decodificar(deFgf).get("permissions"))
                .as("control: el token de fgf trae usuarios:editar")
                .asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
                .contains("usuarios:editar");

        var respuesta = api("PUT", "/usuarios/" + ID_USUARIO2 + "/roles", deFgf,
                "{\"rolIds\":[\"" + ROL_ADMIN_ADMIN + "\"]}", "application/json");

        // El contrato admite 401 o 403, nunca 2xx. Se exige 401 porque un 403 lo daría
        // también la comprobación del rol admin en la base (usuario2 no es admin·admin)
        // y taparía que falte la validación de 'aud': el 401 sale del decoder.
        assertThat(respuesta.statusCode()).isEqualTo(401);
        assertThat(rolesEnBase(ID_USUARIO2)).doesNotContain(ROL_ADMIN_ADMIN);
    }

    @Test
    void con_permiso_pero_sin_rol_admin_403() {
        var token = tokenPara(USUARIO2, "admin");
        assertThat(decodificar(token).get("permissions"))
                .as("control: analyst·admin trae usuarios:leer por el comodín")
                .asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
                .contains("usuarios:leer");

        assertThat(api("GET", "/usuarios", token, null, null).statusCode()).isEqualTo(403);
    }

    /**
     * Solo cubre @PreAuthorize: admin_user no trae usuarios:* en el token, y la base
     * no interviene. La regla del rol admin·admin en la base va en las pruebas de abajo.
     */
    @Test
    void admin_user_sin_permisos_en_el_token_403() {
        var email = "solo-admin-user-" + UUID.randomUUID() + "@x.com";
        var id = insertarUsuario(email);
        asignarRol(id, rolId("admin", "admin_user"));

        assertThat(api("GET", "/usuarios", tokenPara(email, "admin"), null, null).statusCode())
                .isEqualTo(403);
    }

    @Test
    void permiso_del_token_se_exige_aunque_la_base_diga_admin() {
        var email = "luego-admin-" + UUID.randomUUID() + "@x.com";
        var id = insertarUsuario(email);
        asignarRol(id, rolId("admin", "admin_user"));
        var token = tokenPara(email, "admin");
        assertThat(decodificar(token).get("permissions"))
                .as("control: el token no trae usuarios:leer")
                .asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
                .doesNotContain("usuarios:leer");

        // Ahora la base lo hace admin·admin, pero el token viejo sigue sin el permiso.
        asignarRol(id, ROL_ADMIN_ADMIN);
        try {
            assertThat(api("GET", "/usuarios", token, null, null).statusCode()).isEqualTo(403);
            assertThat(api("GET", "/usuarios", tokenPara(email, "admin"), null, null).statusCode())
                    .as("control: con un token nuevo (con permisos) sí entra").isEqualTo(200);
        } finally {
            quitarRol(id, ROL_ADMIN_ADMIN);
        }
    }

    @Test
    void admin_desactivado_en_la_base_con_token_vigente_403() {
        var email = "admin-a-desactivar-" + UUID.randomUUID() + "@x.com";
        var id = insertarUsuario(email);
        asignarRol(id, ROL_ADMIN_ADMIN);
        var token = tokenPara(email, "admin");
        assertThat(api("GET", "/usuarios", token, null, null).statusCode()).as("control").isEqualTo(200);

        jdbc.sql("UPDATE auth_user SET active = FALSE WHERE id = :id").param("id", id).update();
        try {
            assertThat(api("GET", "/usuarios", token, null, null).statusCode()).isEqualTo(403);
        } finally {
            jdbc.sql("UPDATE auth_user SET active = TRUE WHERE id = :id").param("id", id).update();
        }
    }

    @Test
    void las_cadenas_existentes_no_cambian() throws Exception {
        // Un navegador sin sesión: la cadena de cierre lo mandaría a Google (302).
        var peticion = HttpRequest.newBuilder(URI.create(urlBase() + "/v1/admin/usuarios"))
                .header("Accept", "text/html").GET().build();
        var respuesta = CLIENTE.send(peticion, HttpResponse.BodyHandlers.ofString());

        assertThat(respuesta.statusCode()).isEqualTo(401);
        assertThat(respuesta.headers().firstValue("Location")).isEmpty();
        assertThat(respuesta.headers().firstValue("WWW-Authenticate")).hasValueSatisfying(
                v -> assertThat(v).startsWith("Bearer"));
        assertThat(respuesta.headers().allValues("set-cookie")).as("sin sesión").isEmpty();
    }

    // --- Lectura ---------------------------------------------------------

    @Test
    void admin_lista_200() {
        var respuesta = api("GET", "/usuarios", tokenPara(USUARIO1, "admin"), null, null);

        assertThat(respuesta.statusCode()).isEqualTo(200);
        var usuarios = JSON.readValue(respuesta.body(), new TypeReference<List<Map<String, Object>>>() {});
        var u1 = usuarios.stream().filter(u -> USUARIO1.equals(u.get("email"))).findFirst().orElseThrow();
        var u2 = usuarios.stream().filter(u -> USUARIO2.equals(u.get("email"))).findFirst().orElseThrow();
        assertThat(u1).containsKeys("id", "nombre", "activo", "creado", "actualizado", "ultimoLogin", "roles")
                .containsEntry("id", ID_USUARIO1).containsEntry("activo", true);
        assertThat(rolesDe(u1)).contains(Map.of("app", "admin", "rol", "admin"), Map.of("app", "fgf", "rol", "user"));
        assertThat(rolesDe(u2)).contains(Map.of("app", "admin", "rol", "analyst"), Map.of("app", "fgf", "rol", "admin"));
    }

    @Test
    void roles_200() {
        var respuesta = api("GET", "/roles", tokenPara(USUARIO1, "admin"), null, null);

        assertThat(respuesta.statusCode()).isEqualTo(200);
        var roles = JSON.readValue(respuesta.body(), new TypeReference<List<Map<String, Object>>>() {});
        assertThat(roles).anySatisfy(r -> assertThat(r)
                .containsEntry("rolId", ROL_ADMIN_ADMIN).containsEntry("app", "admin")
                .containsEntry("rol", "admin").containsKey("descripcion"));
    }

    @Test
    void admin_degradado_en_la_base_pierde_acceso_con_el_token_vigente() {
        var token = tokenPara(USUARIO1, "admin");
        assertThat(api("GET", "/usuarios", token, null, null).statusCode()).as("control").isEqualTo(200);

        asignarRol(ID_USUARIO2, ROL_ADMIN_ADMIN);
        quitarRol(ID_USUARIO1, ROL_ADMIN_ADMIN);
        try {
            assertThat(api("GET", "/usuarios", token, null, null).statusCode()).isEqualTo(403);
        } finally {
            asignarRol(ID_USUARIO1, ROL_ADMIN_ADMIN);
            quitarRol(ID_USUARIO2, ROL_ADMIN_ADMIN);
        }
    }

    // --- Escritura -------------------------------------------------------

    @Test
    void alta_normaliza_y_rechaza_duplicado() {
        var token = tokenPara(USUARIO1, "admin");

        var alta = api("POST", "/usuarios", token, "{\"email\":\" Nuevo@X.com \",\"nombre\":\"Nuevo\"}",
                "application/json");
        assertThat(alta.statusCode()).isEqualTo(201);
        var ficha = leer(alta);
        assertThat(ficha).containsEntry("email", "nuevo@x.com").containsEntry("nombre", "Nuevo")
                .containsEntry("activo", true);
        assertThat(alta.headers().firstValue("Location"))
                .hasValueSatisfying(l -> assertThat(l).endsWith("/v1/admin/usuarios/" + ficha.get("id")));

        var repetida = api("POST", "/usuarios", token, "{\"email\":\"NUEVO@x.com\",\"nombre\":\"Otro\"}",
                "application/json");
        assertThat(repetida.statusCode()).isEqualTo(409);
        assertThat(repetida.headers().firstValue("Content-Type")).hasValueSatisfying(
                c -> assertThat(c).startsWith("application/problem+json"));
        assertThat(leer(repetida)).containsEntry("codigo", "EMAIL_YA_EXISTE").containsEntry("status", 409)
                .containsKeys("title", "detail");
    }

    @Test
    void alta_con_email_no_valido_422() {
        var respuesta = api("POST", "/usuarios", tokenPara(USUARIO1, "admin"),
                "{\"email\":\"sin-arroba\",\"nombre\":\"X\"}", "application/json");

        assertThat(respuesta.statusCode()).isEqualTo(422);
        var problema = leer(respuesta);
        assertThat(problema).containsEntry("codigo", "EMAIL_NO_VALIDO");
        assertThat(erroresDe(problema)).anySatisfy(e -> assertThat(e)
                .containsEntry("pointer", "/email").containsEntry("code", "EMAIL_NO_VALIDO").containsKey("message"));
    }

    @Test
    void patch_con_merge_patch_json_desactiva() {
        var token = tokenPara(USUARIO1, "admin");
        var id = crearUsuario(token, "desactivable-" + UUID.randomUUID() + "@x.com");

        var respuesta = api("PATCH", "/usuarios/" + id, token, "{\"activo\":false}", "application/merge-patch+json");

        assertThat(respuesta.statusCode()).isEqualTo(200);
        assertThat(leer(respuesta)).containsEntry("id", id).containsEntry("activo", false);
    }

    @Test
    void patch_con_application_json_tambien_vale() {
        var token = tokenPara(USUARIO1, "admin");
        var id = crearUsuario(token, "renombrable-" + UUID.randomUUID() + "@x.com");

        var respuesta = api("PATCH", "/usuarios/" + id, token, "{\"nombre\":\"Otro nombre\"}", "application/json");

        assertThat(respuesta.statusCode()).isEqualTo(200);
        assertThat(leer(respuesta)).containsEntry("nombre", "Otro nombre").containsEntry("activo", true);
    }

    @Test
    void patch_de_usuario_inexistente_404() {
        var respuesta = api("PATCH", "/usuarios/" + UUID.randomUUID(), tokenPara(USUARIO1, "admin"),
                "{\"activo\":false}", "application/merge-patch+json");

        assertThat(respuesta.statusCode()).isEqualTo(404);
        assertThat(leer(respuesta)).containsEntry("codigo", "USUARIO_NO_ENCONTRADO");
    }

    @Test
    void asignar_roles_200() {
        var token = tokenPara(USUARIO1, "admin");
        var id = crearUsuario(token, "con-roles-" + UUID.randomUUID() + "@x.com");

        var respuesta = api("PUT", "/usuarios/" + id + "/roles", token,
                "{\"rolIds\":[\"" + ROL_USER_FGF + "\"]}", "application/json");

        assertThat(respuesta.statusCode()).isEqualTo(200);
        assertThat(rolesDe(leer(respuesta))).containsExactly(Map.of("app", "fgf", "rol", "user"));
    }

    @Test
    void no_puede_quitarse_su_rol_admin_409() {
        var respuesta = api("PUT", "/usuarios/" + ID_USUARIO1 + "/roles", tokenPara(USUARIO1, "admin"),
                "{\"rolIds\":[\"" + ROL_USER_FGF + "\"]}", "application/json");

        assertThat(respuesta.statusCode()).isEqualTo(409);
        assertThat(leer(respuesta)).containsEntry("codigo", "NO_PUEDE_QUITARSE_ADMIN");
        assertThat(rolesEnBase(ID_USUARIO1)).contains(ROL_ADMIN_ADMIN);
    }

    @Test
    void rol_inexistente_422() {
        var respuesta = api("PUT", "/usuarios/" + ID_USUARIO2 + "/roles", tokenPara(USUARIO1, "admin"),
                "{\"rolIds\":[\"" + UUID.randomUUID() + "\"]}", "application/json");

        assertThat(respuesta.statusCode()).isEqualTo(422);
        var problema = leer(respuesta);
        assertThat(problema).containsEntry("codigo", "ROL_NO_ASIGNABLE");
        assertThat(erroresDe(problema)).anySatisfy(e -> assertThat(e).containsEntry("pointer", "/rolIds"));
    }

    @Test
    void rol_ids_ausente_422() {
        var respuesta = api("PUT", "/usuarios/" + ID_USUARIO2 + "/roles", tokenPara(USUARIO1, "admin"),
                "{}", "application/json");

        assertThat(respuesta.statusCode()).isEqualTo(422);
        assertThat(erroresDe(leer(respuesta))).anySatisfy(e -> assertThat(e).containsEntry("pointer", "/rolIds"));
        assertThat(rolesEnBase(ID_USUARIO2)).isNotEmpty();
    }

    // --- Auxiliares ------------------------------------------------------

    private HttpResponse<String> api(String metodo, String ruta, String token, String cuerpo, String tipo) {
        var peticion = HttpRequest.newBuilder(URI.create(urlBase() + "/v1/admin" + ruta))
                .header("Accept", "application/json, application/problem+json")
                .method(metodo, cuerpo == null
                        ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(cuerpo, UTF_8));
        if (token != null) {
            peticion.header("Authorization", "Bearer " + token);
        }
        if (tipo != null) {
            peticion.header("Content-Type", tipo);
        }
        try {
            return CLIENTE.send(peticion.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private String crearUsuario(String token, String email) {
        var alta = api("POST", "/usuarios", token, "{\"email\":\"" + email + "\",\"nombre\":\"X\"}", "application/json");
        assertThat(alta.statusCode()).as(alta.body()).isEqualTo(201);
        return (String) leer(alta).get("id");
    }

    private static Map<String, Object> leer(HttpResponse<String> respuesta) {
        return JSON.readValue(respuesta.body(), new TypeReference<Map<String, Object>>() {});
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> erroresDe(Map<String, Object> problema) {
        return (List<Map<String, Object>>) problema.get("errors");
    }

    /** Los roles de una ficha como {app, rol}, sin el rolId. */
    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rolesDe(Map<String, Object> ficha) {
        return ((List<Map<String, Object>>) ficha.get("roles")).stream()
                .map(r -> Map.of("app", r.get("app"), "rol", r.get("rol")))
                .toList();
    }

    private String insertarUsuario(String email) {
        var id = UUID.randomUUID().toString();
        jdbc.sql("""
                        INSERT INTO auth_user (id, email, full_name, active, created_at, updated_at)
                        VALUES (:id, :email, NULL, TRUE, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                        """)
                .param("id", id).param("email", email).update();
        return id;
    }

    private String rolId(String app, String rol) {
        return jdbc.sql("""
                        SELECT r.id FROM auth_role r JOIN auth_app a ON a.id = r.app_id
                         WHERE a.name = :app AND r.name = :rol
                        """)
                .param("app", app).param("rol", rol).query(String.class).single();
    }

    private void asignarRol(String usuarioId, String rolId) {
        jdbc.sql("INSERT INTO auth_user_role (user_id, role_id) VALUES (:u, :r)")
                .param("u", usuarioId).param("r", rolId).update();
    }

    private void quitarRol(String usuarioId, String rolId) {
        jdbc.sql("DELETE FROM auth_user_role WHERE user_id = :u AND role_id = :r")
                .param("u", usuarioId).param("r", rolId).update();
    }

    private List<String> rolesEnBase(String usuarioId) {
        return jdbc.sql("SELECT role_id FROM auth_user_role WHERE user_id = :u")
                .param("u", usuarioId).query(String.class).list();
    }
}
