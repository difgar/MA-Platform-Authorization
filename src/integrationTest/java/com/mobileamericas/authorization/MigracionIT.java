package com.mobileamericas.authorization;

import com.mobileamericas.authorization.domain.Permission;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

import javax.sql.DataSource;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;

/**
 * Pruebas de migración. Cada motor la extiende con su contenedor y su propio
 * {@code @SpringBootTest} (ver las clases concretas).
 *
 * La misma suite se ejecuta contra MySQL y contra PostgreSQL: es lo que convierte
 * "agnóstico del motor" en un hecho que verifica el build y no en una promesa.
 */
public abstract class MigracionIT extends BaseIT {

    private long contar(String tabla) {
        return jdbc.sql("SELECT count(*) FROM " + tabla).query(Long.class).single();
    }

    @Test
    void las_migraciones_crean_las_tablas_esperadas() {
        // count(*) sobre una tabla concreta es tautológico para esta pregunta:
        // si la tabla no existiera la consulta ni siquiera compilaría, así que
        // no distingue "está de más" de "falta". information_schema.tables sí
        // lo hace, y funciona igual en los dos motores excluyendo sus catálogos
        // de sistema: pg_catalog e information_schema son los de PostgreSQL;
        // sys, mysql y performance_schema son los de MySQL.
        // containsExactlyInAnyOrder (no contains): una tabla de más -por
        // ejemplo, oauth2_authorization_consent creada por error- debe hacer
        // fallar esta prueba tanto como una de menos.
        var tablas = jdbc.sql("""
                        SELECT table_name FROM information_schema.tables
                         WHERE table_schema NOT IN ('pg_catalog','information_schema','sys','mysql','performance_schema')
                        """)
                .query(String.class).list().stream().map(String::toLowerCase).toList();

        assertThat(tablas).containsExactlyInAnyOrder(
                "auth_app", "auth_permission", "auth_role", "auth_user",
                "auth_user_role", "auth_role_permission", "auth_audit",
                "oauth2_authorization", "spring_session", "spring_session_attributes",
                "flyway_schema_history");
    }

    @Test
    void auth_app_lleva_la_configuracion_de_cliente_oauth() {
        var cols = jdbc.sql("""
                        SELECT column_name FROM information_schema.columns
                         WHERE lower(table_name) = 'auth_app'
                        """).query(String.class).list().stream().map(String::toLowerCase).toList();

        assertThat(cols).contains("redirect_uris", "post_logout_redirect_uris", "access_ttl_seconds");
        assertThat(cols).doesNotContain("google_client_id");
    }

    private record ConfiguracionCliente(
            String redirectUris, String postLogoutRedirectUris, long accessTtlSeconds) {}

    private ConfiguracionCliente configuracionCliente(String appName) {
        return jdbc.sql("""
                        SELECT redirect_uris, post_logout_redirect_uris, access_ttl_seconds
                          FROM auth_app WHERE name = :nombre
                        """)
                .param("nombre", appName)
                .query((rs, n) -> new ConfiguracionCliente(
                        rs.getString("redirect_uris"),
                        rs.getString("post_logout_redirect_uris"),
                        rs.getLong("access_ttl_seconds")))
                .single();
    }

    @Test
    void auth_app_lleva_los_valores_sembrados_de_cada_cliente() {
        // Una errata en una URL o en el TTL sembrados aquí no rompe nada en esta
        // tarea: aparecería tres tareas más tarde como un redirect_uri_mismatch
        // desconcertante en la 4, o un token que vive de más o de menos en la 8.
        // Esta prueba la ata a su causa.
        var admin = configuracionCliente("admin");
        assertThat(admin.redirectUris()).isEqualTo("https://admin.mobile-americas.com/callback");
        assertThat(admin.postLogoutRedirectUris()).isEqualTo("https://admin.mobile-americas.com/");
        assertThat(admin.accessTtlSeconds()).isEqualTo(7200L);

        var fgf = configuracionCliente("fgf");
        assertThat(fgf.redirectUris()).isEqualTo("https://fgf.mobile-americas.com/callback");
        assertThat(fgf.postLogoutRedirectUris()).isEqualTo("https://fgf.mobile-americas.com/");
        assertThat(fgf.accessTtlSeconds()).isEqualTo(7200L);
    }

    @Test
    void oauth2_authorization_tiene_las_treintaitres_columnas_del_authorization_server() {
        // Sin esto, la prueba de arriba en las_migraciones_crean_las_tablas_esperadas
        // pasa con la tabla creada a medias: existir no es lo mismo que tener el
        // esquema completo que JdbcOAuth2AuthorizationService espera.
        //
        // OJO: ese servicio NO está declarado hoy como bean, así que esta tabla
        // está creada y vacía y nadie la escribe (el almacén en uso es el de
        // memoria). Esta prueba afirma que el porte del esquema es correcto,
        // no que se esté usando. Ver README, sección «Réplicas».
        var columnas = jdbc.sql("""
                        SELECT count(*) FROM information_schema.columns
                         WHERE lower(table_name) = 'oauth2_authorization'
                        """).query(Long.class).single();

        assertThat(columnas).isEqualTo(33L);
    }

    @Test
    void reproduce_el_volcado_de_produccion() {
        // auth_app pasa de 2 a 3 con V5__alta_trafficflow.sql y auth_role de 5 a
        // 6 con V6__rol_admin_trafficflow.sql, y a 8 con V9__roles_de_trafficflow.sql
        // (trafficflow_user y trafficflow_viewer), y a 9 con V10__rol_admin_user_en_admin.sql
        // (usuario@admin, la puerta al menú de aplicaciones), a 10 con
        // V11__configuracion_en_admin.sql (configurador) y a 11 con V12__soporte_en_admin.sql
        // (soporte), y auth_app a 4 y auth_role a 13 con V13__alta_portales.sql (la app
        // portales con portales_contenidos y portales_configuracion). auth_user y auth_user_role NO
        // cambian: ninguna migración da de alta personas ni les asigna roles,
        // porque los correos reales no entran en git (ver el final de V6).
        assertThat(contar("auth_app")).isEqualTo(4L);
        assertThat(contar("auth_user")).isEqualTo(2L);
        assertThat(contar("auth_role")).isEqualTo(13L);
        assertThat(contar("auth_user_role")).isEqualTo(4L);
    }

    @Test
    void support_conserva_exactamente_sus_privilegios() {
        // view, read, update -> *:leer y *:editar. Ni crear ni borrar.
        var permisos = jdbc.sql("""
                        SELECT p.resource, p.verb FROM auth_permission p
                          JOIN auth_role_permission rp ON rp.permission_id = p.id
                          JOIN auth_role r ON r.id = rp.role_id
                          JOIN auth_app a ON a.id = r.app_id
                         WHERE r.name = 'support' AND a.name = 'admin'
                        """)
                .query((rs, n) -> rs.getString("resource") + ":" + rs.getString("verb"))
                .list();

        assertThat(permisos).containsExactlyInAnyOrder("*:leer", "*:editar");
    }

    @Test
    void el_rol_admin_user_del_admin_solo_deja_ver_el_menu_de_aplicaciones() {
        // V10 (2026-10-05): quien sólo usa TrafficFlow (finanzas@) entraba por el admin
        // -el menú desde el que se salta a cada aplicación- y era rechazado por sin_rol,
        // porque no tenía NINGÚN rol en admin. Este rol es la puerta mínima: apps:leer y
        // nada más. Ni usuarios ni roles, ni crear ni editar apps.
        assertThat(permisosDelRolEn("admin", "admin_user")).containsExactly("apps:leer");
    }

    @Test
    void el_rol_admin_user_del_admin_explica_para_que_es() {
        // La descripción es lo que ve quien asigna roles desde el propio admin: sin ella,
        // 'admin_user' parece un rol genérico del admin y no la puerta al menú.
        var descripcion = jdbc.sql("""
                        SELECT r.description FROM auth_role r JOIN auth_app a ON a.id = r.app_id
                         WHERE a.name = 'admin' AND r.name = 'admin_user'
                        """).query(String.class).single();

        assertThat(descripcion).contains("menu").contains("apps:leer");
    }

    @Test
    void el_admin_del_admin_sigue_con_el_comodin() {
        // Producción lo tiene creado a mano; V2 lo trae en una base nueva. V10 lo asegura
        // por nombre sin duplicarlo: exactamente uno, con '*:*'.
        assertThat(permisosDelRolEn("admin", "admin")).containsExactly("*:*");
    }

    @Test
    void v10_es_idempotente_y_reaplicarla_no_cambia_nada() {
        // Producción se rehizo a mano con ids aleatorios y YA puede traer parte de lo que V10
        // crea: cada sentencia tiene que no hacer nada si lo suyo ya está. Reaplicar el mismo
        // fichero sobre una base que ya lo tiene es la forma de comprobarlo sin una copia de
        // producción.
        var rolesAntes = contar("auth_role");
        var permisosAntes = contar("auth_permission");
        var concesionesAntes = contar("auth_role_permission");

        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V10__rol_admin_user_en_admin.sql"))
                .execute(fuente);

        assertThat(contar("auth_role")).isEqualTo(rolesAntes);
        assertThat(contar("auth_permission")).isEqualTo(permisosAntes);
        assertThat(contar("auth_role_permission")).isEqualTo(concesionesAntes);
        assertThat(permisosDelRolEn("admin", "admin_user")).containsExactly("apps:leer");
        assertThat(permisosDelRolEn("admin", "admin")).containsExactly("*:*");
    }

    private static final List<String> PERMISOS_DE_CONFIGURACION = List.of(
            "servicios:leer", "servicios:crear", "servicios:editar",
            "configuraciones:leer", "configuraciones:crear", "configuraciones:editar",
            "callbacks:leer", "callbacks:crear", "callbacks:editar",
            "mapeos:leer", "mapeos:crear", "mapeos:editar",
            "mensajeria:leer", "mensajeria:crear", "mensajeria:editar",
            "anuncios:leer", "anuncios:crear", "anuncios:editar",
            "catalogos:leer",
            "bigquery:editar");

    @Test
    void el_configurador_toca_la_configuracion_y_nada_mas() {
        // V11 (2026-10-29): el rol del admin de configuracion. Ni apps, ni usuarios, ni roles,
        // y ningun 'borrar': en la configuracion no se borra, se inhabilita.
        assertThat(permisosDelRolEn("admin", "configurador"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_CONFIGURACION);
    }

    @Test
    void el_catalogo_del_admin_declara_los_recursos_de_configuracion() {
        // Sin estas filas, el '*:*' del admin no se expande a ellos y el admin no veria el
        // modulo (ver AccessGrantTest). Ojo: en una base nueva, V2 crea 'support' (*:leer,
        // *:editar) y 'analyst' (*:leer), que por la misma expansion verian la configuracion.
        // En produccion esos dos roles no existen (comprobado el 2026-10-29).
        var catalogo = jdbc.sql("""
                        SELECT p.resource, p.verb FROM auth_permission p JOIN auth_app a ON a.id = p.app_id
                         WHERE a.name = 'admin'
                        """).query((rs, n) -> rs.getString("resource") + ":" + rs.getString("verb")).list();

        assertThat(catalogo).containsAll(PERMISOS_DE_CONFIGURACION);
        assertThat(catalogo).noneMatch(p -> PERMISOS_DE_CONFIGURACION.stream()
                .map(q -> q.substring(0, q.indexOf(':')))
                .anyMatch(r -> p.equals(r + ":borrar")));
    }

    @Test
    void v11_es_idempotente_y_reaplicarla_no_cambia_nada() {
        var rolesAntes = contar("auth_role");
        var permisosAntes = contar("auth_permission");
        var concesionesAntes = contar("auth_role_permission");

        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V11__configuracion_en_admin.sql"))
                .execute(fuente);

        assertThat(contar("auth_role")).isEqualTo(rolesAntes);
        assertThat(contar("auth_permission")).isEqualTo(permisosAntes);
        assertThat(contar("auth_role_permission")).isEqualTo(concesionesAntes);
        assertThat(permisosDelRolEn("admin", "configurador"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_CONFIGURACION);
    }

    private static final List<String> PERMISOS_DE_SOPORTE = List.of(
            "soporte:leer", "cancelaciones:crear", "blacklist:editar");

    @Test
    void el_rol_soporte_consulta_cancela_y_toca_la_blacklist_y_nada_mas() {
        // V12 (2026-10-30): el rol del modulo Soporte del admin (MA-Platform-Support-API).
        assertThat(permisosDelRolEn("admin", "soporte"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_SOPORTE);
    }

    @Test
    void el_catalogo_del_admin_declara_los_recursos_de_soporte() {
        // Sin estas filas, el '*:*' del admin no se expande a ellos y el admin no veria el
        // modulo. Ojo: en una base nueva, V2 crea 'support' (*:leer, *:editar), que por la misma
        // expansion tendria soporte:leer y blacklist:editar. En produccion no existe.
        var catalogo = jdbc.sql("""
                        SELECT p.resource, p.verb FROM auth_permission p JOIN auth_app a ON a.id = p.app_id
                         WHERE a.name = 'admin'
                        """).query((rs, n) -> rs.getString("resource") + ":" + rs.getString("verb")).list();

        assertThat(catalogo).containsAll(PERMISOS_DE_SOPORTE);
    }

    @Test
    void todas_las_filas_del_catalogo_son_permisos_del_dominio() {
        // DomainMapper construye un Permission por fila al cargar un rol: un verbo fuera de Verb
        // ('cancelar', como decia la spec del modulo Soporte) haria fallar la carga del rol y el
        // login de quien lo tenga. Verb es cerrado a proposito (ver V5 y V12).
        var filas = jdbc.sql("SELECT resource, verb FROM auth_permission")
                .query((rs, n) -> new String[] {rs.getString("resource"), rs.getString("verb")}).list();

        assertThat(filas).isNotEmpty().allSatisfy(f ->
                assertThatNoException().as("permiso %s:%s", f[0], f[1]).isThrownBy(() -> new Permission(f[0], f[1])));
    }

    @Test
    void v12_es_idempotente_y_reaplicarla_no_cambia_nada() {
        var rolesAntes = contar("auth_role");
        var permisosAntes = contar("auth_permission");
        var concesionesAntes = contar("auth_role_permission");

        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V12__soporte_en_admin.sql"))
                .execute(fuente);

        assertThat(contar("auth_role")).isEqualTo(rolesAntes);
        assertThat(contar("auth_permission")).isEqualTo(permisosAntes);
        assertThat(contar("auth_role_permission")).isEqualTo(concesionesAntes);
        assertThat(permisosDelRolEn("admin", "soporte"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_SOPORTE);
    }

    private static final List<String> CATALOGO_DE_PORTALES = List.of(
            "portales:crear", "portales:leer", "portales:editar",
            "contenidos:crear", "contenidos:leer", "contenidos:editar", "contenidos:borrar",
            "categorias:crear", "categorias:leer", "categorias:editar", "categorias:borrar",
            "temas:crear", "temas:leer", "temas:editar", "temas:borrar",
            "destacados:leer", "destacados:editar",
            "planes:crear", "planes:leer", "planes:editar", "planes:borrar",
            "logros:crear", "logros:leer", "logros:editar", "logros:borrar",
            "uso:leer",
            // V15 (2026-11-27): el motor de agentes de IA.
            "agentes:leer", "agentes:editar",
            "conocimiento:crear", "conocimiento:leer", "conocimiento:editar", "conocimiento:borrar");

    private static final List<String> PERMISOS_DE_AGENTES_PARA_CONTENIDOS = List.of(
            "agentes:leer",
            "conocimiento:crear", "conocimiento:leer", "conocimiento:editar", "conocimiento:borrar");

    private static final List<String> PERMISOS_DE_AGENTES_PARA_CONFIGURACION = List.of(
            "agentes:leer", "agentes:editar",
            "conocimiento:crear", "conocimiento:leer", "conocimiento:editar", "conocimiento:borrar");

    private static final List<String> PERMISOS_DE_PORTALES_CONTENIDOS = List.of(
            "portales:leer",
            "contenidos:crear", "contenidos:leer", "contenidos:editar", "contenidos:borrar",
            "destacados:leer", "destacados:editar",
            "categorias:leer", "temas:leer", "planes:leer", "logros:leer", "uso:leer",
            "agentes:leer",
            "conocimiento:crear", "conocimiento:leer", "conocimiento:editar", "conocimiento:borrar");

    private static final List<String> PERMISOS_DE_PORTALES_CONFIGURACION = List.of(
            "portales:crear", "portales:leer", "portales:editar",
            "categorias:crear", "categorias:leer", "categorias:editar", "categorias:borrar",
            "temas:crear", "temas:leer", "temas:editar", "temas:borrar",
            "planes:crear", "planes:leer", "planes:editar", "planes:borrar",
            "logros:crear", "logros:leer", "logros:editar", "logros:borrar",
            "contenidos:leer", "destacados:leer", "uso:leer",
            "agentes:leer", "agentes:editar",
            "conocimiento:crear", "conocimiento:leer", "conocimiento:editar", "conocimiento:borrar");

    @Test
    void portales_es_un_cliente_publico_con_sus_uris() {
        // V13 (2026-11-11): la app del admin de portales de contenido.
        var portales = configuracionCliente("portales");
        var url = jdbc.sql("SELECT url FROM auth_app WHERE name = 'portales'").query(String.class).single();

        assertThat(url).isEqualTo("https://portales.mobile-americas.com");
        assertThat(portales.redirectUris()).isEqualTo(
                "https://portales.mobile-americas.com/callback,http://localhost:5175/callback");
        assertThat(portales.postLogoutRedirectUris()).isEqualTo(
                "https://portales.mobile-americas.com/,http://localhost:5175/");
        assertThat(portales.accessTtlSeconds()).isEqualTo(7200L);
    }

    @Test
    void catalogo_de_portales_exacto() {
        var catalogo = jdbc.sql("""
                        SELECT p.resource, p.verb FROM auth_permission p JOIN auth_app a ON a.id = p.app_id
                         WHERE a.name = 'portales'
                        """).query((rs, n) -> rs.getString("resource") + ":" + rs.getString("verb")).list();

        assertThat(catalogo).hasSize(32).containsExactlyInAnyOrderElementsOf(CATALOGO_DE_PORTALES);
    }

    @Test
    void permisos_de_portales_contenidos() {
        assertThat(permisosDelRolEn("portales", "portales_contenidos"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_PORTALES_CONTENIDOS);
    }

    @Test
    void permisos_de_portales_configuracion() {
        assertThat(permisosDelRolEn("portales", "portales_configuracion"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_PORTALES_CONFIGURACION);
    }

    @Test
    void v15_da_los_permisos_de_agentes_y_conserva_los_anteriores() {
        // Cada rol lleva exactamente los permisos de agentes que le tocan (V15) ademas de los de V13.
        var contenidos = permisosDelRolEn("portales", "portales_contenidos");
        var configuracion = permisosDelRolEn("portales", "portales_configuracion");

        assertThat(contenidos).hasSize(PERMISOS_DE_PORTALES_CONTENIDOS.size())
                .containsAll(PERMISOS_DE_AGENTES_PARA_CONTENIDOS)
                .doesNotContain("agentes:editar");
        assertThat(configuracion).hasSize(PERMISOS_DE_PORTALES_CONFIGURACION.size())
                .containsAll(PERMISOS_DE_AGENTES_PARA_CONFIGURACION);
        // Los de V13 siguen ahi: lo que no es de agentes ni de conocimiento no cambio.
        assertThat(contenidos.stream().filter(p -> !p.startsWith("agentes:") && !p.startsWith("conocimiento:")))
                .hasSize(12).contains("contenidos:borrar", "destacados:editar", "uso:leer");
        assertThat(configuracion.stream().filter(p -> !p.startsWith("agentes:") && !p.startsWith("conocimiento:")))
                .hasSize(22).contains("portales:crear", "logros:borrar", "uso:leer");
    }

    @Test
    void v15_es_idempotente_y_reaplicarla_no_cambia_nada() {
        var permisosAntes = contar("auth_permission");
        var concesionesAntes = contar("auth_role_permission");

        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V15__permisos_agentes.sql"))
                .execute(fuente);

        assertThat(contar("auth_permission")).isEqualTo(permisosAntes);
        assertThat(contar("auth_role_permission")).isEqualTo(concesionesAntes);
        assertThat(permisosDelRolEn("portales", "portales_contenidos"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_PORTALES_CONTENIDOS);
        assertThat(permisosDelRolEn("portales", "portales_configuracion"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_PORTALES_CONFIGURACION);
    }

    @Test
    void v16_asegura_el_catalogo_de_usuarios_aunque_falte() {
        // V16 (2026-12-10): la gestion de usuarios del admin. Se borran las tres filas (y sus
        // concesiones, si las hubiera) para simular una base donde no estan, y V16 las crea.
        var ids = jdbc.sql("""
                        SELECT p.id FROM auth_permission p JOIN auth_app a ON a.id = p.app_id
                         WHERE a.name = 'admin' AND p.resource = 'usuarios'
                           AND p.verb IN ('crear', 'leer', 'editar')
                        """).query(String.class).list();
        assertThat(ids).hasSize(3);
        for (var id : ids) {
            jdbc.sql("DELETE FROM auth_role_permission WHERE permission_id = ?").param(id).update();
            jdbc.sql("DELETE FROM auth_permission WHERE id = ?").param(id).update();
        }
        assertThat(usuariosDelCatalogoDeAdmin()).isEmpty();

        var script = new ResourceDatabasePopulator(new ClassPathResource("db/migration/V16__catalogo_gestion_usuarios.sql"));
        script.execute(fuente);

        assertThat(usuariosDelCatalogoDeAdmin()).containsExactlyInAnyOrder("crear", "leer", "editar");
        var permisosAntes = contar("auth_permission");
        var concesionesAntes = contar("auth_role_permission");

        script.execute(fuente);

        assertThat(contar("auth_permission")).isEqualTo(permisosAntes);
        assertThat(contar("auth_role_permission")).isEqualTo(concesionesAntes);
        assertThat(usuariosDelCatalogoDeAdmin()).containsExactlyInAnyOrder("crear", "leer", "editar");
    }

    private List<String> usuariosDelCatalogoDeAdmin() {
        return jdbc.sql("""
                        SELECT p.verb FROM auth_permission p JOIN auth_app a ON a.id = p.app_id
                         WHERE a.name = 'admin' AND p.resource = 'usuarios'
                           AND p.verb IN ('crear', 'leer', 'editar')
                        """).query(String.class).list();
    }

    @Test
    void v13_es_idempotente_y_reaplicarla_no_cambia_nada() {
        var appsAntes = contar("auth_app");
        var rolesAntes = contar("auth_role");
        var permisosAntes = contar("auth_permission");
        var concesionesAntes = contar("auth_role_permission");

        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V13__alta_portales.sql"))
                .execute(fuente);

        assertThat(contar("auth_app")).isEqualTo(appsAntes);
        assertThat(contar("auth_role")).isEqualTo(rolesAntes);
        assertThat(contar("auth_permission")).isEqualTo(permisosAntes);
        assertThat(contar("auth_role_permission")).isEqualTo(concesionesAntes);
        assertThat(permisosDelRolEn("portales", "portales_contenidos"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_PORTALES_CONTENIDOS);
        assertThat(permisosDelRolEn("portales", "portales_configuracion"))
                .containsExactlyInAnyOrderElementsOf(PERMISOS_DE_PORTALES_CONFIGURACION);
    }

    @Test
    void v14_es_idempotente_y_reaplicarla_no_cambia_nada() {
        var permisosAntes = contar("auth_permission");
        var concesionesAntes = contar("auth_role_permission");

        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V14__permiso_campanas_borrar.sql"))
                .execute(fuente);

        assertThat(contar("auth_permission")).isEqualTo(permisosAntes);
        assertThat(contar("auth_role_permission")).isEqualTo(concesionesAntes);
        assertThat(permisosDelRol("trafficflow_user")).contains("campanas:borrar");
        assertThat(permisosDelRol("trafficflow_viewer")).containsExactly("*:leer");
    }

    @Autowired
    private DataSource fuente;

    private List<String> permisosDelRolEn(String app, String rol) {
        return jdbc.sql("""
                        SELECT p.resource, p.verb FROM auth_permission p
                          JOIN auth_role_permission rp ON rp.permission_id = p.id
                          JOIN auth_role r ON r.id = rp.role_id
                          JOIN auth_app a ON a.id = r.app_id
                         WHERE a.name = :app AND r.name = :rol
                        """).param("app", app).param("rol", rol)
                .query((rs, n) -> rs.getString("resource") + ":" + rs.getString("verb")).list();
    }

    @Test
    void el_rol_trafficflow_admin_lleva_comodin_y_su_advertencia_escrita() {
        // El comodín concede los 25 permisos, reenvios:crear incluido. Es una
        // decisión tomada con la consecuencia delante, no el resultado de no
        // decidir, y por eso la advertencia vive en la columna -editable sin
        // migración- y no sólo en un comentario del SQL.
        var rol = jdbc.sql("""
                        SELECT r.description FROM auth_role r
                          JOIN auth_app a ON a.id = r.app_id
                         WHERE a.name = 'trafficflow' AND r.name = 'trafficflow_admin'
                        """).query(String.class).single();

        assertThat(rol).contains("reenviar").contains("dos veces se paga dos veces");

        var permisos = jdbc.sql("""
                        SELECT p.resource, p.verb FROM auth_permission p
                          JOIN auth_role_permission rp ON rp.permission_id = p.id
                          JOIN auth_role r ON r.id = rp.role_id
                          JOIN auth_app a ON a.id = r.app_id
                         WHERE a.name = 'trafficflow' AND r.name = 'trafficflow_admin'
                        """).query((rs, n) -> rs.getString("resource") + ":" + rs.getString("verb")).list();

        assertThat(permisos).containsExactly("*:*");
    }

    @Test
    void trafficflow_tiene_exactamente_tres_roles_y_el_admin_conserva_su_id() {
        // V9 (difgar, 2026-10-04): admin pasa a trafficflow_admin RENOMBRANDO la fila, no
        // creando otra: los usuarios que ya lo tenian (auth_user_role apunta al id) siguen
        // siendo administradores sin tocarlos.
        var roles = jdbc.sql("""
                        SELECT r.id, r.name FROM auth_role r JOIN auth_app a ON a.id = r.app_id
                         WHERE a.name = 'trafficflow'
                        """).query((rs, n) -> rs.getString("name") + "=" + rs.getString("id")).list();

        assertThat(roles).hasSize(3).contains("trafficflow_admin=c0000000-0000-4000-8000-000000000006");
        assertThat(roles).anyMatch(r -> r.startsWith("trafficflow_user="))
                .anyMatch(r -> r.startsWith("trafficflow_viewer="));
    }

    @Test
    void trafficflow_user_puede_todo_menos_lo_que_envia_postbacks() {
        // Sin comodin, porque el comodin no admite exclusiones (ver V6): la lista es el
        // catalogo MENOS reenvios:crear y barridos:crear, que son las dos acciones que hacen
        // salir un postback hacia la red (y el pago es nuestro). postbacks:leer si va.
        var permisos = permisosDelRol("trafficflow_user");

        assertThat(permisos).doesNotContain("reenvios:crear", "barridos:crear", "*:*")
                .contains("postbacks:leer", "redes:crear", "campanas:editar", "endpoints:editar",
                        "reglas:borrar", "enlaces:borrar", "campanas:borrar")
                .hasSize(25);
    }

    @Test
    void trafficflow_viewer_solo_lee() {
        assertThat(permisosDelRol("trafficflow_viewer")).containsExactly("*:leer");
    }

    private java.util.List<String> permisosDelRol(String rol) {
        return jdbc.sql("""
                        SELECT p.resource, p.verb FROM auth_permission p
                          JOIN auth_role_permission rp ON rp.permission_id = p.id
                          JOIN auth_role r ON r.id = rp.role_id
                          JOIN auth_app a ON a.id = r.app_id
                         WHERE a.name = 'trafficflow' AND r.name = :rol
                        """).param("rol", rol)
                .query((rs, n) -> rs.getString("resource") + ":" + rs.getString("verb")).list();
    }

    @Test
    void trafficflow_queda_dado_de_alta_con_sus_cuatro_valores() {
        var trafficflow = configuracionCliente("trafficflow");

        assertThat(trafficflow.redirectUris()).isEqualTo(
                "https://traffic.mobile-americas.com/callback,http://localhost:5174/callback");
        assertThat(trafficflow.postLogoutRedirectUris()).isEqualTo(
                "https://traffic.mobile-americas.com/,http://localhost:5174/");
        assertThat(trafficflow.accessTtlSeconds()).isEqualTo(7200L);
    }

    @Test
    void el_enlace_de_trafficflow_en_el_menu_lleva_al_panel_y_no_a_los_clics() {
        // tf.mobile-americas.com son ahora los CLICS (MS-1); el panel vive en traffic. Esta
        // url es la que pinta el menu del admin (claim `apps`): con tf. llevaria al redirect
        // de clics, no al panel.
        var url = jdbc.sql("SELECT url FROM auth_app WHERE name = 'trafficflow'")
                .query(String.class).single();

        assertThat(url).isEqualTo("https://traffic.mobile-americas.com");
    }

    @Test
    void el_catalogo_de_trafficflow_tiene_exactamente_los_veintisiete_permisos() {
        // containsExactlyInAnyOrder, no contains: un permiso de más -por
        // ejemplo, un 'postbacks:reenviar' colado por error- es una concesión
        // que nadie pidió y debe hacer fallar esta prueba tanto como uno de menos.
        // resource <> '*' porque el comodín NO es una entrada del catálogo: es
        // la forma de una concesión. Es la misma condición que aplica
        // JpaAppRepository.findResourcesByAppId, que es quien lo expande, y
        // por eso V6 puede añadir el '*:*' del rol admin sin que esta lista
        // de 25 cambie. Sin ese filtro, el test contaría concesiones y no
        // recursos, y fallaría cada vez que se cree un rol con comodín.
        var permisos = jdbc.sql("""
                        SELECT p.resource, p.verb FROM auth_permission p
                          JOIN auth_app a ON a.id = p.app_id
                         WHERE a.name = 'trafficflow' AND p.resource <> '*'
                        """)
                .query((rs, n) -> rs.getString("resource") + ":" + rs.getString("verb"))
                .list();

        assertThat(permisos).containsExactlyInAnyOrder(
                "redes:crear", "redes:leer", "redes:editar",
                "servicios:crear", "servicios:leer", "servicios:editar",
                "campanas:crear", "campanas:leer", "campanas:editar",
                // V14: eliminar una campana (borrado logico, campaign.deleted_at).
                "campanas:borrar",
                "enlaces:crear", "enlaces:leer", "enlaces:borrar",
                "reglas:crear", "reglas:leer", "reglas:editar", "reglas:borrar",
                "endpoints:crear", "endpoints:leer", "endpoints:editar",
                "postbacks:leer",
                "reenvios:crear",
                // V8: el barrido a demanda de postbacks (POST /postbacks/barrido) crea un
                // barrido. Recurso propio y verbo 'crear', como reenvios:crear, porque el
                // verbo es un enum cerrado.
                "barridos:crear",
                "informe:leer",
                "auditoria:leer",
                "cache:leer",
                "busqueda:leer");
    }

    @Test
    void cada_app_declara_un_catalogo_de_recursos_concretos() {
        // Sin recursos concretos, '*:*' expandiría a nada (ver AccessGrantTest).
        var apps = jdbc.sql("""
                        SELECT a.name FROM auth_app a
                         WHERE NOT EXISTS (
                           SELECT 1 FROM auth_permission p
                            WHERE p.app_id = a.id AND p.resource <> '*')
                        """).query(String.class).list();

        assertThat(apps).as("apps sin catálogo de recursos").isEmpty();
    }
}
