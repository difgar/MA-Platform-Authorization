package com.mobileamericas.authorization.adapter.persistence;

import com.mobileamericas.authorization.BaseIT;
import com.mobileamericas.authorization.application.usuarios.AdministracionDeUsuarios;
import com.mobileamericas.authorization.application.usuarios.CambioAuditado;
import com.mobileamericas.authorization.application.usuarios.ErrorDeGestion;
import com.mobileamericas.authorization.application.usuarios.GestionDeUsuarios;
import com.mobileamericas.authorization.application.usuarios.NoEsAdmin;
import com.mobileamericas.authorization.application.usuarios.RolAsignable;
import org.assertj.core.groups.Tuple;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

public abstract class AdministracionDeUsuariosIT extends BaseIT {

    private static final Instant AHORA = Instant.parse("2026-12-10T12:00:00Z");

    @Autowired AdministracionDeUsuarios repo;
    @Autowired GestionDeUsuarios gestion;
    @Autowired TransactionTemplate tx;

    private final List<UUID> usuariosCreados = new ArrayList<>();
    private boolean fgfDesactivada;
    private boolean adminDeUsuario1Quitado;

    @AfterEach
    void restaurar() {
        if (fgfDesactivada) jdbc.sql("UPDATE auth_app SET active = TRUE WHERE name = 'fgf'").update();
        if (adminDeUsuario1Quitado) {
            jdbc.sql("INSERT INTO auth_user_role (user_id, role_id) SELECT u.id, r.id FROM auth_user u, auth_role r "
                    + "JOIN auth_app a ON a.id = r.app_id WHERE u.email = 'usuario1@pendiente.local' "
                    + "AND a.name = 'admin' AND r.name = 'admin'").update();
        }
        for (var id : usuariosCreados) {
            jdbc.sql("DELETE FROM auth_user_role WHERE user_id = ?").param(id.toString()).update();
            jdbc.sql("DELETE FROM auth_user WHERE id = ?").param(id.toString()).update();
        }
        jdbc.sql("DELETE FROM auth_audit WHERE entity = 'usuario'").update();
        fgfDesactivada = false;
        adminDeUsuario1Quitado = false;
        usuariosCreados.clear();
    }

    private UUID usuarioNuevo(String email) {
        var id = UUID.randomUUID();
        repo.insertar(id, email, "Prueba", AHORA);
        usuariosCreados.add(id);
        return id;
    }

    private UUID rol(String app, String rol) {
        return UUID.fromString(jdbc.sql("SELECT r.id FROM auth_role r JOIN auth_app a ON a.id = r.app_id "
                + "WHERE a.name = ? AND r.name = ?").param(app).param(rol).query(String.class).single());
    }

    @Test
    void lista_con_roles_y_nombre_de_app() {
        var fichas = repo.listar();

        assertThat(fichas).extracting("email").isSorted();
        var u1 = fichas.stream().filter(f -> f.email().equals("usuario1@pendiente.local")).findFirst().orElseThrow();
        assertThat(u1.activo()).isTrue();
        assertThat(u1.roles()).extracting("app", "rol")
                .containsExactlyInAnyOrder(
                        Tuple.tuple("admin", "admin"),
                        Tuple.tuple("fgf", "user"));
        assertThat(repo.buscar(u1.id())).isPresent();
        assertThat(repo.buscar(UUID.randomUUID())).isEmpty();
        assertThat(repo.existeEmail("USUARIO1@Pendiente.Local")).isTrue();
        assertThat(repo.existeEmail("nadie@pendiente.local")).isFalse();
    }

    @Test
    void roles_asignables_excluye_apps_inactivas() {
        assertThat(repo.rolesAsignables()).extracting(RolAsignable::app).contains("admin", "fgf");

        jdbc.sql("UPDATE auth_app SET active = FALSE WHERE name = 'fgf'").update();
        fgfDesactivada = true;

        assertThat(repo.rolesAsignables()).extracting(RolAsignable::app)
                .contains("admin").doesNotContain("fgf");
    }

    @Test
    void es_admin_activo_solo_con_admin_del_admin() {
        assertThat(repo.esAdminActivo("usuario1@pendiente.local")).isTrue();
        assertThat(repo.esAdminActivo("USUARIO1@pendiente.local")).isTrue();
        assertThat(repo.esAdminActivo("usuario2@pendiente.local")).isFalse();
        assertThat(repo.esAdminActivo("nadie@pendiente.local")).isFalse();
    }

    @Test
    void sustituir_conserva_roles_de_apps_inactivas() {
        var id = usuarioNuevo("sustituir@prueba.local");
        var userFgf = rol("fgf", "user");
        var adminFgf = rol("fgf", "admin");
        var analystAdmin = rol("admin", "analyst");
        repo.sustituirRolesDeAppsActivas(id, Set.of(userFgf, analystAdmin));
        jdbc.sql("UPDATE auth_app SET active = FALSE WHERE name = 'fgf'").update();
        fgfDesactivada = true;

        repo.sustituirRolesDeAppsActivas(id, Set.of(rol("admin", "admin")));

        var roles = jdbc.sql("SELECT role_id FROM auth_user_role WHERE user_id = ?")
                .param(id.toString()).query(String.class).list();
        assertThat(roles).containsExactlyInAnyOrder(userFgf.toString(), rol("admin", "admin").toString())
                .doesNotContain(analystAdmin.toString(), adminFgf.toString());
    }

    @Test
    void contar_admins_activos_ignora_inactivos() {
        var antes = repo.contarAdminsActivos();
        var id = usuarioNuevo("contar@prueba.local");
        repo.sustituirRolesDeAppsActivas(id, Set.of(repo.rolAdminDelAdmin()));
        assertThat(repo.contarAdminsActivos()).isEqualTo(antes + 1);

        repo.actualizar(id, "Prueba", false, AHORA);

        assertThat(repo.contarAdminsActivos()).isEqualTo(antes);
        assertThat(repo.rolAdminDelAdmin()).isEqualTo(rol("admin", "admin"));
    }

    @Test
    void auditar_escribe_una_fila_con_payload_json() {
        var id = usuarioNuevo("auditar@prueba.local");
        var despues = repo.buscar(id).orElseThrow();

        repo.auditar(new CambioAuditado("usuario1@pendiente.local", "crear", id, null, despues), AHORA);

        var fila = jdbc.sql("SELECT actor_email, action, entity, entity_id, payload FROM auth_audit "
                + "WHERE entity = 'usuario' AND entity_id = ?").param(id.toString())
                .query((rs, n) -> new String[]{rs.getString(1), rs.getString(2), rs.getString(3),
                        rs.getString(4), rs.getString(5)}).single();
        assertThat(fila[0]).isEqualTo("usuario1@pendiente.local");
        assertThat(fila[1]).isEqualTo("crear");
        assertThat(fila[2]).isEqualTo("usuario");
        assertThat(fila[3]).isEqualTo(id.toString());
        assertThat(fila[4]).contains("\"antes\":null").contains("\"despues\":")
                .contains("auditar@prueba.local");
    }

    @Test
    void dos_escrituras_concurrentes_no_dejan_cero_admins() throws Exception {
        // Dejar exactamente dos admins activos: usuario1 deja de serlo (se restaura en @AfterEach).
        jdbc.sql("DELETE FROM auth_user_role WHERE user_id IN (SELECT id FROM auth_user "
                + "WHERE email = 'usuario1@pendiente.local') AND role_id = ?")
                .param(rol("admin", "admin").toString()).update();
        adminDeUsuario1Quitado = true;
        var a = usuarioNuevo("a@concurrente.local");
        var b = usuarioNuevo("b@concurrente.local");
        repo.sustituirRolesDeAppsActivas(a, Set.of(repo.rolAdminDelAdmin()));
        repo.sustituirRolesDeAppsActivas(b, Set.of(repo.rolAdminDelAdmin()));
        assertThat(repo.contarAdminsActivos()).isEqualTo(2);

        var aTieneElBloqueo = new CountDownLatch(1);
        var soltarA = new CountDownLatch(1);
        var pool = Executors.newFixedThreadPool(2);
        try {
            // A toma el bloqueo y lo retiene hasta que se lo digamos.
            Future<Throwable> fa = pool.submit(() -> {
                try {
                    tx.executeWithoutResult(s -> {
                        repo.bloquearEscrituras();
                        aTieneElBloqueo.countDown();
                        esperar(soltarA);
                        gestion.asignarRoles("a@concurrente.local", b, Set.of());
                    });
                    return null;
                } catch (RuntimeException e) {
                    return e;
                }
            });
            assertThat(aTieneElBloqueo.await(10, TimeUnit.SECONDS)).isTrue();

            // B llega con A dentro: debe quedarse esperando el bloqueo.
            Future<Throwable> fb = pool.submit(() -> {
                try {
                    tx.executeWithoutResult(s -> gestion.asignarRoles("b@concurrente.local", a, Set.of()));
                    return null;
                } catch (RuntimeException e) {
                    return e;
                }
            });
            Thread.sleep(500);
            assertThat(fb.isDone()).as("B debe seguir bloqueada mientras A retiene el bloqueo").isFalse();

            soltarA.countDown();
            assertThat(fa.get(10, TimeUnit.SECONDS)).isNull();
            var fallo = fb.get(10, TimeUnit.SECONDS);

            assertThat(fallo).isNotNull().satisfiesAnyOf(
                    t -> assertThat(t).isInstanceOf(NoEsAdmin.class),
                    t -> assertThat(t).isInstanceOfSatisfying(ErrorDeGestion.class,
                            e -> assertThat(e.codigo()).isEqualTo(ErrorDeGestion.Codigo.ULTIMO_ADMIN)));
            assertThat(repo.contarAdminsActivos()).isEqualTo(1);
        } finally {
            soltarA.countDown();
            pool.shutdownNow();
        }
    }

    private static void esperar(CountDownLatch latch) {
        try {
            latch.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
