package com.mobileamericas.authorization.application.usuarios;

import com.mobileamericas.authorization.application.usuarios.ErrorDeGestion.Codigo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class GestionDeUsuariosTest {

    private static final Instant AHORA = Instant.parse("2026-12-10T12:00:00Z");
    private static final UUID ROL_ADMIN = UUID.fromString("00000000-0000-0000-0000-0000000000a1");
    private static final UUID ROL_OPERADOR = UUID.fromString("00000000-0000-0000-0000-0000000000a2");
    private static final UUID ROL_VIEJO = UUID.fromString("00000000-0000-0000-0000-0000000000a3");
    private static final UUID ID_ADMIN = UUID.fromString("00000000-0000-0000-0000-0000000000b1");
    private static final UUID ID_OTRO = UUID.fromString("00000000-0000-0000-0000-0000000000b2");
    private static final UUID ID_NUEVO = UUID.fromString("00000000-0000-0000-0000-0000000000c1");

    private PuertoFalso repo;
    private GestionDeUsuarios servicio;

    @BeforeEach
    void preparar() {
        repo = new PuertoFalso();
        repo.sembrar(ID_ADMIN, "admin@x.com", true, ROL_ADMIN);
        repo.sembrar(ID_OTRO, "otro@x.com", true, ROL_VIEJO);
        servicio = new GestionDeUsuarios(repo, Clock.fixed(AHORA, ZoneOffset.UTC), () -> ID_NUEVO);
    }

    private static Codigo codigoDe(Runnable accion) {
        try {
            accion.run();
        } catch (ErrorDeGestion e) {
            return e.codigo();
        }
        throw new AssertionError("no lanzó ErrorDeGestion");
    }

    @Test
    void un_actor_que_no_es_admin_activo_no_puede_ni_listar() {
        assertThatThrownBy(() -> servicio.listar("otro@x.com")).isInstanceOf(NoEsAdmin.class);
        assertThatThrownBy(() -> servicio.roles("otro@x.com")).isInstanceOf(NoEsAdmin.class);
        assertThat(servicio.listar("  ADMIN@x.com ")).hasSize(2);
    }

    @Test
    void crear_normaliza_el_email() {
        var ficha = servicio.crear("admin@x.com", " Ana@X.com ", "Ana");

        assertThat(ficha.email()).isEqualTo("ana@x.com");
        assertThat(repo.usuarios.get(ID_NUEVO).email).isEqualTo("ana@x.com");
    }

    @Test
    void crear_rechaza_email_sin_forma() {
        assertThat(codigoDe(() -> servicio.crear("admin@x.com", "ana", "Ana")))
                .isEqualTo(Codigo.EMAIL_NO_VALIDO);
    }

    @Test
    void crear_rechaza_email_de_mas_de_320() {
        var largo = "a".repeat(320 - "@x.com".length() + 1) + "@x.com"; // 321
        var justo = "a".repeat(320 - "@x.com".length()) + "@x.com";    // 320
        assertThat(codigoDe(() -> servicio.crear("admin@x.com", largo, "Ana")))
                .isEqualTo(Codigo.EMAIL_NO_VALIDO);
        assertThat(servicio.crear("admin@x.com", justo, "Ana").email()).hasSize(320);
    }

    @Test
    void crear_rechaza_email_existente_con_otra_capitalizacion() {
        assertThat(codigoDe(() -> servicio.crear("admin@x.com", "OTRO@x.com", "Otro")))
                .isEqualTo(Codigo.EMAIL_YA_EXISTE);
    }

    @Test
    void crear_rechaza_nombre_de_mas_de_255() {
        assertThat(codigoDe(() -> servicio.crear("admin@x.com", "ana@x.com", "n".repeat(256))))
                .isEqualTo(Codigo.NOMBRE_NO_VALIDO);
        assertThat(servicio.crear("admin@x.com", "ana@x.com", "n".repeat(255)).nombre()).hasSize(255);
    }

    @Test
    void crear_deja_el_usuario_activo_sin_roles_y_audita_crear() {
        var ficha = servicio.crear("Admin@x.com", "ana@x.com", "  ");

        assertThat(ficha.activo()).isTrue();
        assertThat(ficha.roles()).isEmpty();
        assertThat(ficha.nombre()).isNull();
        assertThat(repo.auditoria).hasSize(1);
        var cambio = repo.auditoria.get(0);
        assertThat(cambio.actorEmail()).isEqualTo("admin@x.com");
        assertThat(cambio.accion()).isEqualTo("crear");
        assertThat(cambio.usuarioId()).isEqualTo(ID_NUEVO);
        assertThat(cambio.antes()).isNull();
        assertThat(cambio.despues()).isEqualTo(ficha);
    }

    @Test
    void no_puede_desactivarse_a_si_mismo() {
        assertThat(codigoDe(() -> servicio.editar("admin@x.com", ID_ADMIN, Optional.empty(), Optional.of(false))))
                .isEqualTo(Codigo.NO_PUEDE_DESACTIVARSE);
        assertThat(repo.auditoria).isEmpty();
    }

    @Test
    void no_puede_quitarse_su_rol_admin() {
        assertThat(codigoDe(() -> servicio.asignarRoles("admin@x.com", ID_ADMIN, Set.of(ROL_OPERADOR))))
                .isEqualTo(Codigo.NO_PUEDE_QUITARSE_ADMIN);
    }

    @Test
    void la_autoproteccion_ignora_mayusculas_del_actor_y_de_la_fila() {
        repo.usuarios.get(ID_ADMIN).email = "Admin@X.com";
        repo.sembrar(UUID.randomUUID(), "b@x.com", true, ROL_ADMIN);

        assertThat(codigoDe(() -> servicio.editar("Admin@x.com", ID_ADMIN, Optional.empty(), Optional.of(false))))
                .isEqualTo(Codigo.NO_PUEDE_DESACTIVARSE);
        assertThat(codigoDe(() -> servicio.asignarRoles("Admin@x.com", ID_ADMIN, Set.of(ROL_OPERADOR))))
                .isEqualTo(Codigo.NO_PUEDE_QUITARSE_ADMIN);
    }

    @Test
    void desactivar_a_otro_admin_esta_permitido_si_queda_alguno() {
        var b = UUID.randomUUID();
        repo.sembrar(b, "b@x.com", true, ROL_ADMIN);

        var ficha = servicio.editar("admin@x.com", b, Optional.empty(), Optional.of(false));

        assertThat(ficha.activo()).isFalse();
        assertThat(repo.auditoria).extracting(CambioAuditado::accion).containsExactly("editar");
    }

    @Test
    void ultimo_admin_si_el_recuento_quedaria_en_cero() {
        var b = UUID.randomUUID();
        repo.sembrar(b, "b@x.com", true, ROL_ADMIN);
        repo.recuentoForzado = 1L;

        assertThat(codigoDe(() -> servicio.editar("admin@x.com", b, Optional.empty(), Optional.of(false))))
                .isEqualTo(Codigo.ULTIMO_ADMIN);
        assertThat(codigoDe(() -> servicio.asignarRoles("admin@x.com", b, Set.of())))
                .isEqualTo(Codigo.ULTIMO_ADMIN);
    }

    @Test
    void editar_sin_cambios_devuelve_la_ficha_y_no_audita() {
        var ficha = servicio.editar("admin@x.com", ID_OTRO, Optional.empty(), Optional.empty());

        assertThat(ficha.id()).isEqualTo(ID_OTRO);
        assertThat(repo.auditoria).isEmpty();
    }

    @Test
    void editar_un_usuario_inexistente_da_usuario_no_encontrado() {
        assertThat(codigoDe(() -> servicio.editar("admin@x.com", UUID.randomUUID(), Optional.of("x"), Optional.empty())))
                .isEqualTo(Codigo.USUARIO_NO_ENCONTRADO);
    }

    @Test
    void exigir_admin_se_comprueba_despues_del_bloqueo() {
        repo.llamadas.clear();
        assertThatThrownBy(() -> servicio.crear("otro@x.com", "ana@x.com", "Ana")).isInstanceOf(NoEsAdmin.class);
        assertThat(repo.llamadas).containsExactly("bloquearEscrituras", "esAdminActivo");
        assertThat(repo.usuarios).doesNotContainKey(ID_NUEVO);
    }

    @Test
    void asignar_roles_rechaza_un_rol_de_app_inactiva() {
        assertThat(codigoDe(() -> servicio.asignarRoles("admin@x.com", ID_OTRO, Set.of(ROL_VIEJO))))
                .isEqualTo(Codigo.ROL_NO_ASIGNABLE);
    }

    @Test
    void asignar_roles_vacio_conserva_los_de_apps_inactivas() {
        var ficha = servicio.asignarRoles("admin@x.com", ID_OTRO, Set.of());

        assertThat(ficha.roles()).extracting(RolAsignado::rolId).containsExactly(ROL_VIEJO);
    }

    @Test
    void asignar_roles_audita_antes_y_despues() {
        var ficha = servicio.asignarRoles("admin@x.com", ID_OTRO, Set.of(ROL_OPERADOR));

        assertThat(ficha.roles()).extracting(RolAsignado::rolId).containsExactlyInAnyOrder(ROL_VIEJO, ROL_OPERADOR);
        var cambio = repo.auditoria.get(0);
        assertThat(cambio.accion()).isEqualTo("asignar_roles");
        assertThat(cambio.antes().roles()).extracting(RolAsignado::rolId).containsExactly(ROL_VIEJO);
        assertThat(cambio.despues()).isEqualTo(ficha);
    }

    @Test
    void las_escrituras_bloquean_antes_de_validar() {
        repo.llamadas.clear();
        servicio.crear("admin@x.com", "ana@x.com", "Ana");
        assertThat(repo.llamadas.indexOf("bloquearEscrituras")).isZero();
        assertThat(repo.llamadas.indexOf("bloquearEscrituras")).isLessThan(repo.llamadas.indexOf("existeEmail"));

        repo.llamadas.clear();
        servicio.editar("admin@x.com", ID_OTRO, Optional.empty(), Optional.of(false));
        assertThat(repo.llamadas.indexOf("bloquearEscrituras")).isZero();

        repo.llamadas.clear();
        servicio.asignarRoles("admin@x.com", ID_OTRO, Set.of(ROL_OPERADOR));
        assertThat(repo.llamadas.indexOf("bloquearEscrituras")).isZero();

        repo.sembrar(UUID.randomUUID(), "b@x.com", true, ROL_ADMIN);
        repo.llamadas.clear();
        servicio.editar("admin@x.com", repo.idDe("b@x.com"), Optional.empty(), Optional.of(false));
        assertThat(repo.llamadas.indexOf("bloquearEscrituras"))
                .isLessThan(repo.llamadas.indexOf("contarAdminsActivos"));
    }

    /** Puerto en memoria. Las apps inactivas solo se modelan por rol: ROL_VIEJO pertenece a «vieja». */
    private static final class PuertoFalso implements AdministracionDeUsuarios {
        static final class U {
            UUID id; String email; String nombre; boolean activo; Set<UUID> roles = new HashSet<>();
        }

        final Map<UUID, U> usuarios = new LinkedHashMap<>();
        final List<String> llamadas = new ArrayList<>();
        final List<CambioAuditado> auditoria = new ArrayList<>();
        Long recuentoForzado;

        private static final Map<UUID, RolAsignado> CATALOGO = Map.of(
                ROL_ADMIN, new RolAsignado(ROL_ADMIN, "admin", "admin"),
                ROL_OPERADOR, new RolAsignado(ROL_OPERADOR, "trafficflow", "operador"),
                ROL_VIEJO, new RolAsignado(ROL_VIEJO, "vieja", "legado"));

        void sembrar(UUID id, String email, boolean activo, UUID rol) {
            var u = new U();
            u.id = id; u.email = email; u.activo = activo; u.roles.add(rol);
            usuarios.put(id, u);
        }

        UUID idDe(String email) {
            return usuarios.values().stream().filter(u -> u.email.equals(email)).findFirst().orElseThrow().id;
        }

        private FichaDeUsuario ficha(U u) {
            var roles = u.roles.stream().map(CATALOGO::get)
                    .sorted(Comparator.comparing(RolAsignado::app).thenComparing(RolAsignado::rol)).toList();
            return new FichaDeUsuario(u.id, u.email, u.nombre, u.activo, AHORA, AHORA, null, roles);
        }

        @Override public void bloquearEscrituras() { llamadas.add("bloquearEscrituras"); }

        @Override public boolean esAdminActivo(String email) {
            llamadas.add("esAdminActivo");
            return usuarios.values().stream()
                    .anyMatch(u -> u.email.equalsIgnoreCase(email) && u.activo && u.roles.contains(ROL_ADMIN));
        }

        @Override public List<FichaDeUsuario> listar() {
            return usuarios.values().stream().sorted(Comparator.comparing(u -> u.email)).map(this::ficha).toList();
        }

        @Override public Optional<FichaDeUsuario> buscar(UUID id) {
            return Optional.ofNullable(usuarios.get(id)).map(this::ficha);
        }

        @Override public boolean existeEmail(String email) {
            llamadas.add("existeEmail");
            return usuarios.values().stream().anyMatch(u -> u.email.equalsIgnoreCase(email));
        }

        @Override public List<RolAsignable> rolesAsignables() {
            return List.of(new RolAsignable(ROL_ADMIN, "admin", "admin", "Administra"),
                    new RolAsignable(ROL_OPERADOR, "trafficflow", "operador", "Opera"));
        }

        @Override public UUID rolAdminDelAdmin() { return ROL_ADMIN; }

        @Override public long contarAdminsActivos() {
            llamadas.add("contarAdminsActivos");
            if (recuentoForzado != null) return recuentoForzado;
            return usuarios.values().stream().filter(u -> u.activo && u.roles.contains(ROL_ADMIN)).count();
        }

        @Override public void insertar(UUID id, String email, String nombre, Instant ahora) {
            var u = new U();
            u.id = id; u.email = email; u.nombre = nombre; u.activo = true;
            usuarios.put(id, u);
        }

        @Override public void actualizar(UUID id, String nombre, boolean activo, Instant ahora) {
            var u = usuarios.get(id);
            u.nombre = nombre; u.activo = activo;
        }

        @Override public void sustituirRolesDeAppsActivas(UUID id, Set<UUID> rolIds) {
            var u = usuarios.get(id);
            u.roles.removeIf(r -> !ROL_VIEJO.equals(r));
            u.roles.addAll(rolIds);
        }

        @Override public void auditar(CambioAuditado cambio, Instant ahora) { auditoria.add(cambio); }
    }
}
