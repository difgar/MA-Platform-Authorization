package com.mobileamericas.authorization.adapter.persistence;

import com.mobileamericas.authorization.application.usuarios.AdministracionDeUsuarios;
import com.mobileamericas.authorization.application.usuarios.CambioAuditado;
import com.mobileamericas.authorization.application.usuarios.FichaDeUsuario;
import com.mobileamericas.authorization.application.usuarios.RolAsignable;
import com.mobileamericas.authorization.application.usuarios.RolAsignado;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.ObjectMapper;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * SQL portable entre MySQL 8 y PostgreSQL 17 (sin RETURNING, sin funciones de UUID, sin concatenación).
 * Las escrituras y {@link #bloquearEscrituras()} exigen una transacción abierta por quien invoca.
 */
@Repository
public class AdministracionDeUsuariosJdbc implements AdministracionDeUsuarios {

    private static final String ADMIN_ACTIVO_BASE =
            "FROM auth_user u "
            + "JOIN auth_user_role ur ON ur.user_id = u.id "
            + "JOIN auth_role r ON r.id = ur.role_id "
            + "JOIN auth_app a ON a.id = r.app_id "
            + "WHERE u.active = TRUE AND a.name = 'admin' AND r.name = 'admin'";

    private final JdbcClient jdbc;
    private final ObjectMapper json;

    public AdministracionDeUsuariosJdbc(JdbcClient jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    /** Debe ser la primera lectura de la transacción: en MySQL REPEATABLE READ la instantánea la toma la primera lectura consistente. */
    @Override
    public void bloquearEscrituras() {
        jdbc.sql("SELECT r.id FROM auth_role r JOIN auth_app a ON a.id = r.app_id "
                + "WHERE a.name = 'admin' AND r.name = 'admin' FOR UPDATE")
                .query(String.class).list();
    }

    @Override
    public boolean esAdminActivo(String email) {
        return jdbc.sql("SELECT COUNT(*) " + ADMIN_ACTIVO_BASE + " AND LOWER(u.email) = LOWER(?)")
                .param(email).query(Long.class).single() > 0;
    }

    @Override
    public List<FichaDeUsuario> listar() {
        var roles = new HashMap<String, List<RolAsignado>>();
        jdbc.sql("SELECT ur.user_id, r.id, a.name, r.name FROM auth_user_role ur "
                + "JOIN auth_role r ON r.id = ur.role_id JOIN auth_app a ON a.id = r.app_id "
                + "ORDER BY a.name, r.name")
                .query(rs -> {
                    roles.computeIfAbsent(rs.getString(1), k -> new ArrayList<>())
                            .add(new RolAsignado(UUID.fromString(rs.getString(2)), rs.getString(3), rs.getString(4)));
                });
        return jdbc.sql("SELECT id, email, full_name, active, created_at, updated_at, last_login_at FROM auth_user ORDER BY email")
                .query((rs, n) -> ficha(rs.getString(1), rs.getString(2), rs.getString(3), rs.getBoolean(4),
                        rs.getTimestamp(5), rs.getTimestamp(6), rs.getTimestamp(7), roles))
                .list();
    }

    @Override
    public Optional<FichaDeUsuario> buscar(UUID id) {
        var roles = new HashMap<String, List<RolAsignado>>();
        jdbc.sql("SELECT ur.user_id, r.id, a.name, r.name FROM auth_user_role ur "
                + "JOIN auth_role r ON r.id = ur.role_id JOIN auth_app a ON a.id = r.app_id "
                + "WHERE ur.user_id = ? ORDER BY a.name, r.name")
                .param(id.toString())
                .query(rs -> {
                    roles.computeIfAbsent(rs.getString(1), k -> new ArrayList<>())
                            .add(new RolAsignado(UUID.fromString(rs.getString(2)), rs.getString(3), rs.getString(4)));
                });
        return jdbc.sql("SELECT id, email, full_name, active, created_at, updated_at, last_login_at FROM auth_user WHERE id = ?")
                .param(id.toString())
                .query((rs, n) -> ficha(rs.getString(1), rs.getString(2), rs.getString(3), rs.getBoolean(4),
                        rs.getTimestamp(5), rs.getTimestamp(6), rs.getTimestamp(7), roles))
                .optional();
    }

    private static FichaDeUsuario ficha(String id, String email, String nombre, boolean activo, Timestamp creado,
                                        Timestamp actualizado, Timestamp ultimoLogin,
                                        Map<String, List<RolAsignado>> roles) {
        return new FichaDeUsuario(UUID.fromString(id), email, nombre, activo, creado.toInstant(),
                actualizado.toInstant(), ultimoLogin == null ? null : ultimoLogin.toInstant(), List.copyOf(roles.getOrDefault(id, List.of())));
    }

    @Override
    public boolean existeEmail(String email) {
        return jdbc.sql("SELECT COUNT(*) FROM auth_user WHERE LOWER(email) = LOWER(?)")
                .param(email).query(Long.class).single() > 0;
    }

    @Override
    public List<RolAsignable> rolesAsignables() {
        return jdbc.sql("SELECT r.id, a.name, r.name, r.description FROM auth_role r "
                + "JOIN auth_app a ON a.id = r.app_id WHERE a.active = TRUE ORDER BY a.name, r.name")
                .query((rs, n) -> new RolAsignable(UUID.fromString(rs.getString(1)), rs.getString(2),
                        rs.getString(3), rs.getString(4)))
                .list();
    }

    @Override
    public UUID rolAdminDelAdmin() {
        return UUID.fromString(jdbc.sql("SELECT r.id FROM auth_role r JOIN auth_app a ON a.id = r.app_id "
                + "WHERE a.name = 'admin' AND r.name = 'admin'").query(String.class).single());
    }

    @Override
    public long contarAdminsActivos() {
        return jdbc.sql("SELECT COUNT(DISTINCT u.id) " + ADMIN_ACTIVO_BASE).query(Long.class).single();
    }

    @Override
    public void insertar(UUID id, String email, String nombre, Instant ahora) {
        var t = Timestamp.from(ahora);
        jdbc.sql("INSERT INTO auth_user (id, email, full_name, active, created_at, updated_at) "
                + "VALUES (?, ?, ?, TRUE, ?, ?)")
                .param(id.toString()).param(email).param(nombre).param(t).param(t).update();
    }

    @Override
    public void actualizar(UUID id, String nombre, boolean activo, Instant ahora) {
        jdbc.sql("UPDATE auth_user SET full_name = ?, active = ?, updated_at = ? WHERE id = ?")
                .param(nombre).param(activo).param(Timestamp.from(ahora)).param(id.toString()).update();
    }

    @Override
    public void sustituirRolesDeAppsActivas(UUID id, Set<UUID> rolIds) {
        jdbc.sql("DELETE FROM auth_user_role WHERE user_id = ? AND role_id IN "
                + "(SELECT r.id FROM auth_role r JOIN auth_app a ON a.id = r.app_id WHERE a.active = TRUE)")
                .param(id.toString()).update();
        for (var rolId : rolIds) {
            jdbc.sql("INSERT INTO auth_user_role (user_id, role_id) VALUES (?, ?)")
                    .param(id.toString()).param(rolId.toString()).update();
        }
    }

    @Override
    public void auditar(CambioAuditado cambio, Instant ahora) {
        var payload = new LinkedHashMap<String, Object>();
        payload.put("antes", cambio.antes());
        payload.put("despues", cambio.despues());
        jdbc.sql("INSERT INTO auth_audit (id, actor_email, action, entity, entity_id, payload, created_at) "
                + "VALUES (?, ?, ?, 'usuario', ?, ?, ?)")
                .param(UUID.randomUUID().toString()).param(cambio.actorEmail()).param(cambio.accion())
                .param(cambio.usuarioId().toString()).param(json.writeValueAsString(payload))
                .param(Timestamp.from(ahora)).update();
    }
}
