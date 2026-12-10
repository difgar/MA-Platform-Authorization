package com.mobileamericas.authorization.application.usuarios;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/** Puerto de persistencia de la gestión de usuarios. «Admin» = usuario activo con el rol admin de la app admin. */
public interface AdministracionDeUsuarios {

    /** Serializa las escrituras (p. ej. un bloqueo de asesoría); se llama antes de validar. */
    void bloquearEscrituras();

    boolean esAdminActivo(String email);

    /** Ordenado por email. */
    List<FichaDeUsuario> listar();

    Optional<FichaDeUsuario> buscar(UUID id);

    /** Sin distinguir mayúsculas. */
    boolean existeEmail(String email);

    /** Solo apps activas, ordenado por app y rol. */
    List<RolAsignable> rolesAsignables();

    UUID rolAdminDelAdmin();

    /** Usuarios activos con {@link #rolAdminDelAdmin()}. */
    long contarAdminsActivos();

    void insertar(UUID id, String email, String nombre, Instant ahora);

    void actualizar(UUID id, String nombre, boolean activo, Instant ahora);

    /** Reemplaza los roles de las apps activas; los de apps inactivas no se tocan. */
    void sustituirRolesDeAppsActivas(UUID id, Set<UUID> rolIds);

    void auditar(CambioAuditado cambio, Instant ahora);
}
