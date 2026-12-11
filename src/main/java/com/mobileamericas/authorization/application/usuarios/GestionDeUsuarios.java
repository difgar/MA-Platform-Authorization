package com.mobileamericas.authorization.application.usuarios;

import com.mobileamericas.authorization.application.usuarios.ErrorDeGestion.Codigo;

import java.time.Clock;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Reglas de la gestión de usuarios. La transacción la pone quien lo invoque (capa web). */
public final class GestionDeUsuarios {

    private static final Pattern EMAIL = Pattern.compile("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$");
    private static final int MAX_NOMBRE = 255;
    private static final int MAX_EMAIL = 320; // auth_user.email VARCHAR(320)

    private final AdministracionDeUsuarios repo;
    private final Clock reloj;
    private final Supplier<UUID> ids;

    public GestionDeUsuarios(AdministracionDeUsuarios repo, Clock reloj, Supplier<UUID> ids) {
        this.repo = repo;
        this.reloj = reloj;
        this.ids = ids;
    }

    public List<FichaDeUsuario> listar(String actor) {
        exigirAdmin(normalizar(actor));
        return repo.listar();
    }

    public List<RolAsignable> roles(String actor) {
        exigirAdmin(normalizar(actor));
        return repo.rolesAsignables();
    }

    public FichaDeUsuario crear(String actor, String email, String nombre) {
        var quien = iniciarEscritura(actor);
        var correo = normalizar(email);
        if (correo.length() > MAX_EMAIL || !EMAIL.matcher(correo).matches()) throw new ErrorDeGestion(Codigo.EMAIL_NO_VALIDO);
        var nombreLimpio = limpiarNombre(nombre);
        if (repo.existeEmail(correo)) throw new ErrorDeGestion(Codigo.EMAIL_YA_EXISTE);

        var id = ids.get();
        var ahora = reloj.instant();
        repo.insertar(id, correo, nombreLimpio, ahora);
        var despues = repo.buscar(id).orElseThrow();
        repo.auditar(new CambioAuditado(quien, "crear", id, null, despues), ahora);
        return despues;
    }

    public FichaDeUsuario editar(String actor, UUID id, Optional<String> nombre, Optional<Boolean> activo) {
        var quien = iniciarEscritura(actor);
        var antes = repo.buscar(id).orElseThrow(() -> new ErrorDeGestion(Codigo.USUARIO_NO_ENCONTRADO));
        if (nombre.isEmpty() && activo.isEmpty()) return antes;

        var nuevoNombre = nombre.isPresent() ? limpiarNombre(nombre.get()) : antes.nombre();
        var nuevoActivo = activo.orElse(antes.activo());
        if (!nuevoActivo && antes.activo()) {
            if (antes.email().equalsIgnoreCase(quien)) throw new ErrorDeGestion(Codigo.NO_PUEDE_DESACTIVARSE);
            if (esAdmin(antes)) exigirQueQuedeAdmin();
        }

        var ahora = reloj.instant();
        repo.actualizar(id, nuevoNombre, nuevoActivo, ahora);
        var despues = repo.buscar(id).orElseThrow();
        repo.auditar(new CambioAuditado(quien, "editar", id, antes, despues), ahora);
        return despues;
    }

    public FichaDeUsuario asignarRoles(String actor, UUID id, Set<UUID> rolIds) {
        var quien = iniciarEscritura(actor);
        var antes = repo.buscar(id).orElseThrow(() -> new ErrorDeGestion(Codigo.USUARIO_NO_ENCONTRADO));
        var asignables = repo.rolesAsignables().stream().map(RolAsignable::rolId).collect(Collectors.toSet());
        if (!asignables.containsAll(rolIds)) throw new ErrorDeGestion(Codigo.ROL_NO_ASIGNABLE);

        var quitaAdmin = esAdmin(antes) && !rolIds.contains(repo.rolAdminDelAdmin());
        if (quitaAdmin) {
            if (antes.email().equalsIgnoreCase(quien)) throw new ErrorDeGestion(Codigo.NO_PUEDE_QUITARSE_ADMIN);
            if (antes.activo()) exigirQueQuedeAdmin();
        }

        var ahora = reloj.instant();
        repo.sustituirRolesDeAppsActivas(id, rolIds);
        var despues = repo.buscar(id).orElseThrow();
        repo.auditar(new CambioAuditado(quien, "asignar_roles", id, antes, despues), ahora);
        return despues;
    }

    /** Bloquea primero: así un admin degradado por otra escritura concurrente ya no pasa la comprobación. */
    private String iniciarEscritura(String actor) {
        repo.bloquearEscrituras();
        var quien = normalizar(actor);
        exigirAdmin(quien);
        return quien;
    }

    private void exigirAdmin(String actor) {
        if (!repo.esAdminActivo(actor)) throw new NoEsAdmin();
    }

    private boolean esAdmin(FichaDeUsuario ficha) {
        var rolAdmin = repo.rolAdminDelAdmin();
        return ficha.roles().stream().anyMatch(r -> r.rolId().equals(rolAdmin));
    }

    /** Se llama solo para un admin activo que dejaría de serlo: si es el único, no se permite. */
    private void exigirQueQuedeAdmin() {
        if (repo.contarAdminsActivos() - 1 <= 0) throw new ErrorDeGestion(Codigo.ULTIMO_ADMIN);
    }

    private static String normalizar(String texto) {
        return texto == null ? "" : texto.trim().toLowerCase(Locale.ROOT);
    }

    private static String limpiarNombre(String nombre) {
        var limpio = nombre == null ? "" : nombre.trim();
        if (limpio.length() > MAX_NOMBRE) throw new ErrorDeGestion(Codigo.NOMBRE_NO_VALIDO);
        return limpio.isEmpty() ? null : limpio;
    }
}
