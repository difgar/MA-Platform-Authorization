package com.mobileamericas.authorization.web.admin;

import com.mobileamericas.authorization.application.usuarios.FichaDeUsuario;
import com.mobileamericas.authorization.application.usuarios.RolAsignable;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Gestión de usuarios para el admin (spec §4.1). Dos barreras: el permiso del
 * token por endpoint ({@code @PreAuthorize}) y, dentro de la operación, que el
 * usuario del token sea hoy admin·admin en la base. El actor es el 'sub' del
 * token, que es el correo.
 */
@RestController
@RequestMapping("/v1/admin")
class UsuariosController {

    private final OperacionesDeUsuarios operaciones;

    UsuariosController(OperacionesDeUsuarios operaciones) {
        this.operaciones = operaciones;
    }

    record Alta(String email, String nombre) {}

    record Roles(List<UUID> rolIds) {}

    @GetMapping("/usuarios")
    @PreAuthorize("hasAuthority('usuarios:leer')")
    List<FichaDeUsuario> listar(@AuthenticationPrincipal Jwt jwt) {
        return operaciones.listar(jwt.getSubject());
    }

    @GetMapping("/roles")
    @PreAuthorize("hasAuthority('usuarios:leer')")
    List<RolAsignable> roles(@AuthenticationPrincipal Jwt jwt) {
        return operaciones.roles(jwt.getSubject());
    }

    @PostMapping(path = "/usuarios", consumes = "application/json")
    @PreAuthorize("hasAuthority('usuarios:crear')")
    ResponseEntity<FichaDeUsuario> crear(@AuthenticationPrincipal Jwt jwt, @RequestBody Alta alta) {
        var ficha = operaciones.crear(jwt.getSubject(), alta.email(), alta.nombre());
        var ubicacion = ServletUriComponentsBuilder.fromCurrentRequestUri()
                .path("/{id}").buildAndExpand(ficha.id()).toUri();
        return ResponseEntity.created(ubicacion).body(ficha);
    }

    /**
     * Merge patch: un campo ausente no cambia; {@code nombre: null} lo borra.
     * Se lee como mapa para distinguir ausente de null, cosa que un record no
     * permite.
     */
    @PatchMapping(path = "/usuarios/{id}", consumes = {"application/merge-patch+json", "application/json"})
    @PreAuthorize("hasAuthority('usuarios:editar')")
    FichaDeUsuario editar(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id,
                          @RequestBody Map<String, Object> cambios) {
        return operaciones.editar(jwt.getSubject(), id, nombreDe(cambios), activoDe(cambios));
    }

    @PutMapping(path = "/usuarios/{id}/roles", consumes = "application/json")
    @PreAuthorize("hasAuthority('usuarios:editar')")
    FichaDeUsuario asignarRoles(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id,
                                @RequestBody Roles roles) {
        if (roles.rolIds() == null || roles.rolIds().contains(null)) {
            throw new PeticionNoValida("/rolIds", "ROL_IDS_OBLIGATORIO",
                    "Hay que indicar la lista de roles (puede estar vacía).");
        }
        return operaciones.asignarRoles(jwt.getSubject(), id, Set.copyOf(roles.rolIds()));
    }

    private static Optional<String> nombreDe(Map<String, Object> cambios) {
        if (!cambios.containsKey("nombre")) return Optional.empty();
        var valor = cambios.get("nombre");
        if (valor == null) return Optional.of("");
        if (valor instanceof String texto) return Optional.of(texto);
        throw new PeticionNoValida("/nombre", "NOMBRE_NO_VALIDO", "El nombre tiene que ser un texto.");
    }

    private static Optional<Boolean> activoDe(Map<String, Object> cambios) {
        if (!cambios.containsKey("activo")) return Optional.empty();
        if (cambios.get("activo") instanceof Boolean activo) return Optional.of(activo);
        throw new PeticionNoValida("/activo", "ACTIVO_NO_VALIDO", "«activo» tiene que ser true o false.");
    }
}
