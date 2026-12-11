package com.mobileamericas.authorization.web.admin;

import com.mobileamericas.authorization.application.usuarios.FichaDeUsuario;
import com.mobileamericas.authorization.application.usuarios.GestionDeUsuarios;
import com.mobileamericas.authorization.application.usuarios.NoEsAdmin;
import com.mobileamericas.authorization.application.usuarios.RolAsignable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * La transacción de cada operación de {@link GestionDeUsuarios}, que no puede
 * usar Spring (application/). Las escrituras la necesitan: bloquean con
 * SELECT ... FOR UPDATE antes de validar.
 *
 * {@link NoEsAdmin} sale de aquí ya como {@link AccessDeniedException}: así
 * sigue el mismo camino que un {@code @PreAuthorize} denegado
 * (ApiExceptionHandler la relanza y el ExceptionTranslationFilter responde
 * 403). Traducirla en un {@code @ExceptionHandler} no serviría: Spring MVC
 * descarta la excepción que lanza un handler y propaga la original.
 */
@Service
public class OperacionesDeUsuarios {

    private static final Logger log = LoggerFactory.getLogger(OperacionesDeUsuarios.class);

    private final GestionDeUsuarios gestion;

    public OperacionesDeUsuarios(GestionDeUsuarios gestion) {
        this.gestion = gestion;
    }

    @Transactional(readOnly = true)
    public List<FichaDeUsuario> listar(String actor) {
        return comoAdmin(() -> gestion.listar(actor));
    }

    @Transactional(readOnly = true)
    public List<RolAsignable> roles(String actor) {
        return comoAdmin(() -> gestion.roles(actor));
    }

    @Transactional
    public FichaDeUsuario crear(String actor, String email, String nombre) {
        var ficha = comoAdmin(() -> gestion.crear(actor, email, nombre));
        log.info("usuarios: actor={} accion=crear usuario={}", actor, ficha.id());
        return ficha;
    }

    @Transactional
    public FichaDeUsuario editar(String actor, UUID id, Optional<String> nombre, Optional<Boolean> activo) {
        var ficha = comoAdmin(() -> gestion.editar(actor, id, nombre, activo));
        log.info("usuarios: actor={} accion=editar usuario={}", actor, id);
        return ficha;
    }

    @Transactional
    public FichaDeUsuario asignarRoles(String actor, UUID id, Set<UUID> rolIds) {
        var ficha = comoAdmin(() -> gestion.asignarRoles(actor, id, rolIds));
        log.info("usuarios: actor={} accion=asignar_roles usuario={}", actor, id);
        return ficha;
    }

    private static <T> T comoAdmin(Supplier<T> operacion) {
        try {
            return operacion.get();
        } catch (NoEsAdmin e) {
            throw new AccessDeniedException("Hace falta el rol admin de la app admin", e);
        }
    }
}
