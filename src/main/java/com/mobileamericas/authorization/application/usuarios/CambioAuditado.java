package com.mobileamericas.authorization.application.usuarios;

import java.util.UUID;

/** {@code accion}: crear | editar | asignar_roles. {@code antes} es null al crear. */
public record CambioAuditado(String actorEmail, String accion, UUID usuarioId,
                             FichaDeUsuario antes, FichaDeUsuario despues) {}
