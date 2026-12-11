package com.mobileamericas.authorization.application.usuarios;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** {@code ultimoLogin} es null si la persona no ha entrado desde que se guarda (V17). */
public record FichaDeUsuario(UUID id, String email, String nombre, boolean activo,
                             Instant creado, Instant actualizado, Instant ultimoLogin,
                             List<RolAsignado> roles) {}
