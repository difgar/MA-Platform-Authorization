package com.mobileamericas.authorization.application.usuarios;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record FichaDeUsuario(UUID id, String email, String nombre, boolean activo,
                             Instant creado, Instant actualizado, List<RolAsignado> roles) {}
