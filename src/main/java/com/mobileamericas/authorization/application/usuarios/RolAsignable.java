package com.mobileamericas.authorization.application.usuarios;

import java.util.UUID;

public record RolAsignable(UUID rolId, String app, String rol, String descripcion) {}
