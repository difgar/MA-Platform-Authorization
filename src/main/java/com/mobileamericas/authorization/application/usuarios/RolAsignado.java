package com.mobileamericas.authorization.application.usuarios;

import java.util.UUID;

public record RolAsignado(UUID rolId, String app, String rol) {}
