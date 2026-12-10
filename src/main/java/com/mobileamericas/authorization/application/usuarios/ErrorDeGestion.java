package com.mobileamericas.authorization.application.usuarios;

public class ErrorDeGestion extends RuntimeException {

    public enum Codigo {
        EMAIL_NO_VALIDO, NOMBRE_NO_VALIDO, EMAIL_YA_EXISTE, USUARIO_NO_ENCONTRADO,
        ROL_NO_ASIGNABLE, NO_PUEDE_DESACTIVARSE, NO_PUEDE_QUITARSE_ADMIN, ULTIMO_ADMIN
    }

    private final Codigo codigo;

    public ErrorDeGestion(Codigo codigo) {
        super(codigo.name());
        this.codigo = codigo;
    }

    public Codigo codigo() {
        return codigo;
    }
}
