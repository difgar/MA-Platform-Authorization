package com.mobileamericas.authorization.application.usuarios;

/** El actor no es un admin activo; la web lo traduce a 403. */
public class NoEsAdmin extends RuntimeException {
    public NoEsAdmin() {
        super("El actor no es un administrador activo");
    }
}
