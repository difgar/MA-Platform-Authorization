package com.mobileamericas.authorization.web.admin;

/** Un campo del cuerpo que la capa web rechaza antes de llegar a la gestión (422). */
class PeticionNoValida extends RuntimeException {

    final String pointer;
    final String codigo;

    PeticionNoValida(String pointer, String codigo, String mensaje) {
        super(mensaje);
        this.pointer = pointer;
        this.codigo = codigo;
    }
}
