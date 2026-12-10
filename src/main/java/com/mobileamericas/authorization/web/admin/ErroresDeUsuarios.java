package com.mobileamericas.authorization.web.admin;

import com.mobileamericas.authorization.application.usuarios.ErrorDeGestion;
import com.mobileamericas.authorization.application.usuarios.ErrorDeGestion.Codigo;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.List;
import java.util.Map;

/**
 * Los errores de {@link UsuariosController} como application/problem+json, en
 * el formato que interpreta la UI del admin ({@code Problema}): title, status,
 * detail en español, {@code codigo} y, en 422, {@code errors[]} con
 * pointer/code/message.
 *
 * Acotado al controlador y por delante de ApiExceptionHandler, que sigue
 * atendiendo todo lo demás: las AccessDeniedException y AuthenticationException
 * (que relanza hacia el ExceptionTranslationFilter), el JSON mal formado, el
 * tipo de contenido no admitido y lo inesperado. Por eso aquí no hay ningún
 * handler genérico.
 */
@RestControllerAdvice(assignableTypes = UsuariosController.class)
@Order(Ordered.HIGHEST_PRECEDENCE)
class ErroresDeUsuarios {

    @ExceptionHandler(ErrorDeGestion.class)
    ProblemDetail errorDeGestion(ErrorDeGestion e) {
        var codigo = e.codigo();
        var detalle = detalleDe(codigo);
        return switch (codigo) {
            case EMAIL_NO_VALIDO -> noValido("/email", codigo.name(), detalle);
            case NOMBRE_NO_VALIDO -> noValido("/nombre", codigo.name(), detalle);
            case ROL_NO_ASIGNABLE -> noValido("/rolIds", codigo.name(), detalle);
            case USUARIO_NO_ENCONTRADO -> problema(HttpStatus.NOT_FOUND, "No encontrado", codigo.name(), detalle);
            case EMAIL_YA_EXISTE, NO_PUEDE_DESACTIVARSE, NO_PUEDE_QUITARSE_ADMIN, ULTIMO_ADMIN ->
                    problema(HttpStatus.CONFLICT, "Conflicto", codigo.name(), detalle);
        };
    }

    @ExceptionHandler(PeticionNoValida.class)
    ProblemDetail peticionNoValida(PeticionNoValida e) {
        return noValido(e.pointer, e.codigo, e.getMessage());
    }

    private static ProblemDetail noValido(String pointer, String codigo, String detalle) {
        var p = problema(HttpStatus.UNPROCESSABLE_CONTENT, "Datos no válidos", codigo, detalle);
        p.setProperty("errors", List.of(Map.of("pointer", pointer, "code", codigo, "message", detalle)));
        return p;
    }

    private static ProblemDetail problema(HttpStatus status, String titulo, String codigo, String detalle) {
        var p = ProblemDetail.forStatusAndDetail(status, detalle);
        p.setTitle(titulo);
        p.setProperty("codigo", codigo);
        return p;
    }

    static String detalleDe(Codigo codigo) {
        return switch (codigo) {
            case EMAIL_NO_VALIDO -> "El correo no tiene forma de correo.";
            case NOMBRE_NO_VALIDO -> "El nombre no puede pasar de 255 caracteres.";
            case EMAIL_YA_EXISTE -> "Ya hay un usuario con ese correo.";
            case USUARIO_NO_ENCONTRADO -> "No existe ese usuario.";
            case ROL_NO_ASIGNABLE -> "Algún rol no existe o es de una aplicación inactiva.";
            case NO_PUEDE_DESACTIVARSE -> "No puedes desactivar tu propio usuario.";
            case NO_PUEDE_QUITARSE_ADMIN -> "No puedes quitarte tu propio rol admin de la aplicación admin.";
            case ULTIMO_ADMIN -> "No se puede dejar la plataforma sin ningún administrador activo.";
        };
    }
}
