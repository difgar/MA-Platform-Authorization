-- Ultimo login de cada persona (pedido de difgar, 2026-12-10): lo muestra la lista de usuarios del
-- admin. Lo escribe UsuarioOidcService en cada login correcto con Google (no en cada token ni en
-- cada refresco: la sesion SSO dura 12 h deslizantes y eso no es "entrar").
--
-- NULL = no ha entrado desde que existe la columna. No se rellena con datos viejos: hasta hoy el
-- unico rastro de los logins era una linea de log.
--
-- Columna aparte y no updated_at: updated_at es la ultima EDICION de la ficha, y un login no lo es.
-- SQL portable entre PostgreSQL y MySQL.

ALTER TABLE auth_user ADD COLUMN last_login_at TIMESTAMP(6) NULL;
