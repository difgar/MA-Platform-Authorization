-- La gestion de usuarios del admin (2026-12-10): asegura en el catalogo de la app 'admin' los tres
-- permisos que comprueba la API de usuarios de este servidor (spec:
-- docs/superpowers/specs/2026-12-10-gestion-de-usuarios-design.md, 4.3).
--
--   usuarios:crear   dar de alta a una persona
--   usuarios:leer    listar y consultar personas
--   usuarios:editar  cambiar sus datos, sus roles y su estado
--
-- En una base nueva ya existen desde V2. Produccion se rehizo a mano (ver V9..V12) y no hay
-- garantia de que esten; esta migracion los asegura en cualquier base.
--
-- NO se asignan a ningun rol: el 'admin' ('*:*') los recibe solo, porque AccessGrant expande
-- RECURSOS x VERBOS y no filas. Dar usuarios:* a otro rol sigue siendo una decision aparte.
--
-- POR NOMBRE Y NO POR ID, y la sentencia solo actua si falta lo que crea, igual que V9..V12.
-- SQL portable entre PostgreSQL y MySQL. MigracionIT reaplica este fichero entero para comprobar
-- que una segunda pasada no cambia nada.

INSERT INTO auth_permission (id, app_id, resource, verb, description, created_at)
SELECT n.id, a.id, n.resource, n.verb, NULL, TIMESTAMP '2026-12-10 00:00:00'
  FROM auth_app a
  JOIN (          SELECT 'b0000000-0000-4000-8000-000000000220' AS id, 'usuarios' AS resource, 'crear'  AS verb
        UNION ALL SELECT 'b0000000-0000-4000-8000-000000000221', 'usuarios', 'leer'
        UNION ALL SELECT 'b0000000-0000-4000-8000-000000000222', 'usuarios', 'editar'
       ) n ON 1 = 1
 WHERE a.name = 'admin'
   AND NOT EXISTS (SELECT 1 FROM auth_permission p
                    WHERE p.app_id = a.id AND p.resource = n.resource AND p.verb = n.verb);
