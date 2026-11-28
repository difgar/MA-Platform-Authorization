-- Permisos del motor de agentes de IA de los portales (2026-11-27): el admin de portales
-- configura al agente de cada portal y su base de conocimiento.
--
-- Seis permisos nuevos '<recurso>:<verbo>' en la app 'portales', los que comprobara MA-Portal-API
-- en el perfil admin:
--   agentes l/e, conocimiento c/l/e/b             (c=crear l=leer e=editar b=borrar)
-- 'borrar' = ARCHIVAR, como en V13: ningun codigo del admin borra filas.
--
-- Quien los recibe (sin comodin, como V13: las concesiones son filas concretas):
--   portales_configuracion : los seis (configura el agente y gestiona el conocimiento).
--   portales_contenidos    : agentes:leer y los cuatro de conocimiento (alimenta la base de
--                            conocimiento con el dia a dia, pero no cambia la configuracion del agente).
--
-- POR NOMBRE Y NO POR ID, y cada sentencia solo actua si falta lo que crea, igual que V9..V14:
-- produccion se rehizo a mano con ids aleatorios. SQL portable entre PostgreSQL y MySQL.
-- MigracionIT reaplica este fichero entero para comprobar que una segunda pasada no cambia nada.

-- 1. El catalogo.
INSERT INTO auth_permission (id, app_id, resource, verb, description, created_at)
SELECT n.id, a.id, n.resource, n.verb, NULL, TIMESTAMP '2026-11-27 00:00:00'
  FROM auth_app a
  JOIN (          SELECT 'b0000000-0000-4000-8000-00000000031a' AS id, 'agentes' AS resource, 'leer' AS verb
        UNION ALL SELECT 'b0000000-0000-4000-8000-00000000031b', 'agentes', 'editar'
        UNION ALL SELECT 'b0000000-0000-4000-8000-00000000031c', 'conocimiento', 'crear'
        UNION ALL SELECT 'b0000000-0000-4000-8000-00000000031d', 'conocimiento', 'leer'
        UNION ALL SELECT 'b0000000-0000-4000-8000-00000000031e', 'conocimiento', 'editar'
        UNION ALL SELECT 'b0000000-0000-4000-8000-00000000031f', 'conocimiento', 'borrar'
       ) n ON 1 = 1
 WHERE a.name = 'portales'
   AND NOT EXISTS (SELECT 1 FROM auth_permission p
                    WHERE p.app_id = a.id AND p.resource = n.resource AND p.verb = n.verb);

-- 2. Concedidos a portales_configuracion: los seis.
INSERT INTO auth_role_permission (role_id, permission_id)
SELECT r.id, p.id
  FROM auth_role r
  JOIN auth_app a ON a.id = r.app_id
  JOIN auth_permission p ON p.app_id = a.id
 WHERE a.name = 'portales'
   AND r.name = 'portales_configuracion'
   AND ((p.resource = 'agentes' AND p.verb IN ('leer', 'editar'))
     OR (p.resource = 'conocimiento' AND p.verb IN ('crear', 'leer', 'editar', 'borrar')))
   AND NOT EXISTS (SELECT 1 FROM auth_role_permission x WHERE x.role_id = r.id AND x.permission_id = p.id);

-- 3. Concedidos a portales_contenidos: agentes:leer y conocimiento completo.
INSERT INTO auth_role_permission (role_id, permission_id)
SELECT r.id, p.id
  FROM auth_role r
  JOIN auth_app a ON a.id = r.app_id
  JOIN auth_permission p ON p.app_id = a.id
 WHERE a.name = 'portales'
   AND r.name = 'portales_contenidos'
   AND ((p.resource = 'agentes' AND p.verb = 'leer')
     OR (p.resource = 'conocimiento' AND p.verb IN ('crear', 'leer', 'editar', 'borrar')))
   AND NOT EXISTS (SELECT 1 FROM auth_role_permission x WHERE x.role_id = r.id AND x.permission_id = p.id);
