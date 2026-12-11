# Gestión de usuarios desde el admin — diseño

Fecha: 2026-12-10 · Pedido por difgar · Repos: `MA-Platform-Authorization` (API),
`MA-Platform-UI` (pantallas), `MA-Platform-Admin-API/shared/urlmap` (una regla del balanceador)

## 1. Por qué

Hoy los usuarios y sus roles se gestionan **a mano** con psql por el proxy de Cloud SQL
(`shared/db/asignar-rol.sql`, `shared/db/usuarios.sql`). Es lento, solo lo puede hacer quien
tiene acceso a la base, y el rol `ma_auth` admite solo 6 conexiones, así que con DBeaver abierto
puede no haber sitio. difgar creía que el módulo ya existía. No existe: el diseño de 2026-09-16
(§10) dejó el CRUD para una «fase 3» que nunca se hizo. Lo que sí hay son las tablas y los
permisos `usuarios:*` en el catálogo de la app `admin` (V2).

Éxito = un administrador da de alta a una persona, le asigna roles de cualquiera de las tres
apps y la desactiva desde `admin.mobile-americas.com`, sin tocar la base de datos y sin que
nadie más pueda hacerlo.

## 2. Objetivos, no objetivos y antiobjetivos

**Objetivos**
- Listar usuarios con sus roles, agrupados por app (`admin`, `trafficflow`, `portales` y
  cualquier otra app activa).
- Dar de alta un usuario (correo y nombre).
- Editar el nombre y activar o desactivar.
- Asignar y quitar roles de **todas las apps activas** (decisión de difgar).
- Que cada cambio quede en `auth_audit`, en la misma transacción.
- Que solo lo pueda usar el rol `admin` de la app `admin`.

**No objetivos** (decisión de difgar: solo usuarios y asignaciones)
- Crear, editar o borrar roles, permisos o apps: eso siguen haciéndolo las migraciones.
- Borrar usuarios: se desactivan. Hay claves ajenas y auditoría que dependen de ellos.
- Automatizar el alta de usuarios de prueba en Google: no hay API (ver §6.4).
- Una pantalla para ver la auditoría (queda para después; los datos sí se guardan).

**Antiobjetivos** (fallaría aunque «funcione»)
- **Romper el login.** El auth es el servicio por el que entran las tres UIs. Ningún cambio
  puede alterar el comportamiento de las cadenas de seguridad que ya existen.
- Que alguien sin el rol `admin` pueda cambiar roles, incluida la escalada con un token de otra
  app (§4.2).
- Que un administrador se deje fuera a sí mismo o deje la plataforma sin ningún admin.

## 3. Restricciones

- **Nada de backend nuevo** (decisión de difgar). La API va dentro de `MA-Platform-Authorization`,
  que en Cloud Run siempre tiene una instancia corriendo (mín 1, máx 1).
- La pool del auth se queda en 3 conexiones; el rol `ma_auth` tiene `CONNECTION LIMIT 6`. Las
  escrituras de este módulo son pocas y no justifican cambiarlo.
- Arquitectura del repo: `domain/` y `application/` no importan `org.springframework.*`; lo que
  depende de Spring va en `adapter/` y `web/`.
- **Migraciones:** SQL portable PostgreSQL/MySQL, idempotente, por nombre y nunca por id
  (producción se rehízo a mano el 2026-10-04). `MigracionIT` reaplica cada fichero. Las
  migraciones existentes no se editan, ni siquiera los comentarios: cambiaría el checksum.
- El admin y el auth se despliegan coordinados (memoria «el admin y el authorization server van
  juntos»).
- La UI respeta el estándar de menús común a las tres UIs: iconos sin repetir, títulos de
  grupo con ListSubheader, sin selector de idioma.

## 4. Backend en el auth

### 4.1 Endpoints

Bajo `/authorization-api/v1/admin/**`. Todos devuelven JSON; los errores salen como
`application/problem+json`, en el formato que la UI del admin ya interpreta (`Problema` en
`src/configuracion/api/cliente.ts`: `title`, `status`, `detail`, `errors[]` con
`pointer/code/message` y un `codigo`).

| Método y ruta | Permiso | Qué hace |
|---|---|---|
| `GET /v1/admin/usuarios` | `usuarios:leer` | Todos los usuarios (son pocos: sin paginación) con id, correo, nombre, activo, fechas y sus roles (`{rolId, app, rol}`) |
| `GET /v1/admin/roles` | `usuarios:leer` | Los roles asignables: los de las apps **activas**, con `rolId`, `app`, `rol` y `descripcion`, agrupables por app |
| `POST /v1/admin/usuarios` | `usuarios:crear` | Alta `{email, nombre}`. 201 con el usuario. 409 si el correo ya existe |
| `PATCH /v1/admin/usuarios/{id}` | `usuarios:editar` | `{nombre?, activo?}` |
| `PUT /v1/admin/usuarios/{id}/roles` | `usuarios:editar` | Sustituye **todo** el conjunto de roles por `{rolIds: [...]}`. Una sola fila de auditoría con el antes y el después |

Los nombres exactos de los campos JSON quedan a criterio de quien lo construya, en el estilo de
la Admin-API (español).

Reglas:
- El correo se guarda con `trim` y en minúsculas, igual que hace `UsuarioOidcService` al
  entrar. Solo se valida que tenga forma de correo: **no** se restringe el dominio, porque hay
  usuarios gmail.
- `PUT .../roles` rechaza (422) ids de rol que no existan o que pertenezcan a una app inactiva.
  **Los roles que el usuario ya tenga en apps inactivas se conservan**: la UI no los ve ni los
  manda, y quedan fuera de la sustitución. Así reactivar la app no obliga a reasignarlos.
  *(Decisión de Claude.)*
- **Protecciones** (409 con un `codigo` propio):
  - Nadie puede desactivarse a sí mismo.
  - Nadie puede quitarse su propio rol `admin` de la app `admin`.
  - Ninguna operación puede dejar **cero usuarios activos con el rol `admin` de la app
    `admin`**. Esta regla general cubre también las dos anteriores cuando el actor es el último
    admin; las dos primeras se mantienen porque protegen aunque haya otros admins.
  - «Uno mismo» se identifica por el `email` del token. El access token lleva hoy `sub` = correo
    (comprobarlo en `ClaimsCustomizer` y usar el que corresponda).
- Usuario inexistente: 404.

### 4.2 Seguridad: una cadena propia, sin tocar las existentes

Una **`SecurityFilterChain` nueva** con `securityMatcher("/v1/admin/**")`:
- Sin sesión (`STATELESS`), sin CSRF (es bearer y no cookie), sin `oauth2Login`.
- `oauth2ResourceServer().jwt()` validando el `iss` de este mismo servicio y **`aud` = `admin`**.
  Las autoridades salen del claim `permissions`, sin prefijo.
- `@PreAuthorize("hasAuthority('usuarios:…')")` por endpoint, nunca `hasRole`.
- Su orden tiene que ser menor que el de la cadena de cierre (`@Order(2)`), que si no la
  absorbería con su `anyRequest()`. Entre 1 y 2 no cabe ningún entero, así que irá con `@Order(1)`
  o menos. Eso funciona porque sus rutas no se solapan con `/oauth2/**`, `/.well-known/**` ni
  actuator. Las tres cadenas existentes no se tocan; un test verifica que
  `/authorization-api/v1/admin/**` lo atiende la cadena nueva y no la de cierre.

Son los dos **criterios de entrada** del diseño de 2026-09-16 (§10), que pasan a ser
requisitos con su test:
1. **Ligar `aud` al endpoint.** Las autoridades no están cualificadas por app: un token de
   `trafficflow` o de `portales` con un permiso que se llame igual no puede servir aquí.
   Test: un token válido con `aud: trafficflow` que incluya `usuarios:editar` recibe 401 o 403,
   nunca 2xx.
2. **Un acceso denegado da 403 y no 500.** `ApiExceptionHandler` vuelve a lanzar la
   `AccessDeniedException`; hay que probarlo con un token de `admin` sin el permiso (por ejemplo
   uno que solo tenga `apps:leer`, como `admin_user`).

Tests mínimos de la cadena: 401 sin token; 401 con un token de otro emisor o caducado; 403 con
`admin_user`; 403 con un token de otra app; 2xx con el rol `admin`. Y **todas las pruebas de
integración existentes del login** (`LoginIT`, `FlujoCompletoIT`, `DescubrimientoIT`,
`ActuatorSecurityIT`, etc.) deben seguir pasando sin cambios.

**Quién tiene acceso: el permiso no basta. Además se exige el rol `admin`, comprobado en la
base de datos en cada petición.** *(Decisión de Claude, a partir de la revisión del diseño.)*

El permiso solo no cierra la puerta, por dos motivos:
1. **Los comodines de lectura y edición.** V2 crea en la app `admin` los roles `support`
   (`*:leer`, `*:editar`) y `analyst` (`*:leer`). Como el comodín se expande contra el catálogo,
   que incluye `usuarios`, `support` recibiría `usuarios:editar` y podría darse a sí mismo
   `admin · admin`. En producción `support` no existía el 2026-10-29 (comentario de V12), pero
   eso no está garantizado para siempre, y en cualquier base creada desde cero sí existen.
   `configurador`, `soporte` y `admin_user` no son problema: V10, V11 y V12 les dan permisos
   concretos.
2. **Los tokens siguen valiendo después de quitar el rol.** A un admin desactivado o degradado
   le queda `usuarios:editar` en el token hasta 2 h, tiempo de sobra para devolverse el rol.

Por eso cada petición a `/v1/admin/**`, de lectura o de escritura, pasa dos comprobaciones:
- `@PreAuthorize` por permiso, como pide el diseño de 2026-09-16, que es la primera barrera.
- **El usuario del token (`sub`) existe, está activo y tiene hoy el rol `admin` de la app
  `admin`.** Se consulta en la base, en la misma transacción que la operación. Si no se cumple,
  la respuesta es 403.

Así el requisito de difgar, «solo para el rol Admin», se cumple literalmente, y quitarle el rol a
alguien le corta este módulo al instante, no a las 2 h. El coste es una consulta más por
petición, que con este volumen no importa. No hace falta ningún rol nuevo.

Tests: un token con `usuarios:editar` de un usuario **sin** `admin · admin` (por ejemplo, con el
rol `support` de V2) recibe 403. Un admin desactivado en la base con el token todavía vigente
recibe 403.

### 4.3 Migración V16 (idempotente)

`V16__catalogo_gestion_usuarios.sql`: asegura que el catálogo de la app `admin` tenga
`usuarios:crear`, `usuarios:leer` y `usuarios:editar`. V2 los trae en una base nueva, pero
producción se rehízo a mano y **no consta que los tenga**. Se insertan por nombre, solo si
faltan, y no se asignan a ningún rol: el `*:*` de `admin` los recibe solo. Si producción ya los
tiene, la migración no hace nada.

Antes de desplegar, comprobarlo en producción con una consulta de solo lectura (anotarlo en el
plan).

### 4.4 Auditoría

Cada escritura inserta en `auth_audit` (tabla de V1) **en la misma transacción**:
- `actor_email`: el correo del token.
- `action`: `crear`, `editar` o `asignar_roles`.
- `entity`: `usuario`.
- `entity_id`: el id del usuario.
- `payload`: JSON con el antes y el después.

Además, una línea de log estructurado con los mismos datos, como hace la Admin-API.

### 4.5 Persistencia

Hoy `UserRepository` solo tiene `findByEmail`. Hay que ampliar el puerto (listar, buscar por
id, guardar, sustituir roles, contar admins activos) y su adaptador JPA. Los detalles quedan a
criterio de quien lo construya, dentro de la arquitectura por puertos del repo.

## 5. Enrutado: mismo origen que el resto del admin

**Decisión de Claude** (no la tomó difgar): la UI llama a
`https://admin.mobile-americas.com/authorization-api/v1/admin/...`, en el **mismo origen** que
`/config-api` y `/support-api`. Así no hay que tocar el CORS del auth, cuya lista de cabeceras
permitidas ni siquiera incluye `Authorization`.

- Producción: una `routeRule` más en el matcher `ma-platform-admin` del url-map compartido
  (`MA-Platform-Admin-API/shared/urlmap/admin.yaml`, y su `admin-tests.yaml`):
  `prefixMatch: /authorization-api/v1/admin/` → backend `ma-authorization-be`, sin reescribir la
  ruta (el context path del auth ya es `/authorization-api`). Es un cambio manual y aditivo,
  como los anteriores (Terraform no gestiona el balanceador). El backend ya tiene la política
  de Cloud Armor `ma-admin-auth`, la misma que la Admin-API.
- Local: en `vite.config.ts`, `'/authorization-api/v1/admin': 'http://localhost:18081'` (el
  puerto de desarrollo del auth).

## 6. UI en `MA-Platform-UI`

### 6.1 Dónde aparece

- Un módulo nuevo `src/usuarios/` (mismo esquema que `src/soporte/`: `api/`, `pantallas/`,
  `componentes/`, `permisos.ts`, `secciones.tsx`, `RutasDeUsuarios.tsx`).
- Un grupo nuevo en `gruposPropios` (`src/modulos.ts`), que lo añade a la vez a la card del
  inicio y al menú lateral. Card: «Usuarios — Altas, roles y acceso a las aplicaciones». Se
  muestra **solo con `usuarios:leer`**.
- Ruta `/usuarios`.
- Icono `ManageAccounts`: no lo usa ninguna de las tres UIs (`AdminPanelSettings` ya es
  «Accesos» en Portales). Hay que respetar el estándar de menús.

### 6.2 Pantallas

- **Lista:** correo, nombre, estado (activo/inactivo) y roles en chips (`app · rol`). Con
  buscador por correo o nombre y filtro de activos. El botón «Nuevo usuario» se muestra solo con
  `usuarios:crear`.
- **Ficha del usuario** (página o diálogo, a criterio de quien lo construya):
  - Nombre editable.
  - Interruptor de activo.
  - Roles agrupados por app: casillas con el nombre y la descripción del rol.
  - Un solo «Guardar roles», que manda el `PUT` con el conjunto completo.
  - Todo lo editable se muestra solo con `usuarios:editar`.
- **Alta:** correo y nombre. Después se abre la ficha para asignar roles.
- Las protecciones de §4.1 también se reflejan en la UI (sin el interruptor de activo ni la
  casilla de `admin · admin` para uno mismo), pero **quien manda es la API**. La UI muestra el
  `detail` del 409 cuando llega.

### 6.3 Avisos fijos en la pantalla

- «Los cambios de roles se aplican cuando la persona vuelve a entrar» (el rol entra en el
  siguiente token; el access token dura 2 h).
- «Desactivar impide volver a entrar, pero una sesión ya abierta sigue funcionando hasta que
  caduque (hasta 2 h).» Es una limitación aceptada: no se revocan tokens.

### 6.4 Cuentas externas a Google

El login de Google sigue en modo «Prueba». Las cuentas `@mobile-americas.com` entran solas; las
demás (gmail u otros dominios) **también hay que añadirlas a mano** como usuarios de prueba en
Google Auth Platform → Público. Al dar de alta un correo que no sea `@mobile-americas.com`, el
formulario lo avisa con un texto claro. Ese paso no se puede automatizar.

### 6.5 Pruebas de la UI

Las del estilo del repo (Vitest y Testing Library), con la lección ya aprendida: un test de
doble clic tiene que **forzar la carrera** (dos `fireEvent.click` síncronos en `act()`) y
comprobar que falla sin la guarda.

## 7. Despliegue y vuelta atrás

1. Comprobación en producción, de solo lectura:
   - el catálogo `usuarios:*` de la app `admin`;
   - quién tiene el rol `admin`;
   - qué apps están activas: si `fgf` sigue activa, sus roles saldrían como asignables y hay que
     consultarlo con difgar antes de seguir;
   - qué roles de la app `admin` llevan comodín (`support`, `analyst`) y quién los tiene.

   La comprobación en base de §4.2 hace que estos roles no puedan entrar al módulo aunque
   existan. Aun así, conviene saberlo.
2. **Auth:** `scripts/construir-imagen.sh` y después `terraform plan/apply` (aplica V16).
   Verificar el login en `admin.`, `traffic.` y `portales.` antes de seguir. Vuelta atrás: la
   revisión anterior de Cloud Run. V16 solo añade filas y no estorba.
3. **url-map:** la regla nueva con el `apply.sh` de `shared/urlmap`, más sus tests. Vuelta
   atrás: aplicar el yaml anterior.
4. **UI:** tag `prod-v0.2.x` (siguiente libre). Vuelta atrás: el trigger con el tag anterior.
5. Prueba en producción con difgar: alta de un usuario de prueba, asignarle un rol, entrar con
   él, desactivarlo y comprobar que ya no entra.

Flujo de los repos: PR a `develop` y fusión con squash; en el auth y en el admin, después
`develop` → `master`.

## 8. A criterio de quien lo construya

- El cliente de la UI (`src/configuracion/api/cliente.ts`) no tiene `PUT` y manda los `PATCH`
  como `application/merge-patch+json`. Hay que ampliar el cliente, hacer que el auth acepte ese
  tipo, o las dos cosas.
- Los nombres de clases y de campos JSON, siguiendo las convenciones del repo.
- La forma exacta de la ficha: página propia o diálogo.
- Si la lista ordena por correo o por fecha de alta (por defecto, por correo).
- Cómo se resuelve la condición «último admin» frente a dos peticiones simultáneas. Basta un
  bloqueo pesimista sobre las filas implicadas o un nivel de aislamiento adecuado; son dos
  administradores como mucho.
