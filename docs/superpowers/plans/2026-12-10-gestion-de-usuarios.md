# Gestión de usuarios desde el admin — plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** que un administrador gestione usuarios y sus roles de todas las apps desde `admin.mobile-americas.com`, con la API dentro del servicio de auth.

**Architecture:** el auth suma una cadena de seguridad propia (sin sesión, con bearer y `aud=admin`) para `/v1/admin/**`. Detrás van un servicio de aplicación sin Spring con las reglas, un adaptador JDBC sobre `ma_auth` y la auditoría en `auth_audit`. El admin (`MA-Platform-UI`) suma un módulo `src/usuarios/` que llama por el mismo origen (`/authorization-api/v1/admin`), enrutado al auth por una regla del url-map.

**Tech Stack:** Spring Boot 4.1 / Spring Security 7 / Java 25 / Gradle 9 / Testcontainers (MySQL 8 y PostgreSQL 17) · React + MUI 9 + TanStack Query + Vitest + MSW.

**Spec:** `docs/superpowers/specs/2026-12-10-gestion-de-usuarios-design.md` (léase junto con este plan).

## Global Constraints

- `domain/` y `application/` no importan `org.springframework.*`. Spring vive en `adapter/`, `web/` y `config/`.
- Migraciones: SQL portable PostgreSQL/MySQL (sin `||` ni funciones de uuid), idempotente, **por nombre y nunca por id**. No se editan las migraciones existentes, ni siquiera los comentarios.
- Las cadenas de seguridad existentes (`actuatorFilterChain` @Order(0), `authorizationServerFilterChain` @Order(1), `filterChain` @Order(2)) **no se modifican**.
- Permisos: `usuarios:leer` (lecturas), `usuarios:crear` (alta), `usuarios:editar` (editar y roles). Además, el actor (`sub` del token = correo) tiene que ser un usuario activo con el rol `admin` de la app `admin`, comprobado en la base en cada petición.
- Correo: `trim` y en minúsculas, con forma de correo, sin restricción de dominio.
- Códigos de error (`codigo` en el problem+json): `EMAIL_NO_VALIDO` 422, `NOMBRE_NO_VALIDO` 422, `EMAIL_YA_EXISTE` 409, `USUARIO_NO_ENCONTRADO` 404, `ROL_NO_ASIGNABLE` 422, `NO_PUEDE_DESACTIVARSE` 409, `NO_PUEDE_QUITARSE_ADMIN` 409, `ULTIMO_ADMIN` 409.
- La UI va en español fijo, con el estándar de menús de las tres UIs. Icono del módulo: `ManageAccounts`.
- Pool del auth: 3 conexiones (sin cambios).
- Ramas: `feat/gestion-usuarios` desde `origin/develop` en cada repo. PR a `develop`, fusión con squash, y después `develop` → `master`.
- Commits con las líneas de atribución de la sesión.

## Review Focus

1. **Dos administradores guardando a la vez**: una petición quita el rol `admin` a A y otra quita el suyo a B. Debe quedar al menos un admin activo; la segunda recibe 403 (ya no es admin) o `ULTIMO_ADMIN`. → test en la Tarea 3 (dos hilos).
2. **Un correo con mayúsculas o espacios** (`" Ana@Mobile-Americas.com "`) se guarda como `ana@mobile-americas.com`, y un segundo alta con otra capitalización da `EMAIL_YA_EXISTE`. → Tarea 2 (unitario) y Tarea 4 (IT).
3. **`PUT .../roles` con lista vacía**: quita todos los roles de apps activas y conserva los de apps inactivas. Si el usuario es el actor y tenía `admin · admin`, da `NO_PUEDE_QUITARSE_ADMIN`. → Tarea 2.
4. **Un id de rol duplicado en `rolIds`** se trata como uno solo, sin 500 por clave duplicada. → Tarea 3.
5. **Token del admin vigente tras quitarle el rol en la base**: la siguiente petición da 403. → Tarea 4.

---

## Parte 1 — `MA-Platform-Authorization`

### Task 1: V16, catálogo `usuarios:*` de la app `admin`

**Files:**
- Create: `src/main/resources/db/migration/V16__catalogo_gestion_usuarios.sql`
- Modify: `src/integrationTest/java/com/mobileamericas/authorization/MigracionIT.java` (añadir V16 a la reaplicación y un test)

**Interfaces:**
- Produces: las filas `admin/usuarios/{crear,leer,editar}` en `auth_permission`, aseguradas en cualquier base.

- [ ] **Step 1: Test que falla** en `MigracionIT`: `v16_asegura_el_catalogo_de_usuarios_aunque_falte`. Borrar las tres filas `usuarios:{crear,leer,editar}` de la app `admin` (y sus `auth_role_permission`, si las hubiera), aplicar V16 y comprobar que existen las tres. Reaplicar V16 y comprobar que el recuento de `auth_permission` no cambia. Añadir V16 a la lista de ficheros que el test de idempotencia reaplica, como V9 a V15.
- [ ] **Step 2:** `./gradlew integrationTest --tests '*Migracion*'` → FAIL (falta el fichero).
- [ ] **Step 3:** escribir V16 con el patrón de V12: `INSERT ... SELECT ... FROM auth_app a JOIN (UNION ALL ...) n ON 1 = 1 WHERE a.name = 'admin' AND NOT EXISTS (...)`. Ids `b0000000-0000-4000-8000-000000000220`..`222`, `created_at TIMESTAMP '2026-12-10 00:00:00'`, sin asignarlos a ningún rol. Cabecera explicando el porqué (producción se rehízo a mano; el `*:*` de `admin` los recibe solo).
- [ ] **Step 4:** el mismo comando → PASS en MySQL y PostgreSQL.
- [ ] **Step 5:** commit `feat(db): V16 asegura el catálogo usuarios:* de la app admin`.

### Task 2: Servicio de aplicación `GestionDeUsuarios` (sin Spring)

**Files:**
- Create en `src/main/java/com/mobileamericas/authorization/application/usuarios/`: `GestionDeUsuarios.java`, `AdministracionDeUsuarios.java` (puerto), `FichaDeUsuario.java`, `RolAsignado.java`, `RolAsignable.java`, `CambioAuditado.java`, `ErrorDeGestion.java` (con sus subclases, o un `enum Codigo` y una sola excepción)
- Test: `src/test/java/com/mobileamericas/authorization/application/usuarios/GestionDeUsuariosTest.java` (con un puerto falso en memoria en el propio test)

**Interfaces:**
- Produces:
  ```java
  public record RolAsignado(UUID rolId, String app, String rol) {}
  public record RolAsignable(UUID rolId, String app, String rol, String descripcion) {}
  public record FichaDeUsuario(UUID id, String email, String nombre, boolean activo,
                               Instant creado, Instant actualizado, List<RolAsignado> roles) {}
  public record CambioAuditado(String actorEmail, String accion, UUID usuarioId,
                               FichaDeUsuario antes, FichaDeUsuario despues) {}  // accion: crear|editar|asignar_roles

  public interface AdministracionDeUsuarios {
      void bloquearEscrituras();                       // serializa las escrituras (Tarea 3)
      boolean esAdminActivo(String email);             // activo y con el rol admin de la app admin
      List<FichaDeUsuario> listar();                   // ordenado por email
      Optional<FichaDeUsuario> buscar(UUID id);
      boolean existeEmail(String email);
      List<RolAsignable> rolesAsignables();            // solo apps activas, ordenado por app y rol
      UUID rolAdminDelAdmin();
      long contarAdminsActivos();                      // usuarios activos con rolAdminDelAdmin
      void insertar(UUID id, String email, String nombre, Instant ahora);
      void actualizar(UUID id, String nombre, boolean activo, Instant ahora);
      void sustituirRolesDeAppsActivas(UUID id, Set<UUID> rolIds); // no toca los de apps inactivas
      void auditar(CambioAuditado cambio, Instant ahora);
  }

  public final class GestionDeUsuarios {
      public GestionDeUsuarios(AdministracionDeUsuarios repo, Clock reloj, Supplier<UUID> ids)
      public List<FichaDeUsuario> listar(String actor)
      public List<RolAsignable> roles(String actor)
      public FichaDeUsuario crear(String actor, String email, String nombre)
      public FichaDeUsuario editar(String actor, UUID id, Optional<String> nombre, Optional<Boolean> activo)
      public FichaDeUsuario asignarRoles(String actor, UUID id, Set<UUID> rolIds)
  }
  ```
  Errores: `ErrorDeGestion` (RuntimeException) con `Codigo codigo()`, donde `Codigo` es `EMAIL_NO_VALIDO, NOMBRE_NO_VALIDO, EMAIL_YA_EXISTE, USUARIO_NO_ENCONTRADO, ROL_NO_ASIGNABLE, NO_PUEDE_DESACTIVARSE, NO_PUEDE_QUITARSE_ADMIN, ULTIMO_ADMIN`, más `NoEsAdmin` (RuntimeException aparte, que la web traduce a 403).

Reglas (del spec §4.1 y §4.2):
- Las lecturas empiezan con `exigirAdmin(actor)`: si `!repo.esAdminActivo(actor)`, lanza `NoEsAdmin`. El actor también se normaliza (trim y minúsculas).
- Las escrituras empiezan con `repo.bloquearEscrituras()` y **después** llaman a `exigirAdmin(actor)` y leen el estado que validan. Así un admin degradado por una escritura concurrente ya no pasa.
- `crear`: email normalizado; regex `^[^@\s]+@[^@\s]+\.[^@\s]+$`, si no, `EMAIL_NO_VALIDO`; si `existeEmail`, `EMAIL_YA_EXISTE`. El nombre se recorta, vacío pasa a `null`, y uno de más de 255 caracteres da `NOMBRE_NO_VALIDO`. El usuario se crea **activo y sin roles**.
- `editar`: si `activo == false` y el usuario es el actor, `NO_PUEDE_DESACTIVARSE`. Si desactivarlo deja `contarAdminsActivos()` en 0, `ULTIMO_ADMIN`.
- `asignarRoles`: un id fuera de `rolesAsignables()` da `ROL_NO_ASIGNABLE`. Si el usuario es el actor y el conjunto quita `rolAdminDelAdmin`, `NO_PUEDE_QUITARSE_ADMIN`. Si el resultado deja 0 admins activos, `ULTIMO_ADMIN`.
- Cada escritura llama a `auditar` con el antes y el después (en `crear`, el antes es `null`).
- `USUARIO_NO_ENCONTRADO` si `buscar` viene vacío.

- [ ] **Step 1: Tests que fallan.** Con el falso en memoria sembrado con: `admin@x.com` (activo, admin·admin), `otro@x.com` (activo, sin roles) y la app inactiva `vieja` con un rol que `otro` tiene. Tests:
  `un_actor_que_no_es_admin_activo_no_puede_ni_listar` (NoEsAdmin),
  `crear_normaliza_el_email` (`" Ana@X.com "` → `ana@x.com`),
  `crear_rechaza_email_sin_forma` (`"ana"` → EMAIL_NO_VALIDO),
  `crear_rechaza_email_existente_con_otra_capitalizacion` (`"OTRO@x.com"` → EMAIL_YA_EXISTE),
  `crear_deja_el_usuario_activo_sin_roles_y_audita_crear`,
  `no_puede_desactivarse_a_si_mismo`,
  `no_puede_quitarse_su_rol_admin`,
  `desactivar_a_otro_admin_esta_permitido_si_queda_alguno` (con `b@x.com` también admin, el actor `admin@x.com` lo desactiva → OK), `ultimo_admin_si_el_recuento_quedaria_en_cero` (el falso permite forzar el recuento de admins activos a 1; desactivar a ese admin → `ULTIMO_ADMIN`), `crear_rechaza_nombre_de_mas_de_255`, `exigir_admin_se_comprueba_despues_del_bloqueo` (en las escrituras, `bloquearEscrituras` va antes que `esAdminActivo`),
  `asignar_roles_rechaza_un_rol_de_app_inactiva`,
  `asignar_roles_vacio_conserva_los_de_apps_inactivas`,
  `asignar_roles_audita_antes_y_despues`,
  `las_escrituras_bloquean_antes_de_validar` (el falso registra el orden de llamadas: `bloquearEscrituras` va antes de `contarAdminsActivos` y de `existeEmail`).
- [ ] **Step 2:** `./gradlew test --tests '*GestionDeUsuariosTest'` → FAIL (no compila).
- [ ] **Step 3:** implementar los records, el puerto y `GestionDeUsuarios`.
- [ ] **Step 4:** el mismo comando → PASS. Si existe un test de arquitectura que vigile los imports de Spring en `application/`, comprobar que pasa con `./gradlew test`.
- [ ] **Step 5:** commit `feat(usuarios): reglas de la gestión de usuarios (sin Spring)`.

### Task 3: Adaptador JDBC `AdministracionDeUsuariosJdbc`

**Files:**
- Create: `src/main/java/com/mobileamericas/authorization/adapter/persistence/AdministracionDeUsuariosJdbc.java` (`@Repository`, con `JdbcClient` y SQL portable)
- Create: `src/main/java/com/mobileamericas/authorization/config/UsuariosConfig.java` (`@Bean GestionDeUsuarios` con `Clock.systemUTC()` y `UUID::randomUUID`)
- Test: `src/integrationTest/java/com/mobileamericas/authorization/adapter/persistence/AdministracionDeUsuariosIT.java`, más `...MySqlIT` y `...PostgresIT` (mismo patrón que `RepositoriosIT`)

**Interfaces:**
- Consumes: `AdministracionDeUsuarios` (Tarea 2).
- Produces: el bean `GestionDeUsuarios`, que usa la Tarea 4.

Decisiones:
- `bloquearEscrituras()`: `SELECT r.id FROM auth_role r JOIN auth_app a ON a.id = r.app_id WHERE a.name = 'admin' AND r.name = 'admin' FOR UPDATE`. Funciona igual en los dos motores y serializa todas las escrituras de este módulo. Exige transacción (la abre la Tarea 4).
- `sustituirRolesDeAppsActivas`: `DELETE FROM auth_user_role WHERE user_id = ? AND role_id IN (SELECT r.id FROM auth_role r JOIN auth_app a ON a.id = r.app_id WHERE a.active = TRUE)`, seguido de un `INSERT` por cada id del `Set` (los duplicados ya se eliminan al ser un `Set`).
- `auditar`: `INSERT INTO auth_audit (id, actor_email, action, entity, entity_id, payload, created_at)` con `entity = 'usuario'` y `payload` como JSON `{"antes":…,"despues":…}`, serializado con el `ObjectMapper` del contexto (Jackson 3, `tools.jackson`).
- Los UUID van como `VARCHAR(36)` (`toString()` / `UUID.fromString`).

- [ ] **Step 1: Tests que fallan**, en las dos bases y sobre la siembra de V2 y V10 a V16:
  `lista_con_roles_y_nombre_de_app`,
  `roles_asignables_excluye_apps_inactivas` (desactivar `fgf` en el test y comprobar que sus roles desaparecen),
  `es_admin_activo_solo_con_admin_del_admin` (`usuario1@pendiente.local` sí; `usuario2@pendiente.local`, analyst·admin y admin·fgf, no),
  `sustituir_conserva_roles_de_apps_inactivas`,
  `contar_admins_activos_ignora_inactivos`,
  `auditar_escribe_una_fila_con_payload_json`,
  `dos_escrituras_concurrentes_no_dejan_cero_admins`. Este último usa `TransactionTemplate` y dos hilos con `CountDownLatch`; usa el bean `GestionDeUsuarios` real, con dos admins activos que se quitan el rol el uno al otro. Uno termina bien y el otro falla con `NoEsAdmin` (ya no es admin cuando le toca el bloqueo) o con `ULTIMO_ADMIN`. Al final, `contarAdminsActivos() == 1`.
- [ ] **Step 2:** `./gradlew integrationTest --tests '*AdministracionDeUsuarios*'` → FAIL.
- [ ] **Step 3:** implementar el adaptador y `UsuariosConfig`.
- [ ] **Step 4:** el mismo comando → PASS en las dos bases.
- [ ] **Step 5:** commit `feat(usuarios): persistencia JDBC y auditoría de la gestión de usuarios`.

### Task 4: Cadena de seguridad `/v1/admin/**` y controlador

**Files:**
- Create: `src/main/java/com/mobileamericas/authorization/web/security/AdminApiSecurityConfig.java`
- Create: `src/main/java/com/mobileamericas/authorization/web/admin/UsuariosController.java`
- Create: `src/main/java/com/mobileamericas/authorization/web/admin/OperacionesDeUsuarios.java` (`@Service @Transactional`, que delega en `GestionDeUsuarios`; la transacción vive aquí porque `application/` no puede usar Spring)
- Create: `src/main/java/com/mobileamericas/authorization/web/admin/ErroresDeUsuarios.java` (`@RestControllerAdvice(assignableTypes = UsuariosController.class)` con `@Order(Ordered.HIGHEST_PRECEDENCE)`)
- Modify: `src/integrationTest/java/com/mobileamericas/authorization/oauth/BaseOauthIT.java` (subir desde `FlujoCompletoIT`, sin cambios, `tokenPara`, `tokensDe`, `canjear`, `generarVerifier`, `retoDe`, `extraerCodigo` y lo que arrastren)
- Modify: `src/integrationTest/java/com/mobileamericas/authorization/oauth/FlujoCompletoIT.java` (quitar lo que se subió)
- Test: `src/integrationTest/java/com/mobileamericas/authorization/admin/UsuariosApiIT.java`, más `...MySqlIT` y `...PostgresIT`

**Interfaces:**
- Consumes: el bean `GestionDeUsuarios` (Tarea 3).
- Produces (contrato que usa la UI, Tarea 6). Base `/authorization-api/v1/admin`:
  - `GET /usuarios` → `200 [{id, email, nombre, activo, creado, actualizado, roles:[{rolId, app, rol}]}]`
  - `GET /roles` → `200 [{rolId, app, rol, descripcion}]`
  - `POST /usuarios` `{email, nombre}` → `201` con la ficha y `Location`
  - `PATCH /usuarios/{id}` `{nombre?, activo?}`. Acepta `application/merge-patch+json` **y** `application/json`. → `200` con la ficha
  - `PUT /usuarios/{id}/roles` `{rolIds:[...]}` → `200` con la ficha
  - Errores: `application/problem+json` con `title`, `status`, `detail` (en español), `codigo` y, en 422, `errors:[{pointer, code, message}]` (`/email`, `/nombre`, `/rolIds`).

Decisiones:
- `AdminApiSecurityConfig`: un bean `SecurityFilterChain adminApiFilterChain(HttpSecurity, JwtDecoder)` con `@Order(1)` y `securityMatcher("/v1/admin/**")` (relativo al context path).
  - `sessionManagement(STATELESS)`, `csrf.disable()`, `requestCache` y `securityContext` sin guardar nada.
  - `oauth2ResourceServer(rs -> rs.jwt(j -> j.decoder(decoderDeAdmin).jwtAuthenticationConverter(conv)))`. `decoderDeAdmin` es un `NimbusJwtDecoder` construido sobre el `JWKSource` del contexto, con los validadores `JwtValidators.createDefaultWithIssuer(issuer)` y `JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains("admin"))`. `conv` toma el claim `permissions` sin prefijo.
  - `authorizeHttpRequests(a -> a.anyRequest().authenticated())`.
  - El `issuer` sale de la misma propiedad que usa el authorization server.
  - **No se registra como `@Bean JwtDecoder`**, para no cambiar el decoder que Boot autoconfigura para `/userinfo`.
  - Ningún CORS: es del mismo origen (spec §5).
- Si dos cadenas con `@Order(1)` crean ambigüedad, usar `@Order(0)` + 1 relativo: `Ordered.HIGHEST_PRECEDENCE + 1`. Lo único que importa es ir antes que `filterChain` (@Order(2)) y no solaparse con las otras dos (spec §4.2).
- `UsuariosController`: `@PreAuthorize` por endpoint con los permisos de Global Constraints. El actor es `jwt.getSubject()`.
- `ErroresDeUsuarios`: `ErrorDeGestion` se traduce al status del enum; `NoEsAdmin` se relanza como `AccessDeniedException`, que acaba en 403 por el `ExceptionTranslationFilter`. El `detail` lleva un texto en español por código, por ejemplo `ULTIMO_ADMIN` → «No se puede dejar la plataforma sin ningún administrador activo.».
- Una línea `log.info` por escritura, con actor, acción e id del usuario.

- [ ] **Step 1: Mover los helpers** de `FlujoCompletoIT` a `BaseOauthIT`. `./gradlew integrationTest --tests '*FlujoCompleto*'` → PASS sin cambios de comportamiento. Commit `test: helpers de token en BaseOauthIT`.
- [ ] **Step 2: Tests que fallan** en `UsuariosApiIT extends BaseOauthIT`, con los usuarios de V2: `usuario1@pendiente.local` = admin·admin; `usuario2@pendiente.local` = analyst·admin (`*:leer`, así que tiene `usuarios:leer`) + admin·fgf.
  - `sin_token_401`
  - `token_firmado_por_otra_clave_401` (firmado con un `RSAKey` generado en el test)
  - `token_de_otra_app_con_usuarios_editar_no_entra`: `tokenPara("usuario2@pendiente.local", "fgf")` contra `PUT /usuarios/{id}/roles` → 401 o 403, nunca 2xx. Control positivo: decodificar el token y comprobar que su claim `permissions` contiene `usuarios:editar`.
  - `con_permiso_pero_sin_rol_admin_403`: `tokenPara("usuario2@pendiente.local", "admin")` en `GET /usuarios` → 403, nunca 500.
  - `admin_user_403`: insertar un usuario con solo `admin_user` → 403.
  - `admin_lista_200`: usuario1 → 200 con usuario1 y usuario2 y sus roles `{app, rol}`.
  - `admin_degradado_en_la_base_pierde_acceso_con_el_token_vigente`: obtener el token de usuario1, quitarle en la base el rol admin·admin (tras dar admin a otro), y la siguiente `GET /usuarios` → 403.
  - `alta_normaliza_y_rechaza_duplicado`: `POST {"email":" Nuevo@X.com ","nombre":"Nuevo"}` → 201 con `email: "nuevo@x.com"`; repetirlo con `"NUEVO@x.com"` → 409 y `codigo: EMAIL_YA_EXISTE`.
  - `patch_con_merge_patch_json_desactiva` → 200 y `activo: false`.
  - `no_puede_quitarse_su_rol_admin_409`
  - `rol_inexistente_422`
  - `las_cadenas_existentes_no_cambian`: `GET /authorization-api/v1/admin/usuarios` anónimo con `Accept: text/html` → **401**, no un 302 a Google (comprueba que la atiende la cadena nueva).
- [ ] **Step 3:** `./gradlew integrationTest --tests '*UsuariosApi*'` → FAIL.
- [ ] **Step 4:** implementar la config, el controlador, las operaciones y los errores.
- [ ] **Step 5:** `./gradlew build` (unitarios y **todas** las ITs, en las dos bases) → PASS. Las ITs del login (`LoginIT`, `FlujoCompletoIT`, `DescubrimientoIT`, `AccesoAlClienteIT`, `ActuatorSecurityIT`, `RegistroDeClientesIT`) tienen que seguir verdes sin tocarlas. Ojo: `LoginPostgresIT` puede fallar una vez por EOF de Testcontainers; reintentar antes de investigar.
- [ ] **Step 6:** commit `feat(usuarios): API /v1/admin de usuarios con cadena propia (aud=admin) y rol admin en base`.

### Task 5: Documentación del auth

**Files:**
- Modify: `README.md` (sección de la API de administración: rutas, permisos, regla del rol admin y que no hay CORS porque va por `admin.`)
- Modify: `shared/db/asignar-rol.sql` (una línea en la cabecera: «desde 2026-12, preferir el módulo Usuarios del admin; este script queda para emergencias»)

- [ ] **Step 1:** editar los dos ficheros.
- [ ] **Step 2:** commit `docs: la API de administración de usuarios`.

---

## Parte 2 — `MA-Platform-UI` (rama `feat/gestion-usuarios` desde `origin/develop`)

### Task 6: Cliente de la API, tipos y servidor de pruebas

**Files:**
- Modify: `src/configuracion/api/cliente.ts`: añadir `'PUT'` al tipo de `metodo` y `put: <T>(ruta: string, cuerpo: unknown) => Promise<T>` a `Api` y a `crearApi`.
- Modify: `vite.config.ts`: proxy `'/authorization-api/v1/admin': 'http://localhost:18081'`.
- Create: `src/usuarios/api/cliente.ts` (`BASE_USUARIOS = '/authorization-api/v1/admin'`, `usuariosApi = crearApi(BASE_USUARIOS)`).
- Create: `src/usuarios/api/tipos.ts` (`Usuario`, `RolAsignado`, `RolAsignable`, `CodigoDeError`, con los nombres del contrato de la Tarea 4).
- Create: `src/usuarios/api/consultas.ts`: `useUsuarios()`, `useRolesAsignables()`, `useCrearUsuario()`, `useEditarUsuario(id)`, `useAsignarRoles(id)`. Las mutaciones invalidan `['usuarios']`.
- Create: `src/usuarios/pruebas/{datos.ts,servidor.ts,montar.tsx,permisos.ts}`, con el patrón de `src/soporte/pruebas/`. El servidor MSW (`*/authorization-api/v1/admin`) aplica las mismas reglas que la API (los códigos de Global Constraints), para que las pantallas se prueben contra errores reales.
- Test: `src/configuracion/api/cliente.test.ts` (añadir el caso de `put`) y `src/usuarios/api/consultas.test.tsx`.

**Interfaces:**
- Produces: `usuariosApi`, los hooks de arriba, `montarUsuarios(ruta, {permisos, email})` y `PERMISOS_DE_ADMIN = ['usuarios:leer','usuarios:crear','usuarios:editar']`.

- [ ] **Step 1: Tests que fallan:** `put manda JSON con Bearer y devuelve el cuerpo`; `useAsignarRoles invalida la lista de usuarios`.
- [ ] **Step 2:** `npx vitest run src/configuracion/api src/usuarios/api` → FAIL.
- [ ] **Step 3:** implementar.
- [ ] **Step 4:** el mismo comando → PASS.
- [ ] **Step 5:** commit `feat(usuarios): cliente de la API de usuarios y servidor de pruebas`.

### Task 7: El módulo en el menú y en el inicio

**Files:**
- Create: `src/usuarios/permisos.ts` (`type PermisoDeUsuarios = 'usuarios:leer'|'usuarios:crear'|'usuarios:editar'`, `usePermisoDeUsuarios`, `seccionesDeUsuarios(permisos)` → `[{clave:'usuarios', destino:'/usuarios'}]` solo con `usuarios:leer`)
- Create: `src/usuarios/secciones.tsx` (`grupoDeUsuarios`, icono de la card `ManageAccountsIcon` y de la sección `PeopleIcon`, comprobando que `People` no esté usado en las otras dos UIs)
- Create: `src/usuarios/RutasDeUsuarios.tsx` (`index` → lista; `:id` → ficha con `PorRuta`)
- Modify: `src/modulos.ts` (orden: Configuración, Soporte, Usuarios)
- Modify: `src/App.tsx` (`<Route path="/usuarios/*" element={<RutasDeUsuarios />} />`)
- Modify: `src/config/locales/locale-es.ts` y `locale-en.ts`: `menu.usuarios: "Usuarios"`, `usuarios.descripcion: "Altas, roles y acceso a las aplicaciones"`, `usuarios.secciones.usuarios: "Usuarios"` y los textos de las Tareas 8 y 9.
- Test: `src/modulos.test.ts`, `src/usuarios/secciones.test.tsx`

- [ ] **Step 1: Tests que fallan:** `con usuarios:leer aparece el grupo Usuarios con destino /usuarios`; `sin usuarios:leer no aparece` (con los permisos de `configurador` y `soporte`); `el orden es configuracion, soporte, usuarios`.
- [ ] **Step 2:** `npx vitest run src/modulos.test.ts src/usuarios/secciones.test.tsx` → FAIL.
- [ ] **Step 3:** implementar.
- [ ] **Step 4:** → PASS.
- [ ] **Step 5:** commit `feat(usuarios): módulo Usuarios en el menú y el inicio (solo con usuarios:leer)`.

### Task 8: Lista y alta

**Files:**
- Create: `src/usuarios/pantallas/ListaUsuarios.tsx`, `src/usuarios/componentes/DialogoAlta.tsx`
- Test: `src/usuarios/pantallas/ListaUsuarios.test.tsx`, `src/usuarios/componentes/DialogoAlta.test.tsx`

Comportamiento:
- **Tabla:** correo, nombre, estado («Activo»/«Inactivo») y roles en chips `app · rol`.
- **Filtros:** buscador por correo o nombre, sin distinguir mayúsculas; interruptor «Solo activos», activado por defecto.
- **Navegación:** la fila lleva a `/usuarios/:id`.
- **«Nuevo usuario»:** solo con `usuarios:crear`. Abre el diálogo de alta (correo y nombre).
  - Si el correo no termina en `@mobile-americas.com`, aviso fijo: «Esta cuenta no es de mobile-americas.com: además hay que añadirla como usuario de prueba en Google Auth Platform → Público, o Google no la dejará entrar.».
  - Al crear, navega a la ficha.
  - Los errores 409/422 se muestran junto al campo (`errorDe('/email')`) o con el `detail`.
  - El botón queda deshabilitado mientras la petición está en vuelo.

- [ ] **Step 1: Tests que fallan:**
  - `lista usuarios con sus roles en chips`
  - `el buscador filtra por correo sin distinguir mayúsculas`
  - `sin usuarios:crear no hay botón Nuevo usuario`
  - `alta de correo externo muestra el aviso de Google`
  - `alta de correo de la org no lo muestra`
  - `alta duplicada muestra el error en el campo email`
  - `doble clic en Crear manda una sola petición`: dos `fireEvent.click` síncronos dentro de `act()`, contando las peticiones en el servidor MSW. Comprobar que el test **falla** si se quita la guarda.
- [ ] **Step 2:** `npx vitest run src/usuarios/pantallas/ListaUsuarios.test.tsx src/usuarios/componentes` → FAIL.
- [ ] **Step 3:** implementar.
- [ ] **Step 4:** → PASS.
- [ ] **Step 5:** commit `feat(usuarios): lista de usuarios y alta`.

### Task 9: Ficha del usuario

**Files:**
- Create: `src/usuarios/pantallas/FichaUsuario.tsx`, `src/usuarios/componentes/EditorDeRoles.tsx`
- Test: `src/usuarios/pantallas/FichaUsuario.test.tsx`

Comportamiento:
- **Nombre** editable, con «Guardar».
- **Interruptor «Activo»:** al desactivar pide confirmación con un diálogo de MUI, nunca con `window.confirm`.
- **Roles:** agrupados por app (subtítulo con el nombre de la app), con una casilla por rol y la descripción debajo, y un solo «Guardar roles» que hace el `PUT` con el conjunto completo.
- **Sin `usuarios:editar`:** todo en solo lectura.
- **Ficha propia** (`userProfileCtx.getEmail() === usuario.email`): sin interruptor de activo y con la casilla `admin · admin` deshabilitada, y una línea que explique por qué.
- **Avisos fijos:**
  - «Los cambios de roles se aplican cuando la persona vuelve a entrar.»
  - Junto al interruptor: «Desactivar impide volver a entrar, pero una sesión ya abierta sigue funcionando hasta que caduque (hasta 2 h).»
- **Errores 409:** se muestra el `detail` con `AvisoDeError` u otro componente equivalente ya existente.

- [ ] **Step 1: Tests que fallan:**
  - `muestra los roles agrupados por app y marca los asignados`
  - `guardar roles manda el conjunto completo`, comprobando el cuerpo del `PUT` en MSW
  - `en la ficha propia no hay interruptor de activo y admin·admin está deshabilitado`
  - `sin usuarios:editar todo es de solo lectura`
  - `un 409 ULTIMO_ADMIN muestra el detail`
  - `desactivar pide confirmación`
  - `doble clic en Guardar roles manda un solo PUT`, con el mismo método que en la Tarea 8
- [ ] **Step 2:** `npx vitest run src/usuarios/pantallas/FichaUsuario.test.tsx` → FAIL.
- [ ] **Step 3:** implementar.
- [ ] **Step 4:** `npm test -- --run` y `npm run build` → PASS, sin errores de TypeScript.
- [ ] **Step 5:** commit `feat(usuarios): ficha del usuario con roles, activo y protecciones`.

---

## Parte 3 — Enrutado y despliegue

### Task 10: Regla del url-map (`MA-Platform-Admin-API`, rama `feat/urlmap-usuarios`)

**Files:**
- Modify: `shared/urlmap/admin.yaml`: una `routeRule` con `priority: 5` (antes de la 10, sin solaparse), `prefixMatch: /authorization-api/v1/admin/` y `service: .../backendServices/ma-authorization-be`.
- Modify: `shared/urlmap/admin-tests.yaml`: añadir `{host: admin.mobile-americas.com, path: /authorization-api/v1/admin/usuarios, service: .../backendServices/ma-authorization-be}` y `{host: admin.mobile-americas.com, path: /authorization-api/oauth2/jwks, service: .../backendBuckets/ma-platform-admin}`. El segundo comprueba que **solo** `/v1/admin/` va al auth.
- Modify: `shared/urlmap/admin-solo-ui.yaml`, si contiene reglas además de la vuelta atrás. Si no, no se toca.

- [ ] **Step 1:** editar los ficheros.
- [ ] **Step 2:** `shared/urlmap/apply.sh shared/urlmap/admin.yaml shared/urlmap/admin-tests.yaml`, **sin `--apply`** → valida y muestra el diff, con solo la regla nueva.
- [ ] **Step 3:** commit `urlmap: /authorization-api/v1/admin/ de admin. al auth`.

### Task 11: Despliegue (cada paso en producción, con el OK de difgar)

- [ ] **Step 1: Comprobación de solo lectura en producción** (proxy y `ma_auth`, sin DBeaver abierto):
  ```sql
  SELECT a.name, a.active FROM auth_app a ORDER BY 1;
  SELECT p.resource, p.verb FROM auth_permission p JOIN auth_app a ON a.id=p.app_id WHERE a.name='admin' AND p.resource='usuarios';
  SELECT r.name, p.resource, p.verb FROM auth_role r JOIN auth_app a ON a.id=r.app_id JOIN auth_role_permission rp ON rp.role_id=r.id JOIN auth_permission p ON p.id=rp.permission_id WHERE a.name='admin' AND (p.resource='*' OR p.verb='*');
  SELECT u.email, r.name FROM auth_user u JOIN auth_user_role ur ON ur.user_id=u.id JOIN auth_role r ON r.id=ur.role_id JOIN auth_app a ON a.id=r.app_id WHERE a.name='admin' AND r.name IN ('admin','support','analyst');
  ```
  Si `fgf` está activa → **parar y preguntar a difgar** (spec §7).
- [ ] **Step 2: Auth.** Fusionar el PR, `develop` → `master`, `scripts/construir-imagen.sh` y `terraform -chdir=terraform plan` / `apply` (con `GOOGLE_OAUTH_ACCESS_TOKEN`). Anotar la revisión anterior para volver atrás. Verificar el login en `admin.`, `traffic.` y `portales.`.
- [ ] **Step 3: url-map.** `apply.sh ... --apply`, exportando, mirando el diff y aplicando seguido, y avisando antes. Comprobar con `curl -s -o /dev/null -w '%{http_code}' https://admin.mobile-americas.com/authorization-api/v1/admin/usuarios` → `401`.
- [ ] **Step 4: UI.** Fusionar el PR, `develop` → `master` y el tag `prod-v0.2.x` (el siguiente libre). Anotar el tag anterior para volver atrás.
- [ ] **Step 5: E2E con difgar:** ve la card «Usuarios»; alta de un usuario de prueba; asignarle `admin_user`; entra con él; desactivarlo; ya no entra. Comprobar que quedan filas en `auth_audit`.
- [ ] **Step 6:** actualizar la memoria `gestion-usuarios-admin.md` con el estado y las vueltas atrás.
