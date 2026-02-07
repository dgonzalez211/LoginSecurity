# Auditoría de Seguridad: Inyección SQL en LoginSecurity

**Proyecto:** LoginSecurity (Plugin Spigot v3.3.2-SNAPSHOT)
**Alcance:** Análisis de vulnerabilidades de inyección SQL a través de comandos de autenticación
**Fecha:** 2026-02-07

---

## Resumen Ejecutivo

Tras un análisis exhaustivo de todo el código fuente del plugin LoginSecurity, **no se encontraron vulnerabilidades de inyección SQL directa** a través de los comandos de autenticación. El proyecto utiliza correctamente `PreparedStatement` con parámetros vinculados (`?`) en todas las consultas SQL que interactúan con datos provenientes de usuarios.

Sin embargo, se identificaron **hallazgos de riesgo bajo a medio** relacionados con prácticas de seguridad que, bajo ciertas condiciones, podrían amplificar un ataque o representar riesgos colaterales.

---

## 1. Arquitectura del Flujo de Datos

### Comandos de Autenticación Analizados

| Comando | Clase | Entrada del Usuario | Destino en BD |
|---------|-------|---------------------|---------------|
| `/login <password>` | `CommandLogin` | password (arg 0) | Solo comparación hash, no llega a SQL |
| `/register <password>` | `CommandRegister` | password (arg 0) | Hasheado con BCrypt → INSERT `ls_players.password` |
| `/changepass <old> <new>` | `CommandChangePass` | old (arg 0), new (arg 1) | Old: comparación hash. New: hasheado → UPDATE `ls_players.password` |
| `/unregister <password>` | `CommandUnregister` | password (arg 0) | Solo comparación hash → DELETE por `id` (int) |
| `/lac rmpass <player>` | `CommandAdmin` | playerName (arg 1) | `findByLastNameBlocking()` → SELECT con PreparedStatement |
| `/lac changepass <player> <pass>` | `CommandAdmin` | playerName (arg 1), pass (arg 2) | playerName: SELECT con PreparedStatement. pass: hasheado → UPDATE |
| `/lac import <source>` | `CommandAdmin` | source (arg 1) | Validado contra enum, no llega a SQL |

### Flujo Detallado: Comando → Base de Datos

```
Jugador ejecuta /register password123
    │
    ▼
CommandRegister.execute()  [CommandRegister.java:33-71]
    │  password = getArg(0)   // "password123" - texto plano del usuario
    │
    ▼
RegisterAction.run()  [RegisterAction.java:25-51]
    │  hash = Algorithm.BCRYPT.hash(password)  // ← TRANSFORMACIÓN CRÍTICA
    │  profile.setPassword(hash)               // Se guarda el HASH, no el texto plano
    │
    ▼
ProfileRepository.insertBlocking()  [ProfileRepository.java:42-58]
    │  PreparedStatement: "INSERT INTO ls_players(...,password,...) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
    │  statement.setString(5, profile.getPassword())  // Se inserta el hash BCrypt
    │
    ▼
Base de Datos (SQLite/MySQL)
```

---

## 2. Análisis de Consultas SQL

### 2.1 ProfileRepository — SEGURO ✓

Todas las consultas usan `PreparedStatement` con parámetros vinculados:

**INSERT** (`ProfileRepository.java:44-46`):
```java
PreparedStatement statement = connection.prepareStatement(
    "INSERT INTO ls_players(uuid_mode,unique_user_id,last_name,ip_address,password,
     hashing_algorithm,location_id,inventory_id,last_login,registration_date,optlock)
     VALUES(?,?,?,?,?,?,?,?,?,?,?);",
    Statement.RETURN_GENERATED_KEYS);
```

**SELECT por UUID** (`ProfileRepository.java:126-127`):
```java
PreparedStatement statement = connection.prepareStatement(
    "SELECT * FROM ls_players WHERE unique_user_id=?");
statement.setString(1, uniqueId.toString());
```

**SELECT por nombre** (`ProfileRepository.java:153-155`):
```java
PreparedStatement statement = connection.prepareStatement(
    "SELECT * FROM ls_players WHERE last_name=?;");
statement.setString(1, lastName);
```

**UPDATE** (`ProfileRepository.java:73-84`):
```java
PreparedStatement statement = connection.prepareStatement(
    "UPDATE ls_players SET last_name=?,ip_address=?,password=?,... WHERE id=?;");
```

**DELETE** (`ProfileRepository.java:105-107`):
```java
PreparedStatement statement = connection.prepareStatement(
    "DELETE FROM ls_players WHERE id=?;");
statement.setInt(1, profile.getId());
```

### 2.2 LocationRepository & InventoryRepository — SEGURO ✓

Mismo patrón de `PreparedStatement` con parámetros vinculados.

### 2.3 MigrationRunner — NO VULNERABLE DESDE COMANDOS ✓

`MigrationRunner.java:56-59` usa `Statement.executeUpdate()` con SQL sin parametrizar:
```java
Statement statement = connection.createStatement();
for(String query : content.split(";")) {
    statement.executeUpdate(query);
}
```
Sin embargo, el contenido SQL proviene exclusivamente de archivos `.sql` empaquetados dentro del JAR del plugin (`src/main/resources/sql/`), no de entrada de usuario. No es explotable desde comandos.

---

## 3. Hallazgos de Seguridad

### HALLAZGO #1 — Riesgo BAJO: `/lac rmpass` y `/lac changepass` usan nombre de jugador como entrada a SQL

**Ubicación:** `CommandAdmin.java:90-104` y `CommandAdmin.java:107-121`

**Descripción:**
Los subcomandos admin `/lac rmpass <player>` y `/lac changepass <player> <newpass>` toman el nombre de jugador directamente del argumento del comando y lo pasan a `SessionManager.getOfflineSession(String playerName)` (`SessionManager.java:58-74`), que a su vez llama a `ProfileRepository.findByLastNameBlocking(playerName)` (`ProfileRepository.java:151-165`).

**Flujo:**
```
/lac rmpass '; DROP TABLE ls_players; --
    │
    ▼
CommandAdmin.rmpass()  →  getArg(1) = "'; DROP TABLE ls_players; --"
    │
    ▼
SessionManager.getOfflineSession(name)  [SessionManager.java:58-74]
    │
    ▼
ProfileRepository.findByLastNameBlocking(lastName)  [ProfileRepository.java:151-165]
    │  PreparedStatement: "SELECT * FROM ls_players WHERE last_name=?;"
    │  statement.setString(1, "'; DROP TABLE ls_players; --")
    │
    ▼
SEGURO: PreparedStatement escapa el valor automáticamente
```

**Veredicto:** **No vulnerable.** Aunque el nombre de jugador llega directamente del comando admin a la consulta SQL, el uso de `PreparedStatement` con `setString()` previene la inyección. El valor se trata como un literal de string, no como parte de la estructura SQL.

**Nota:** Este comando requiere permiso `loginsecurity.admin`, por lo que el vector de ataque está limitado a operadores del servidor.

---

### HALLAZGO #2 — Riesgo BAJO: El nombre del jugador de Minecraft llega a SQL sin sanitización previa

**Ubicación:** `PlayerListener.java:82-88`, `SessionManager.java:58-74`

**Descripción:**
Cuando un jugador se une al servidor, su nombre (que en servidores offline/crackeados puede contener caracteres especiales) se usa en consultas SQL:

1. `SessionManager.preloadSession(event.getName(), event.getUniqueId())` → genera UUID
2. En `PlayerListener.onPlayerJoin()` línea 136: `profile.setLastName(player.getName())` → se guarda en BD vía `saveProfileAsync()`

**Mitigaciones existentes:**
- `PlayerListener.java:84`: Si `filterSpecialChars` está habilitado en la configuración, los nombres con caracteres no alfanuméricos son rechazados:
  ```java
  if(config.isFilterSpecialChars() && !name.replaceAll("[^a-zA-Z0-9_]", "").equals(name)) {
      event.setLoginResult(Result.KICK_OTHER);
  ```
- Todos los accesos a BD usan `PreparedStatement`.

**Riesgo residual:** Si `filterSpecialChars` está **deshabilitado** (no es el valor por defecto), un jugador podría unirse con un nombre conteniendo caracteres SQL especiales como `'`, `;`, `--`. Aunque el `PreparedStatement` previene inyección SQL, estos caracteres se almacenarían en la base de datos y podrían causar problemas si otras herramientas o plugins leen estos datos sin escaparlos correctamente (inyección SQL de segundo orden).

---

### HALLAZGO #3 — Riesgo MEDIO: Contraseñas de usuario sin validación de contenido

**Ubicación:** `CommandRegister.java:43-48`, `CommandChangePass.java:42-45`

**Descripción:**
Las contraseñas solo se validan por longitud (mínima y máxima), no por contenido:

```java
// CommandRegister.java:43
if(password.length() < config.getPasswordMinLength() || password.length() > config.getPasswordMaxLength()) {
```

Un jugador puede usar una contraseña como `'; DROP TABLE ls_players; --`. Sin embargo, esta contraseña se procesa con BCrypt **antes** de llegar a cualquier consulta SQL:

```java
// RegisterAction.java:36
final String hash = Algorithm.BCRYPT.hash(password);
profile.setPassword(hash);
```

El hash BCrypt resultante es un string seguro como `$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy`, que no contiene caracteres SQL peligrosos.

**Veredicto:** **No vulnerable.** El hashing BCrypt actúa como una barrera natural contra inyección SQL, ya que transforma cualquier entrada arbitraria en un string alfanumérico de formato fijo.

---

### HALLAZGO #4 — Riesgo BAJO: `LoginAction` almacena IP sin sanitización

**Ubicación:** `LoginAction.java:30`

```java
session.getProfile().setIpAddress(session.getPlayer().getAddress().getAddress().toString());
```

La dirección IP proviene de la API de Bukkit (`InetAddress.toString()`), que retorna una representación estándar de la IP. Aunque esta fuente es confiable, si un proxy inverso o BungeeCord manipulara esta dirección, el valor se insertaría en la BD. El `PreparedStatement` en `ProfileRepository.prepareUpdate()` (`ProfileRepository.java:219`) protege contra inyección.

**Veredicto:** **No vulnerable por PreparedStatement**, pero la IP no se valida como formato válido antes de almacenarse.

---

### HALLAZGO #5 — Riesgo MEDIO: Cadena de conexión MySQL con concatenación de configuración

**Ubicación:** `NewStorageModule.java:79-83`

```java
.call("setUrl", "jdbc:mysql://" + config.getString("mysql.host") + "/" + config.getString("mysql.database"))
```

Los valores `mysql.host` y `mysql.database` del archivo `database.yml` se concatenan directamente en la URL JDBC. Si un atacante pudiera modificar `database.yml`, podría inyectar parámetros JDBC maliciosos (por ejemplo: `localhost:3306/minecraft?allowLoadLocalInfile=true&autoDeserialize=true`).

**Mitigación:** El archivo `database.yml` solo es accesible para el administrador del servidor con acceso al sistema de archivos. No es explotable desde comandos de jugadores.

---

### HALLAZGO #6 — Riesgo INFORMATIVO: `MigrationRunner` ejecuta SQL sin parametrizar

**Ubicación:** `MigrationRunner.java:56-59`

```java
try(Statement statement = connection.createStatement()) {
    for(String query : content.split(";")) {
        if(query.trim().isEmpty()) continue;
        statement.executeUpdate(query);
    }
}
```

Este código ejecuta sentencias SQL sin parametrizar usando `Statement` (no `PreparedStatement`). Los scripts SQL provienen de archivos empaquetados en el JAR (`src/main/resources/sql/mysql/*.sql` y `sqlite/*.sql`).

**Riesgo:** Solo explotable si un atacante pudiera reemplazar el JAR del plugin en el servidor. No es un vector de ataque desde comandos de autenticación.

---

## 4. Tabla Resumen

| # | Hallazgo | Severidad | ¿Inyección SQL posible? | Razón |
|---|----------|-----------|-------------------------|-------|
| 1 | Admin commands usan playerName en SQL | Baja | No | PreparedStatement con setString() |
| 2 | Nombre de jugador en SQL sin sanitizar | Baja | No | PreparedStatement + filtro opcional de caracteres |
| 3 | Contraseñas sin validación de contenido | Media | No | BCrypt hash antes de llegar a SQL |
| 4 | IP almacenada sin validación de formato | Baja | No | PreparedStatement + fuente confiable (Bukkit API) |
| 5 | URL JDBC construida con concatenación | Media | No desde comandos | Solo editable desde archivo de configuración |
| 6 | MigrationRunner usa Statement directo | Info | No desde comandos | SQL proviene de archivos estáticos del JAR |

---

## 5. Diagrama de Superficie de Ataque

```
ENTRADA DE USUARIO (Comandos de Autenticación)
═══════════════════════════════════════════════

/login <password>          ─→ password ─→ BCrypt.check() ─→ NO llega a SQL
                                                             (solo comparación en memoria)

/register <password>       ─→ password ─→ BCrypt.hash() ─→ PreparedStatement INSERT
                                          [hash seguro]     [parametrizado ✓]

/changepass <old> <new>    ─→ old ─→ BCrypt.check() ─→ NO llega a SQL
                           ─→ new ─→ BCrypt.hash() ─→ PreparedStatement UPDATE
                                     [hash seguro]     [parametrizado ✓]

/unregister <password>     ─→ password ─→ BCrypt.check() ─→ NO llega a SQL
                                                             DELETE usa profile.getId() (int)

/lac rmpass <player>       ─→ playerName ─→ PreparedStatement SELECT
                                            [parametrizado ✓]

/lac changepass <p> <pass> ─→ playerName ─→ PreparedStatement SELECT [parametrizado ✓]
                           ─→ password ─→ BCrypt.hash() ─→ PreparedStatement UPDATE
                                          [hash seguro]     [parametrizado ✓]

OTRAS FUENTES DE DATOS
══════════════════════

Player.getName()           ─→ PreparedStatement INSERT/UPDATE [parametrizado ✓]
                              (filtro de caracteres especiales opcional)

Player.getAddress()        ─→ PreparedStatement UPDATE [parametrizado ✓]

Player.getUniqueId()       ─→ UUID.toString() ─→ PreparedStatement SELECT
                              [formato UUID fijo]   [parametrizado ✓]
```

---

## 6. Recomendaciones

### 6.1 Recomendaciones Preventivas (Defensa en Profundidad)

1. **Activar `filterSpecialChars` por defecto:** Asegurar que la opción de filtrado de caracteres especiales en nombres de usuario esté habilitada por defecto para prevenir almacenamiento de caracteres SQL en la base de datos (defensa contra inyección SQL de segundo orden).

2. **Validar formato de IP antes de almacenar:** Agregar validación de que `ipAddress` coincida con un patrón IPv4/IPv6 válido antes de escribirlo en `PlayerProfile`.

3. **Sanitizar parámetros de URL JDBC:** Utilizar un builder de URL JDBC o validar que los valores de `mysql.host` y `mysql.database` no contengan caracteres de parámetros JDBC (`?`, `&`, `=`).

4. **Agregar validación de longitud en nombres de jugador para comandos admin:** Los comandos `/lac rmpass` y `/lac changepass` deberían validar que el nombre de jugador proporcionado tiene una longitud razonable (1-16 caracteres, el límite de Minecraft).

### 6.2 Buenas Prácticas Observadas

- Uso consistente de `PreparedStatement` en todo el código de acceso a datos.
- `try-with-resources` para manejo correcto de `Connection`, `PreparedStatement` y `ResultSet`.
- Hashing BCrypt para contraseñas (estado del arte).
- `LoggingFilter` que previene que las contraseñas aparezcan en los logs del servidor.
- Separación clara entre capa de comandos, capa de sesión y capa de datos.
- Optimistic locking (`optlock`) para prevenir condiciones de carrera.
- Operaciones de base de datos ejecutadas asincrónicamente para no bloquear el hilo principal.

---

## 7. Conclusión

El plugin LoginSecurity implementa correctamente las protecciones contra inyección SQL utilizando `PreparedStatement` de forma consistente en todas las consultas que interactúan con datos de usuarios. **No se encontró ningún vector de inyección SQL explotable desde los comandos de autenticación.**

Las contraseñas de los jugadores nunca llegan en texto plano a la base de datos — siempre pasan por BCrypt hash primero. Los nombres de jugador, aunque pueden llegar a consultas SQL, están protegidos por el uso de parámetros vinculados en `PreparedStatement`.

Los hallazgos identificados son de naturaleza preventiva (defensa en profundidad) y no representan vulnerabilidades explotables en el estado actual del código.
