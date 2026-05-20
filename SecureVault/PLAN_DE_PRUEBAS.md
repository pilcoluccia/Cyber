# Plan de Pruebas — SecureVault
### Herramienta de Cifrado Seguro de Archivos

---

## Información del documento

| Campo | Detalle |
|---|---|
| **Proyecto** | SecureVault — Secure File Encryption Tool |
| **Versión** | 1.0 |
| **Fase SSDLC** | Fase 5 — Verificación y Validación |
| **Tipo de pruebas** | Funcionales · Seguridad · Integración · Regresión |
| **Herramienta de pruebas** | pytest 8.x + pruebas manuales |
| **Entorno** | Python 3.12, Windows 11 |

---

## Tabla de Contenidos

1. [Objetivo del plan de pruebas](#1-objetivo-del-plan-de-pruebas)
2. [Alcance](#2-alcance)
3. [Entorno de pruebas](#3-entorno-de-pruebas)
4. [Tipos de prueba](#4-tipos-de-prueba)
5. [Pruebas automatizadas](#5-pruebas-automatizadas)
6. [Pruebas manuales funcionales](#6-pruebas-manuales-funcionales)
7. [Pruebas de seguridad](#7-pruebas-de-seguridad)
8. [Pruebas de casos límite](#8-pruebas-de-casos-límite)
9. [Pruebas de regresión](#9-pruebas-de-regresión)
10. [Matriz de trazabilidad](#10-matriz-de-trazabilidad)
11. [Criterios de aceptación](#11-criterios-de-aceptación)
12. [Registro de resultados](#12-registro-de-resultados)

---

## 1. Objetivo del plan de pruebas

Verificar que SecureVault cumple todos los requisitos funcionales y de seguridad definidos en la fase de diseño del SSDLC, garantizando que:

- Las operaciones criptográficas son correctas y seguras
- Los controles de autenticación y autorización funcionan como se especificó
- La aplicación falla de forma segura ante entradas maliciosas
- Los datos del usuario son protegidos en todo momento

---

## 2. Alcance

### En alcance

| Módulo | Componentes a probar |
|---|---|
| `auth.py` | Registro, login, lockout, TOTP, RBAC, sesiones |
| `crypto_engine.py` | AES-256-GCM, PBKDF2, HMAC, borrado seguro |
| `database.py` | Queries parametrizadas, cifrado de campos, integridad |
| `security_logger.py` | Generación de logs, rotación, formato |
| `gui.py` | Flujos de pantalla, diálogos, validación de entrada visual |

### Fuera de alcance

- Rendimiento bajo carga masiva (stress testing)
- Compatibilidad con versiones de Python anteriores a 3.9
- Pruebas de penetración externas (red / sistema operativo)

---

## 3. Entorno de pruebas

### Configuración requerida

```bash
# Verificar entorno antes de ejecutar
python --version          # debe ser 3.9+
pip list | grep cryptography
pip list | grep bcrypt
pip list | grep pyotp
```

### Preparación del entorno de prueba

```bash
cd D:\Proyectos\Lucia\Cyber\SecureVault

# Activar entorno virtual
.venv\Scripts\activate        # Windows
source .venv/bin/activate     # macOS / Linux

# Instalar dependencias
pip install -r requirements.txt

# Crear archivo de prueba para cifrado
echo "Contenido secreto de prueba" > archivo_prueba.txt
echo "Datos binarios de prueba"    > datos_prueba.bin
```

### Credenciales de prueba

| Usuario | Contraseña | Rol | Uso |
|---|---|---|---|
| `admin` | `Admin@Secure123!` | admin | Pruebas de administración |
| `usuario_test` | `Usuario@Test99!` | user | Pruebas de usuario normal |
| `usuario_2fa` | `Dos@Factor2026!` | user | Pruebas de 2FA |

---

## 4. Tipos de prueba

```
┌─────────────────────────────────────────────────────┐
│              PIRÁMIDE DE PRUEBAS                    │
│                                                     │
│                    ▲ Manuales                       │
│                   ▲▲▲ Seguridad                     │
│                  ▲▲▲▲▲ Integración                  │
│                ▲▲▲▲▲▲▲▲▲ Unitarias (pytest)         │
└─────────────────────────────────────────────────────┘
```

| Tipo | Herramienta | Cantidad | Automatizado |
|---|---|---|---|
| Unitarias | pytest | 96 tests | Sí |
| Integración | pytest | Incluidas en los 96 | Sí |
| Seguridad (inyección) | pytest subtests | 36 subtests | Sí |
| Funcionales (GUI) | Manual | 20 casos | No |
| Casos límite | Manual + pytest | 12 casos | Mixto |
| CI/CD pipeline | GitHub Actions | 3 jobs | Sí (automático en push) |

---

## 5. Pruebas automatizadas

### Ejecución completa

```bash
python -m pytest tests/ -v
```

### Resultado esperado

```
96 passed, 36 subtests passed in ~34 seconds
```

---

### 5.1 Suite: Autenticación (`test_auth.py`)

#### Ejecutar

```bash
python -m pytest tests/test_auth.py -v
```

#### Casos de prueba

| ID | Nombre del test | Qué verifica | Resultado esperado |
|---|---|---|---|
| TA-01 | `test_successful_registration` | Registro con datos válidos | `success=True`, user_id asignado |
| TA-02 | `test_duplicate_username_rejected` | Registro con username existente | `success=False`, mensaje de error |
| TA-03 | `test_weak_password_too_short` | Contraseña menor a 12 caracteres | Rechazado por política |
| TA-04 | `test_weak_password_no_uppercase` | Sin mayúsculas | Rechazado por política |
| TA-05 | `test_weak_password_no_digit` | Sin números | Rechazado por política |
| TA-06 | `test_weak_password_no_special_char` | Sin caracteres especiales | Rechazado por política |
| TA-07 | `test_invalid_username_too_short` | Username menor a 3 caracteres | Rechazado por validación |
| TA-08 | `test_invalid_username_special_chars` | Username con `<>'"` | Rechazado por lista blanca |
| TA-09 | `test_invalid_username_sql_injection` | Username con payload SQL | Rechazado por validación |
| TA-10 | `test_invalid_role_rejected` | Rol no existente (`superuser`) | `success=False` |
| TA-11 | `test_admin_role_creation` | Registro con rol admin | Rol guardado correctamente |
| TA-12 | `test_successful_login` | Login con credenciales correctas | `success=True`, token de sesión |
| TA-13 | `test_wrong_password` | Login con contraseña incorrecta | `success=False` |
| TA-14 | `test_nonexistent_user` | Login con usuario inexistente | `success=False` |
| TA-15 | `test_user_enumeration_resistance` | Mensaje igual para user/pw incorrectos | Mensajes idénticos |
| TA-16 | `test_disabled_account_blocked` | Login con cuenta deshabilitada | `success=False`, mensaje de deshabilitada |
| TA-17 | `test_empty_credentials_rejected` | Login con campos vacíos | `success=False` |
| TA-18 | `test_lockout_after_max_attempts` | 5 intentos fallidos | Cuenta bloqueada |
| TA-19 | `test_counter_resets_on_success` | Login exitoso tras 2 fallos | Contador a 0 |
| TA-20 | `test_lockout_does_not_expire_immediately` | Lockout activo durante ventana | Acceso denegado |
| TA-21 | `test_totp_setup_and_confirm` | Setup TOTP + confirmar con código | `confirmed=True` |
| TA-22 | `test_invalid_totp_code_rejected` | TOTP con código `000000` | `confirmed=False` |
| TA-23 | `test_totp_login_flow` | Login completo con 2FA | Sesión creada |
| TA-24 | `test_wrong_totp_code_at_login` | Código TOTP incorrecto en login | `success=False` |
| TA-25 | `test_user_has_encrypt_decrypt` | Permisos de rol user | `encrypt` y `decrypt` presentes |
| TA-26 | `test_user_lacks_manage_users` | Rol user sin admin | `manage_users` ausente |
| TA-27 | `test_admin_has_all_permissions` | Rol admin tiene todos los permisos | Todos los permisos presentes |
| TA-28 | `test_require_permission_raises_for_user` | User intenta acción admin | `PermissionError` |
| TA-29 | `test_require_permission_passes_for_admin` | Admin hace acción admin | Sin excepción |
| TA-30 | `test_session_created_on_login` | Login crea sesión válida | `session != None` |
| TA-31 | `test_invalid_token_returns_none` | Token inventado | `None` |
| TA-32 | `test_logout_invalidates_session` | Logout invalida token | Sesión `None` tras logout |
| TA-33 | `test_session_timeout` | Sesión expirada por inactividad | `None` tras timeout |
| TA-34 | `test_disabled_user_session_rejected` | Sesión de usuario deshabilitado | `None` |
| TA-35 | `test_username_valid` | Username con caracteres permitidos | `valid=True` |
| TA-36 | `test_username_empty` | Username vacío | `valid=False` |
| TA-37 | `test_username_too_long` | Username >64 caracteres | `valid=False` |
| TA-38 | `test_password_meets_policy` | Contraseña que cumple todo | `valid=True` |
| TA-39 | `test_password_too_short` | Contraseña corta | `valid=False` |
| TA-40 | `test_empty_password` | Contraseña vacía | `valid=False` |

---

### 5.2 Suite: Criptografía (`test_crypto.py`)

#### Ejecutar

```bash
python -m pytest tests/test_crypto.py -v
```

#### Casos de prueba

| ID | Nombre del test | Qué verifica | Resultado esperado |
|---|---|---|---|
| TC-01 | `test_derives_correct_length` | PBKDF2 produce clave de 256 bits | `len(key) == 32` |
| TC-02 | `test_same_password_salt_deterministic` | Mismos inputs → misma clave | `k1 == k2` |
| TC-03 | `test_different_salts_produce_different_keys` | Sal distinta → clave distinta | `k1 != k2` |
| TC-04 | `test_different_passwords_produce_different_keys` | Password distinto → clave distinta | `k1 != k2` |
| TC-05 | `test_encrypt_creates_vault_file` | Cifrado genera archivo `.vault` | Archivo existe |
| TC-06 | `test_encrypted_content_differs_from_plaintext` | Ciphertext ≠ plaintext | Sin datos originales en `.vault` |
| TC-07 | `test_two_encryptions_of_same_file_differ` | Nonce/sal aleatorios por cifrado | `.vault1 != .vault2` |
| TC-08 | `test_encrypt_nonexistent_file_raises` | Cifrar archivo inexistente | `ValueError` o `OSError` |
| TC-09 | `test_encrypt_already_encrypted_raises` | Cifrar un `.vault` | `ValueError` |
| TC-10 | `test_roundtrip_text_file` | Cifrar + descifrar archivo texto | Contenido idéntico |
| TC-11 | `test_roundtrip_binary_file` | Cifrar + descifrar binario | Bytes idénticos |
| TC-12 | `test_wrong_password_raises_permission_error` | Descifrar con clave incorrecta | `PermissionError` |
| TC-13 | `test_empty_password_raises` | Descifrar con contraseña vacía | `PermissionError` |
| TC-14 | `test_tampered_ciphertext_detected` | 1 byte modificado en `.vault` | `PermissionError` |
| TC-15 | `test_truncated_file_raises_value_error` | Archivo cortado por debajo del header | `ValueError` |
| TC-16 | `test_wrong_magic_bytes_rejected` | Archivo no SecureVault | `ValueError` |
| TC-17 | `test_partial_output_cleaned_up_on_failure` | Fallo no deja archivo parcial | Archivo de salida no existe |
| TC-18 | `test_large_file_roundtrip` | Archivo de 1 MB | Bytes idénticos tras round-trip |
| TC-19 | `test_valid_file_passes` | Verificar integridad de archivo válido | `True` |
| TC-20 | `test_wrong_password_fails_integrity` | Verificar con contraseña incorrecta | `False` |
| TC-21 | `test_tampered_file_fails_integrity` | Verificar archivo modificado | `False` |
| TC-22 | `test_nonexistent_file_fails` | Verificar archivo que no existe | `False` |
| TC-23 | `test_file_deleted` | Borrado seguro elimina el archivo | Archivo no existe |
| TC-24 | `test_nonexistent_file_returns_false` | Borrar archivo inexistente | `False` |
| TC-25 | `test_file_content_overwritten_before_deletion` | Contenido sobreescrito | Archivo no existe tras borrado |
| TC-26 | `test_path_too_long_raises` | Ruta > 4096 caracteres | `ValueError` |
| TC-27 | `test_non_string_path_raises` | Ruta `None` | Excepción |
| TC-28 | `test_normal_path_resolves` | Ruta válida | Objeto `Path` absoluto |

---

### 5.3 Suite: Seguridad (`test_security.py`)

#### Ejecutar

```bash
python -m pytest tests/test_security.py -v
```

#### Casos de prueba

| ID | Nombre del test | Payload / Escenario | Resultado esperado |
|---|---|---|---|
| TS-01 | `test_sql_injection_in_username_registration` | `' OR '1'='1` en username | Rechazado o tratado como literal |
| TS-02 | `test_sql_injection_in_username_registration` | `'; DROP TABLE users; --` | Sin efecto sobre la BD |
| TS-03 | `test_sql_injection_in_username_registration` | `' UNION SELECT * FROM users --` | Sin filtración de datos |
| TS-04 | `test_sql_injection_in_login_username` | 8 payloads SQL en campo username login | `success=False` para todos |
| TS-05 | `test_sql_injection_in_login_password` | 8 payloads SQL en campo password login | `success=False` para todos |
| TS-06 | `test_database_tables_intact_after_injection_attempts` | Tras todos los ataques | Tablas siguen existiendo |
| TS-07 | `test_xss_payloads_rejected_in_username` | `<script>alert('xss')</script>` | `valid=False` |
| TS-08 | `test_xss_payloads_rejected_in_username` | `<img src=x onerror=alert(1)>` | `valid=False` |
| TS-09 | `test_null_bytes_rejected_in_username` | `user\x00name` | `valid=False` |
| TS-10 | `test_extremely_long_username_rejected` | Username de 1000 caracteres | `valid=False` |
| TS-11 | `test_extremely_long_password_handled` | Password de 10.000 caracteres | Sin crash |
| TS-12 | `test_traversal_paths_raise_or_resolve_safely` | `../../etc/passwd` | Error o ruta absoluta segura |
| TS-13 | `test_traversal_paths_raise_or_resolve_safely` | `../../../windows/system32/config/sam` | Error o ruta absoluta segura |
| TS-14 | `test_path_too_long_rejected` | Ruta de 4097+ caracteres | `ValueError` |
| TS-15 | `test_encrypt_traversal_path_raises` | Cifrar `../../etc/passwd` | `ValueError` o `OSError` |
| TS-16 | `test_random_token_rejected` | Token aleatorio de 256 bits | `None` |
| TS-17 | `test_all_zero_token_rejected` | Token de 64 ceros | `None` |
| TS-18 | `test_empty_token_rejected` | Token vacío `""` | `None` |
| TS-19 | `test_none_token_rejected` | Token `None` | `None` |
| TS-20 | `test_session_tokens_unique_across_logins` | Dos logins del mismo usuario | Tokens diferentes |
| TS-21 | `test_old_token_invalidated_on_new_login` | Token anterior tras segundo login | Invalidado |
| TS-22 | `test_password_hash_not_plaintext` | Hash almacenado ≠ contraseña | Verificado |
| TS-23 | `test_password_hash_starts_with_bcrypt_prefix` | Hash comienza con `$2b$` | Bcrypt confirmado |
| TS-24 | `test_two_hashes_of_same_password_differ` | Dos hashes del mismo password | Diferentes (sal única) |
| TS-25 | `test_verification_correct` | Verificar password correcto | `True` |
| TS-26 | `test_verification_wrong_password` | Verificar password incorrecto | `False` |
| TS-27 | `test_database_stores_hash_not_plaintext` | BD no guarda plaintext | Hash en BD, no contraseña |
| TS-28 | `test_different_salts_per_encryption` | Cifrar mismo archivo dos veces | Sals diferentes, ciphertext diferente |
| TS-29 | `test_login_success_logged` | Login exitoso genera log | `LOGIN_SUCCESS` en audit_logs |
| TS-30 | `test_failed_login_logged` | Login fallido genera log | `LOGIN_FAIL` en audit_logs |
| TS-31 | `test_account_lockout_logged` | Lockout genera log | `ACCOUNT_LOCKOUT` en audit_logs |
| TS-32 | `test_failure_events_marked_as_failed` | Eventos fallidos marcados | `success=0` en BD |

---

### 5.4 Pipeline CI/CD (`securevault-ci.yml`)

El pipeline de GitHub Actions ejecuta automáticamente los tests y análisis de seguridad en cada push al repositorio.

#### Estructura del pipeline

| Job | Herramienta | Qué hace | Pasa si... |
|---|---|---|---|
| `security-tests` | pytest | Ejecuta los 96 tests automatizados | 0 tests fallan |
| `sast-bandit` | Bandit | Análisis estático de seguridad | Sin issues de severidad media/alta |
| `dependency-check` | pip-audit | Auditoría de CVEs en dependencias | Sin CVEs críticos conocidos |

#### Ver resultados en GitHub

1. Abrir el repositorio → pestaña **Actions**
2. Seleccionar el workflow **SecureVault CI — Security Testing Pipeline**
3. Cada commit muestra los 3 jobs con su estado (✅ verde / ❌ rojo)

#### Variables de entorno en CI

| Variable | Valor en CI | Valor en producción | Razón |
|---|---|---|---|
| `SV_PBKDF2_ITERATIONS` | `10000` | `100000` | Reducido para velocidad del pipeline |
| `SV_SESSION_TIMEOUT` | `300` | `300` | Igual |
| `SV_MAX_LOGIN_ATTEMPTS` | `5` | `5` | Igual |

---

## 6. Pruebas manuales funcionales

Estas pruebas se ejecutan con la aplicación en ejecución (`python main.py`).

> **Convención de resultados:**
> - ✅ PASS — comportamiento correcto
> - ❌ FAIL — comportamiento incorrecto
> - ⚠️ OBSERVACIÓN — funciona pero con nota

---

### PM-01 — Primera ejecución y creación de admin

**Precondición:** No existe `data/securevault.db`

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Ejecutar `python main.py` | Terminal solicita crear admin | |
| 2 | Ingresar username: `admin` | Acepta el nombre | |
| 3 | Ingresar contraseña: `Admin@Secure123!` | No muestra la contraseña | |
| 4 | Confirmar contraseña | Verifica coincidencia | |
| 5 | Se crea la cuenta | Mensaje de éxito en terminal | |
| 6 | Se abre la ventana gráfica | GUI visible | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-02 — Login exitoso

**Precondición:** Admin creado en PM-01

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Ingresar username: `admin` | Campo acepta texto | |
| 2 | Ingresar contraseña correcta | Caracteres ocultos con `•` | |
| 3 | Click en **Login** | Abre el Dashboard | |
| 4 | Verificar barra superior | Muestra `admin \| Role: ADMIN` | |
| 5 | Verificar botones | Aparece **Admin Panel** | |
| 6 | Verificar contador | Contador de sesión en marcha | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-03 — Login fallido y lockout

**Precondición:** Admin creado

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Ingresar contraseña incorrecta | Mensaje de error genérico | |
| 2 | Repetir 4 veces más (total 5) | Mensajes de error | |
| 3 | Al 5º intento fallido | Mensaje de cuenta bloqueada | |
| 4 | Intentar login con contraseña correcta | Sigue bloqueado | |
| 5 | Verificar log | `ACCOUNT_LOCKOUT` en Activity Log | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-04 — Registro de usuario normal

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Click en **Create Account** | Abre pantalla de registro | |
| 2 | Username: `lucia` | Acepta el nombre | |
| 3 | Contraseña: `Lucia@Test2026!` | Indicador de política muestra todo en verde | |
| 4 | Confirmar contraseña | Campo aceptado | |
| 5 | Role: `user` | Seleccionado | |
| 6 | Click **Register** | Mensaje de éxito, vuelve a Login | |
| 7 | Login como `lucia` | Acceso concedido | |
| 8 | Verificar Dashboard | **NO** aparece botón Admin Panel | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-05 — Indicador de política de contraseña en tiempo real

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | En registro, escribir `abc` | Indicador muestra ✘ en casi todo | |
| 2 | Escribir `abcABC` | Aparece ✔ en mayúsculas y minúsculas | |
| 3 | Escribir `abcABC123` | Aparece ✔ en dígitos | |
| 4 | Escribir `abcABC123!` | Aparece ✔ en especiales | |
| 5 | Completar hasta 12 chars | Todos los indicadores en ✔ | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-06 — Cifrado y borrado del original

**Precondición:** Archivo `archivo_prueba.txt` existe, usuario logueado

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Click **Encrypt File** | Abre explorador de archivos | |
| 2 | Seleccionar `archivo_prueba.txt` | Nombre aparece en diálogo | |
| 3 | Contraseña: `Cifrado@123!` | Campo acepta contraseña | |
| 4 | Click **OK** | Proceso de cifrado inicia | |
| 5 | Diálogo de borrar original | Pregunta Yes/No aparece | |
| 6 | Click **Yes** | Original eliminado, `.vault` existe | |
| 7 | Verificar en explorador | Solo existe `archivo_prueba.txt.vault` | |
| 8 | Verificar Activity Log | `FILE_ENCRYPT` y `FILE_SECURE_DELETE` | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-07 — Descifrado y borrado del .vault

**Precondición:** `archivo_prueba.txt.vault` existe

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Click **Decrypt File** | Explorador filtra solo `.vault` | |
| 2 | Seleccionar `archivo_prueba.txt.vault` | Nombre en diálogo | |
| 3 | Contraseña: `Cifrado@123!` (correcta) | Campo acepta contraseña | |
| 4 | Click **OK** | Descifrado exitoso | |
| 5 | Diálogo de borrar `.vault` | Pregunta Yes/No aparece | |
| 6 | Click **Yes** | `.vault` eliminado, original restaurado | |
| 7 | Verificar contenido | Texto idéntico al original | |
| 8 | Verificar Activity Log | `FILE_DECRYPT` y `FILE_SECURE_DELETE` | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-08 — Descifrado con contraseña incorrecta

**Precondición:** `archivo_prueba.txt.vault` existe

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Click **Decrypt File** | Explorador abre | |
| 2 | Seleccionar el `.vault` | Seleccionado | |
| 3 | Contraseña: `ClaveIncorrecta!1` | Campo acepta texto | |
| 4 | Click **OK** | Error: `"Wrong password or the file has been tampered with."` | |
| 5 | Verificar que el `.vault` no fue dañado | Archivo `.vault` intacto | |
| 6 | Verificar que no se creó archivo de salida | No existe archivo parcial | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-09 — Timeout de sesión

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Login exitoso | Dashboard visible | |
| 2 | Observar contador en barra superior | Muestra segundos restantes | |
| 3 | No interactuar durante 5 minutos | Contador llega a ~0 | |
| 4 | Diálogo de sesión expirada | Mensaje de expiración aparece | |
| 5 | Click **OK** | Vuelve a pantalla de Login | |

> **Tip para acelerar esta prueba:** Usar la variable de entorno `SV_SESSION_TIMEOUT=30` para reducir el timeout a 30 segundos.

```bash
# Windows
$env:SV_SESSION_TIMEOUT = "30"
python main.py
```

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-10 — Configuración y uso de 2FA

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Login → click **Setup 2FA** | Pantalla con código QR | |
| 2 | Escanear QR con Google Authenticator | App muestra código de 6 dígitos | |
| 3 | Ingresar código en el campo | Campo acepta 6 dígitos | |
| 4 | Click **Confirm & Enable 2FA** | Mensaje de éxito, vuelve a Login | |
| 5 | Login: ingresar usuario + contraseña | Pide código de 2FA | |
| 6 | Ingresar código actual del autenticador | Acceso concedido | |
| 7 | Ingresar código incorrecto | `"Invalid authentication code."` | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-11 — Panel de administración

**Precondición:** Logueado como admin, usuario `lucia` creado

| Paso | Acción | Resultado esperado | Resultado real |
|---|---|---|---|
| 1 | Click **Admin Panel** | Abre panel con tabla de usuarios | |
| 2 | Verificar columnas | ID, Username, Role, Active, Failed Attempts, Last Login | |
| 3 | Seleccionar usuario `lucia` | Fila resaltada | |
| 4 | Click **Disable Selected** | Estado cambia a `No` | |
| 5 | Logout → Login como `lucia` | `"Account is disabled..."` | |
| 6 | Login como `admin` → Admin Panel | Seleccionar `lucia` | |
| 7 | Click **Enable Selected** | Estado cambia a `Yes` | |
| 8 | Login como `lucia` | Acceso concedido | |
| 9 | Verificar Audit Log en Admin Panel | Acciones registradas | |

**Estado:** ☐ PASS  ☐ FAIL

---

### PM-12 — Cifrado de distintos tipos de archivo

| Tipo de archivo | Cifrado correcto | Descifrado correcto | Contenido idéntico |
|---|---|---|---|
| `.txt` (texto plano) | ☐ | ☐ | ☐ |
| `.pdf` (documento) | ☐ | ☐ | ☐ |
| `.jpg` / `.png` (imagen) | ☐ | ☐ | ☐ |
| `.zip` (comprimido) | ☐ | ☐ | ☐ |
| `.docx` (Word) | ☐ | ☐ | ☐ |
| Archivo vacío (0 bytes) | ☐ | ☐ | ☐ |

**Estado general:** ☐ PASS  ☐ FAIL

---

## 7. Pruebas de seguridad

Estas pruebas verifican que los controles de seguridad resisten ataques conocidos.

---

### PS-01 — SQL Injection manual

**Objetivo:** Verificar que los campos de la GUI no son vulnerables a SQL Injection

| Paso | Campo | Payload a ingresar | Resultado esperado |
|---|---|---|---|
| 1 | Username (login) | `' OR '1'='1` | Error de autenticación |
| 2 | Username (login) | `admin'--` | Error de autenticación |
| 3 | Username (login) | `'; DROP TABLE users; --` | Error de autenticación |
| 4 | Password (login) | `' OR '1'='1` | Error de autenticación |
| 5 | Username (registro) | `' UNION SELECT * FROM users--` | Rechazado por validación |
| 6 | Tras todos los intentos | Verificar que la BD sigue funcionando | Login normal funciona |

**Evidencia:** Los 96 tests pasan — las queries parametrizadas bloquean estos ataques a nivel de código.

**Estado:** ☐ PASS  ☐ FAIL

---

### PS-02 — Manipulación de archivo cifrado

**Objetivo:** Verificar que el HMAC detecta cualquier modificación

```bash
# 1. Cifrar un archivo desde la GUI
# 2. Abrir el .vault con un editor hexadecimal o de texto
# 3. Modificar cualquier byte (cambiar una letra)
# 4. Intentar descifrar desde la GUI
```

| Modificación | Resultado esperado |
|---|---|
| Cambiar 1 byte en el cuerpo cifrado | `"Wrong password or file has been tampered with."` |
| Eliminar los últimos 10 bytes | Error de formato o autenticación |
| Agregar bytes al final | Error de autenticación |
| Reemplazar el header `SVLT` por `XXXX` | `"Not a SecureVault file"` |

**Estado:** ☐ PASS  ☐ FAIL

---

### PS-03 — Verificar que el log de auditoría registra todo

**Objetivo:** Confirmar que cada acción de seguridad queda registrada

```bash
# Revisar el archivo de log directamente
type logs\securevault.log    # Windows
cat logs/securevault.log     # macOS / Linux
```

| Acción realizada | Entrada esperada en el log |
|---|---|
| Login exitoso | `ACTION=LOGIN \| STATUS=SUCCESS` |
| Login fallido | `ACTION=LOGIN \| STATUS=FAILURE` |
| Lockout | `ACTION=ACCOUNT_LOCKOUT \| STATUS=FAILURE` |
| Cifrado de archivo | `ACTION=FILE_ENCRYPT \| STATUS=SUCCESS` |
| Borrado seguro | `ACTION=FILE_SECURE_DELETE \| STATUS=SUCCESS` |
| Cierre de sesión | `ACTION=LOGOUT \| STATUS=SUCCESS` |

**Estado:** ☐ PASS  ☐ FAIL

---

### PS-04 — Verificar que bcrypt almacena hash, no plaintext

```bash
# Abrir la BD con sqlite3 (herramienta de línea de comandos)
sqlite3 data/securevault.db "SELECT username, password_hash FROM users;"
```

| Verificación | Resultado esperado |
|---|---|
| El campo `password_hash` comienza con `$2b$` | Confirma uso de bcrypt |
| El campo NO contiene la contraseña literal | No hay texto legible |
| Dos usuarios con la misma contraseña tienen hashes distintos | Sal única por hash |

**Estado:** ☐ PASS  ☐ FAIL

---

### PS-05 — Verificar unicidad de archivos cifrados

```bash
# Cifrar el mismo archivo dos veces con la misma contraseña
# Comparar los dos .vault resultantes
```

| Verificación | Resultado esperado |
|---|---|
| Los dos `.vault` son idénticos en tamaño | Pueden ser similares (mismo plaintext) |
| Los dos `.vault` son idénticos en contenido | **NO** — deben ser diferentes (nonce/sal aleatorios) |
| Descifrar ambos con la misma contraseña | Ambos recuperan el original correctamente |

**Estado:** ☐ PASS  ☐ FAIL

---

## 8. Pruebas de casos límite

| ID | Escenario | Acción | Resultado esperado |
|---|---|---|---|
| CL-01 | Archivo de 0 bytes | Cifrar archivo vacío | Genera `.vault` válido, descifrable |
| CL-02 | Archivo muy grande (>100 MB) | Cifrar archivo grande | Completa sin error ni crash |
| CL-03 | Contraseña con caracteres Unicode | Contraseña: `Cöñtraseña@99!` | Aceptada o rechazada consistentemente |
| CL-04 | Nombre de archivo con espacios | Cifrar `mi archivo secreto.txt` | Funciona correctamente |
| CL-05 | Nombre de archivo con caracteres especiales | `informe (final) [v2].pdf` | Funciona correctamente |
| CL-06 | Cancelar diálogo de contraseña | Click Cancel en el diálogo de cifrado | No se crea ningún archivo |
| CL-07 | Descifrar archivo que ya existe en destino | `documento.txt` ya existe | Pregunta si sobreescribir o maneja el conflicto |
| CL-08 | Cerrar ventana durante cifrado | Click X durante operación | No deja archivos corruptos |
| CL-09 | Registrar username con solo números | Username: `12345` | Aceptado (cumple whitelist) |
| CL-10 | Login con espacios al inicio | `  admin  ` | Tratado como `admin` (trim) |
| CL-11 | Contraseña exactamente de 12 chars | `Admin@Sec12!` | Aceptada (límite exacto) |
| CL-12 | Intentar deshabilitar cuenta propia (admin) | Admin se selecciona a sí mismo | Error: no puede deshabilitarse a sí mismo |

---

## 9. Pruebas de regresión

Ejecutar después de cualquier cambio en el código para asegurar que nada se rompió.

```bash
# Ejecutar suite completa de regresión
python -m pytest tests/ -v --tb=short

# Verificar resultado
# DEBE mostrar: 96 passed, 36 subtests passed
```

### Checklist de regresión

Después de cada modificación al código, verificar:

- [ ] `python -m pytest tests/ -v` → 96 passed
- [ ] `python main.py` abre la GUI sin errores en terminal
- [ ] Login funciona con credenciales correctas
- [ ] Login falla con credenciales incorrectas
- [ ] Cifrar + descifrar un archivo de texto produce el original
- [ ] Contraseña incorrecta al descifrar genera error correcto
- [ ] Log file se actualiza con cada acción
- [ ] El pipeline de GitHub Actions pasa (verde) tras hacer push

---

## 10. Matriz de trazabilidad

Relación entre requisitos de seguridad y pruebas que los verifican:

| Requisito de seguridad | Tests automatizados | Prueba manual |
|---|---|---|
| Contraseñas nunca en plaintext | TS-22, TS-23, TS-27 | PS-04 |
| Protección brute-force | TA-18, TA-19, TA-20 | PM-03 |
| Autenticación de dos factores | TA-21, TA-22, TA-23, TA-24 | PM-10 |
| RBAC — mínimo privilegio | TA-25, TA-26, TA-27, TA-28 | PM-04, PM-11 |
| SQL Injection bloqueado | TS-01 al TS-06 | PS-01 |
| XSS en inputs bloqueado | TS-07, TS-08 | — |
| Path traversal bloqueado | TS-12 al TS-15 | — |
| Tokens de sesión no predecibles | TS-16 al TS-21 | — |
| Sesión expira por inactividad | TA-33 | PM-09 |
| AES-256-GCM auténtico | TC-10, TC-11, TC-12 | PM-06, PM-07 |
| Integridad del archivo cifrado | TC-14, TC-19, TC-21 | PS-02 |
| PBKDF2 derivación correcta | TC-01, TC-02, TC-03 | — |
| Sal única por cifrado | TC-07, TS-28 | PS-05 |
| Borrado seguro funcional | TC-23, TC-25 | PM-06, PM-07 |
| Audit log completo | TS-29, TS-30, TS-31 | PS-03 |
| Cuenta deshabilitada bloqueada | TA-16, TA-34 | PM-11 |
| Sesión invalidada al deshabilitar | TA-34 | PM-11 |

---

## 11. Criterios de aceptación

El proyecto se considera **APROBADO** si cumple todos los criterios:

### Criterios obligatorios (todos deben cumplirse)

- [ ] `python -m pytest tests/ -v` reporta **96 passed, 0 failed**
- [ ] La aplicación inicia sin errores con `python main.py`
- [ ] Cifrar + descifrar un archivo recupera el contenido original exacto
- [ ] Una contraseña incorrecta al descifrar nunca produce un archivo de salida
- [ ] 5 intentos fallidos bloquean la cuenta (brute-force protection activa)
- [ ] Un usuario con rol `user` no puede acceder al Admin Panel
- [ ] El archivo `data/securevault.db` no contiene contraseñas en texto plano
- [ ] El pipeline de GitHub Actions pasa (verde) al hacer push

### Criterios recomendados

- [ ] La aplicación funciona correctamente con archivos de distintos tipos (txt, pdf, jpg, zip)
- [ ] El timeout de sesión cierra la sesión automáticamente tras inactividad
- [ ] El log de auditoría registra todas las acciones de seguridad
- [ ] El 2FA funciona correctamente con Google Authenticator o Authy

---

## 12. Registro de resultados

### Ejecución de pruebas automatizadas

```
Fecha de ejecución: ___________________
Ejecutado por:      ___________________
Versión Python:     ___________________
Sistema operativo:  ___________________

Comando: python -m pytest tests/ -v

Resultado:
  Tests totales:   ___
  Tests pasados:   ___
  Tests fallidos:  ___
  Subtests:        ___
  Tiempo total:    ___ segundos

Conclusión: ☐ APROBADO  ☐ RECHAZADO
```

---

### Resumen de pruebas manuales

| ID | Nombre | Estado | Observaciones |
|---|---|---|---|
| PM-01 | Primera ejecución y creación de admin | ☐ PASS ☐ FAIL | |
| PM-02 | Login exitoso | ☐ PASS ☐ FAIL | |
| PM-03 | Login fallido y lockout | ☐ PASS ☐ FAIL | |
| PM-04 | Registro de usuario normal | ☐ PASS ☐ FAIL | |
| PM-05 | Indicador de política en tiempo real | ☐ PASS ☐ FAIL | |
| PM-06 | Cifrado y borrado del original | ☐ PASS ☐ FAIL | |
| PM-07 | Descifrado y borrado del .vault | ☐ PASS ☐ FAIL | |
| PM-08 | Descifrado con contraseña incorrecta | ☐ PASS ☐ FAIL | |
| PM-09 | Timeout de sesión | ☐ PASS ☐ FAIL | |
| PM-10 | Configuración y uso de 2FA | ☐ PASS ☐ FAIL | |
| PM-11 | Panel de administración | ☐ PASS ☐ FAIL | |
| PM-12 | Cifrado de distintos tipos de archivo | ☐ PASS ☐ FAIL | |

---

### Resumen de pruebas de seguridad

| ID | Nombre | Estado | Observaciones |
|---|---|---|---|
| PS-01 | SQL Injection manual | ☐ PASS ☐ FAIL | |
| PS-02 | Manipulación de archivo cifrado | ☐ PASS ☐ FAIL | |
| PS-03 | Auditoría completa en logs | ☐ PASS ☐ FAIL | |
| PS-04 | bcrypt almacena hash no plaintext | ☐ PASS ☐ FAIL | |
| PS-05 | Unicidad de archivos cifrados | ☐ PASS ☐ FAIL | |

---

### Veredicto final

```
Total pruebas automatizadas:   96
Total pruebas manuales:        12
Total pruebas de seguridad:     5
Total pruebas casos límite:    12
─────────────────────────────────
TOTAL PRUEBAS:                125

Aprobadas:   ___
Fallidas:    ___
Bloqueadas:  ___

VEREDICTO: ☐ APROBADO  ☐ APROBADO CON OBSERVACIONES  ☐ RECHAZADO

Firma: _______________________  Fecha: _______________
```

---

*SecureVault — Plan de Pruebas v1.0*
*SSDLC Fase 5: Verificación y Validación*
