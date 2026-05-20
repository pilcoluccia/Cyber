# Manual de Usuario — SecureVault
### Herramienta de Cifrado Seguro de Archivos

---

## Tabla de Contenidos

1. [¿Qué es SecureVault?](#1-qué-es-securevault)
2. [Requisitos del sistema](#2-requisitos-del-sistema)
3. [Instalación](#3-instalación)
4. [Primera ejecución](#4-primera-ejecución)
5. [Pantalla de Login](#5-pantalla-de-login)
6. [Pantalla de Registro](#6-pantalla-de-registro)
7. [Configurar Autenticación de Dos Factores (2FA)](#7-configurar-autenticación-de-dos-factores-2fa)
8. [Dashboard principal](#8-dashboard-principal)
9. [Cifrar un archivo](#9-cifrar-un-archivo)
10. [Descifrar un archivo](#10-descifrar-un-archivo)
11. [Panel de Administración](#11-panel-de-administración)
12. [Cierre de sesión y timeout](#12-cierre-de-sesión-y-timeout)
13. [Ejecutar las pruebas automatizadas](#13-ejecutar-las-pruebas-automatizadas)
14. [Variables de entorno (configuración avanzada)](#14-variables-de-entorno-configuración-avanzada)
15. [Estructura de archivos generados](#15-estructura-de-archivos-generados)
16. [Preguntas frecuentes y errores comunes](#16-preguntas-frecuentes-y-errores-comunes)
17. [Resumen de controles de seguridad](#17-resumen-de-controles-de-seguridad)
18. [Pipeline CI/CD (GitHub Actions)](#18-pipeline-cicd-github-actions)

---

## 1. ¿Qué es SecureVault?

SecureVault es una aplicación de escritorio que permite **cifrar y descifrar cualquier tipo de archivo** de forma segura usando criptografía estándar de la industria (AES-256-GCM). Solo quien tenga la contraseña correcta puede recuperar el contenido original.

Incluye un sistema completo de usuarios con:
- Autenticación por contraseña (hasheada con bcrypt)
- Segundo factor de autenticación (2FA/TOTP)
- Roles: `admin` y `user`
- Registro de auditoría de todas las acciones
- Protección automática contra fuerza bruta

---

## 2. Requisitos del sistema

| Requisito | Versión mínima |
|---|---|
| Python | 3.9 o superior |
| Sistema operativo | Windows 10/11, macOS 12+, Ubuntu 20.04+ |
| Espacio en disco | 50 MB |
| Conexión a internet | No requerida |

---

## 3. Instalación

### Paso 1 — Verificar Python

Abrir una terminal (CMD, PowerShell o Terminal) y ejecutar:

```bash
python --version
```

Debe mostrar `Python 3.9.x` o superior. Si no está instalado, descargarlo desde [python.org](https://python.org).

---

### Paso 2 — Ir a la carpeta del proyecto

```bash
cd ruta/a/SecureVault
```

Por ejemplo en Windows:
```bash
cd D:\Proyectos\Lucia\Cyber\SecureVault
```

---

### Paso 3 — Crear entorno virtual (recomendado)

```bash
# Crear entorno
python -m venv .venv

# Activar en Windows
.venv\Scripts\activate

# Activar en macOS / Linux
source .venv/bin/activate
```

> Cuando el entorno está activo verás `(.venv)` al inicio de la línea de la terminal.

---

### Paso 4 — Instalar dependencias

```bash
pip install -r requirements.txt
```

Salida esperada:
```
Successfully installed bcrypt-4.x cryptography-42.x pyotp-2.x qrcode-7.x Pillow-10.x
```

---

## 4. Primera ejecución

Ejecutar la aplicación con:

```bash
python main.py
```

### Al arrancar por primera vez

Como no existe ninguna cuenta de administrador, el programa lo solicita **en la terminal** antes de abrir la ventana gráfica:

```
============================================================
  SecureVault – First Run Setup
  No admin account found. Please create one now.
============================================================
Admin username: admin
Admin password:
Confirm password:

[+] Admin account 'admin' created successfully.
    You can now log in via the GUI.
```

> **Nota:** La contraseña no se muestra mientras se escribe (comportamiento normal y seguro).

### Política de contraseña obligatoria

La contraseña del administrador debe cumplir:

- Mínimo **12 caracteres**
- Al menos **1 letra mayúscula**
- Al menos **1 letra minúscula**
- Al menos **1 número**
- Al menos **1 carácter especial** (`!@#$%^&*()_+-=[]{}|;:,.<>?`)

Ejemplo de contraseña válida: `Admin@Secure123!`

---

## 5. Pantalla de Login

Después de crear el administrador (o en ejecuciones posteriores), se abre la ventana gráfica:

```
┌─────────────────────────────────────┐
│          SecureVault                │
│     Secure File Encryption          │
│                                     │
│  Username: [________________]       │
│  Password: [················]       │
│  □ Show password                    │
│                                     │
│       [      Login      ]           │
│       [  Create Account ]           │
└─────────────────────────────────────┘
```

### Campos

| Campo | Descripción |
|---|---|
| **Username** | Nombre de usuario registrado |
| **Password** | Contraseña de la cuenta |
| **Show password** | Casilla para mostrar/ocultar la contraseña en pantalla |

### Comportamiento de seguridad

- Si el usuario o contraseña son incorrectos aparece: `"Invalid username or password."`
- El mensaje es **idéntico** tanto si el usuario no existe como si la contraseña es incorrecta (evita que un atacante descubra qué cuentas existen)
- Después de **5 intentos fallidos** la cuenta se bloquea automáticamente por **15 minutos**
- También se puede pulsar **Enter** en el campo contraseña para iniciar sesión

---

## 6. Pantalla de Registro

Accesible desde el botón **Create Account** en el Login.

```
┌─────────────────────────────────────┐
│         Create Account              │
│                                     │
│  Username: [________________]       │
│  Password: [················]       │
│  ✔ At least 12 characters           │
│  ✔ Uppercase letter                 │
│  ✘ Digit                            │
│  ✘ Special character                │
│                                     │
│  Confirm Password: [·············]  │
│  Role: [user ▼]                     │
│                                     │
│       [     Register    ]           │
│       [  Back to Login  ]           │
└─────────────────────────────────────┘
```

### Campos

| Campo | Descripción |
|---|---|
| **Username** | Entre 3 y 64 caracteres. Solo letras, números, `_`, `-`, `.` |
| **Password** | Debe cumplir la política de seguridad |
| **Indicador de política** | Se actualiza en tiempo real mientras se escribe la contraseña |
| **Confirm Password** | Debe coincidir exactamente con el campo anterior |
| **Role** | `user` (operaciones de archivo) o `admin` (gestión + auditoría) |

### Roles disponibles

| Rol | Puede hacer |
|---|---|
| `user` | Cifrar archivos, descifrar archivos |
| `admin` | Todo lo anterior + ver todos los usuarios + ver log de auditoría completo + habilitar/deshabilitar cuentas |

---

## 7. Configurar Autenticación de Dos Factores (2FA)

La autenticación de dos factores añade una segunda capa de seguridad. Además de la contraseña, se requiere un código de 6 dígitos que cambia cada 30 segundos.

### Configuración inicial

1. Hacer login en la aplicación
2. En el Dashboard, hacer click en **Setup 2FA**
3. Se abre la pantalla de configuración:

```
┌─────────────────────────────────────────┐
│              Set Up 2FA                 │
│                                         │
│  Scan this QR code with your            │
│  authenticator app                      │
│                                         │
│       ┌─────────────────┐               │
│       │  ▓▓  ▓  ▓▓▓▓▓  │               │
│       │  ▓  ▓▓▓  ▓  ▓  │               │
│       │  ▓▓▓  ▓▓▓  ▓▓  │               │
│       └─────────────────┘               │
│                                         │
│  Manual key: JBSWY3DPEHPK3PXP           │
│                                         │
│  Enter the 6-digit code to confirm:     │
│  [        ]                             │
│                                         │
│   [ Confirm & Enable 2FA ]              │
│   [ Skip (not recommended)]             │
└─────────────────────────────────────────┘
```

4. Escanear el código QR con una aplicación autenticadora:
   - **Google Authenticator** (Android / iOS)
   - **Authy** (Android / iOS / Desktop)
   - **Microsoft Authenticator**
5. La app autenticadora mostrará un código de 6 dígitos
6. Escribir ese código en el campo y hacer click en **Confirm & Enable 2FA**

> Si no se puede escanear el QR, se puede ingresar la **clave manual** directamente en la app autenticadora.

### Login con 2FA activo

Una vez configurado, el proceso de login tiene dos pasos:

```
Paso 1: Usuario + Contraseña  →  correcto
             ↓
Paso 2: Código de 6 dígitos del autenticador  →  correcto
             ↓
         Acceso concedido
```

El código cambia cada **30 segundos** y solo es válido en ese intervalo.

---

## 8. Dashboard principal

Pantalla principal después de iniciar sesión correctamente.

```
┌──────────────────────────────────────────────────────────┐
│ SecureVault    lucia | Role: USER              Sesión: 287s│
├──────────────────────────────────────────────────────────┤
│                                                          │
│  [Encrypt File] [Decrypt File] [Setup 2FA] [Logout]      │
│                                                          │
│  Activity Log                                            │
│ ┌──────────────────────────────────────────────────────┐ │
│ │ [2026-05-19T10:32:01]  LOGIN_SUCCESS      [OK]       │ │
│ │ [2026-05-19T10:33:15]  FILE_ENCRYPT       [OK]  ...  │ │
│ │ [2026-05-19T10:34:02]  FILE_DECRYPT       [OK]  ...  │ │
│ └──────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────┘
```

### Elementos del Dashboard

| Elemento | Descripción |
|---|---|
| **Barra superior** | Muestra el nombre de usuario, rol y contador de tiempo de sesión restante |
| **Contador de sesión** | Cuenta regresiva en segundos. Cuando llega a 0 la sesión se cierra automáticamente |
| **Encrypt File** | Abre el diálogo para seleccionar y cifrar un archivo |
| **Decrypt File** | Abre el diálogo para seleccionar y descifrar un archivo `.vault` |
| **Setup 2FA** | Configura o reconfigura la autenticación de dos factores |
| **Admin Panel** | Visible solo para cuentas con rol `admin` |
| **Logout** | Cierra la sesión y vuelve al Login |
| **Activity Log** | Muestra las últimas 50 acciones del usuario con fecha, hora y resultado |

---

## 9. Cifrar un archivo

### Paso a paso

**1.** Click en **Encrypt File**

**2.** Se abre el explorador de archivos. Seleccionar cualquier archivo (`.txt`, `.pdf`, `.jpg`, `.docx`, `.zip`, etc.)

**3.** Se abre el diálogo de contraseña:

```
┌──────────────────────────────┐
│     Encryption password      │
│                              │
│  [____________________]      │
│                              │
│     [  OK  ]  [ Cancel ]     │
└──────────────────────────────┘
```

> **Importante:** Esta contraseña es **independiente** de la contraseña de login. Es la clave que se usará para cifrar el archivo. Si se olvida, el archivo **no puede ser recuperado**.

**4.** Tras cifrar exitosamente, aparece la pregunta:

```
┌──────────────────────────────────────────────────────┐
│             Encryption successful                     │
│                                                       │
│  File encrypted successfully:                         │
│  D:\...\documento.pdf.vault                           │
│                                                       │
│  Do you want to SECURELY DELETE the original file?    │
│                                                       │
│  Yes → original is overwritten 3 times then deleted   │
│  No  → original file is kept as-is                    │
│                                                       │
│              [ Yes ]  [ No ]                          │
└──────────────────────────────────────────────────────┘
```

| Respuesta | Resultado |
|---|---|
| **Yes** | El archivo original se sobreescribe 3 veces con datos aleatorios y luego se elimina. Solo queda el `.vault`. |
| **No** | El archivo original permanece intacto junto al `.vault`. Útil para verificar que el cifrado es correcto antes de borrar. |

### Resultado en disco

```
Antes:    documento.pdf
Después:  documento.pdf.vault   ← archivo cifrado (ilegible sin contraseña)
          documento.pdf         ← eliminado si se respondió "Yes"
```

### ¿Cómo se cifra internamente?

1. Se genera una **sal aleatoria** de 128 bits única para este archivo
2. Se deriva una clave de 256 bits a partir de tu contraseña + la sal (100.000 iteraciones PBKDF2)
3. El archivo se cifra con **AES-256-GCM** (cifrado + verificación de integridad)
4. Se calcula un **HMAC-SHA256** del resultado (segunda capa de integridad)
5. Todo se empaqueta en el archivo `.vault`

---

## 10. Descifrar un archivo

### Paso a paso

**1.** Click en **Decrypt File**

**2.** Se abre el explorador mostrando únicamente archivos `.vault`. Seleccionar el archivo a descifrar.

**3.** Ingresar la contraseña que se usó al cifrar

**4.** Si la contraseña es correcta, el archivo original es recuperado y aparece la pregunta:

```
┌──────────────────────────────────────────────────────┐
│             Decryption successful                     │
│                                                       │
│  File decrypted successfully:                         │
│  D:\...\documento.pdf                                 │
│                                                       │
│  Do you want to SECURELY DELETE the encrypted         │
│  .vault file?                                         │
│                                                       │
│  Yes → .vault is overwritten 3 times then deleted     │
│  No  → .vault file is kept as-is                      │
│                                                       │
│              [ Yes ]  [ No ]                          │
└──────────────────────────────────────────────────────┘
```

| Respuesta | Resultado |
|---|---|
| **Yes** | El `.vault` es eliminado de forma segura. Solo queda el archivo original recuperado. |
| **No** | Ambos archivos permanecen en disco. |

### Errores posibles al descifrar

| Error mostrado | Causa |
|---|---|
| `"Wrong password or the file has been tampered with."` | La contraseña es incorrecta **o** alguien modificó el archivo `.vault` |
| `"Could not decrypt the file."` | El archivo está corrupto o no es un archivo SecureVault válido |

> **Nota de seguridad:** No es posible distinguir entre "contraseña incorrecta" y "archivo manipulado" — ambos casos muestran el mismo error para evitar dar pistas a un atacante.

---

## 11. Panel de Administración

Solo accesible para usuarios con rol `admin`. Se accede desde el botón **Admin Panel** en el Dashboard.

```
┌────────────────────────────────────────────────────────────────┐
│  Admin Panel                          [ Back to Dashboard ]     │
├────────────────────────────────────────────────────────────────┤
│  ID │ Username │ Role  │ Active │ Failed Attempts │ Last Login  │
│  1  │ admin    │ admin │ Yes    │ 0               │ 2026-05-19  │
│  2  │ lucia    │ user  │ Yes    │ 0               │ 2026-05-19  │
│  3  │ test01   │ user  │ No     │ 5               │ Never       │
├────────────────────────────────────────────────────────────────┤
│  [ Enable Selected ]  [ Disable Selected ]  [ Refresh ]        │
├────────────────────────────────────────────────────────────────┤
│  Audit Log (all users)                                          │
│  [2026-05-19T10:31:00]  admin    LOGIN_SUCCESS        [OK]      │
│  [2026-05-19T10:31:45]  lucia    FILE_ENCRYPT         [OK]      │
│  [2026-05-19T10:32:10]  test01   LOGIN_FAIL            [FAIL]   │
└────────────────────────────────────────────────────────────────┘
```

### Tabla de usuarios

| Columna | Descripción |
|---|---|
| **ID** | Identificador único del usuario |
| **Username** | Nombre de usuario |
| **Role** | `admin` o `user` |
| **Active** | `Yes` = cuenta activa / `No` = cuenta deshabilitada |
| **Failed Attempts** | Número de intentos de login fallidos desde el último éxito |
| **Last Login** | Fecha y hora del último inicio de sesión exitoso |

### Acciones disponibles

| Botón | Acción |
|---|---|
| **Enable Selected** | Habilita la cuenta seleccionada (si estaba deshabilitada) |
| **Disable Selected** | Deshabilita la cuenta. El usuario no podrá iniciar sesión. Todas sus sesiones activas se invalidan inmediatamente. |
| **Refresh** | Recarga la tabla con datos actualizados |

> Un administrador **no puede deshabilitarse a sí mismo** — la aplicación lo impide.

### Log de auditoría completo

La sección inferior muestra los últimos 200 eventos de **todos los usuarios** con:
- Fecha y hora exacta (formato ISO)
- Nombre de usuario
- Tipo de acción
- Resultado (`OK` o `FAIL`)

---

## 12. Cierre de sesión y timeout

### Logout manual

Click en el botón **Logout** en el Dashboard. La sesión se invalida inmediatamente y se vuelve a la pantalla de Login.

### Timeout automático por inactividad

Si no se realiza ninguna acción durante **5 minutos**, la aplicación cierra la sesión automáticamente:

```
┌────────────────────────────────┐
│         Session Expired        │
│                                │
│  Your session has expired due  │
│  to inactivity. Please log in  │
│  again.                        │
│                                │
│             [ OK ]             │
└────────────────────────────────┘
```

El contador de sesión en la barra superior muestra el tiempo restante en segundos. Se puede ver cómo disminuye en tiempo real.

---

## 13. Ejecutar las pruebas automatizadas

Las pruebas verifican automáticamente que todos los controles de seguridad funcionan correctamente.

### Ejecutar todas las pruebas

```bash
python -m pytest tests/ -v
```

### Ejecutar por módulo

```bash
# Solo pruebas de autenticación
python -m pytest tests/test_auth.py -v

# Solo pruebas criptográficas
python -m pytest tests/test_crypto.py -v

# Solo pruebas de seguridad
python -m pytest tests/test_security.py -v
```

### Ejecutar con reporte de cobertura

```bash
python -m pytest tests/ --cov=. --cov-report=term-missing
```

### Resultado esperado

```
96 passed, 36 subtests passed in ~34 seconds
```

### ¿Qué prueba cada archivo?

| Archivo | Qué verifica |
|---|---|
| `test_auth.py` | Registro, login, bloqueo de cuenta, TOTP, RBAC, expiración de sesión |
| `test_crypto.py` | Cifrado, descifrado, detección de archivos manipulados, borrado seguro |
| `test_security.py` | SQL injection (8 payloads), XSS, null bytes, path traversal, session forgery |

---

## 14. Variables de entorno (configuración avanzada)

El comportamiento de seguridad puede ajustarse sin modificar el código:

```bash
# Windows PowerShell
$env:SV_SESSION_TIMEOUT = "600"      # Timeout de sesión en segundos (default: 300)
$env:SV_MAX_LOGIN_ATTEMPTS = "3"     # Intentos antes de bloqueo (default: 5)
$env:SV_LOCKOUT_DURATION = "1800"    # Duración del bloqueo en segundos (default: 900)
$env:SV_PBKDF2_ITERATIONS = "200000" # Iteraciones de derivación de clave (default: 100000)

python main.py
```

```bash
# macOS / Linux
SV_SESSION_TIMEOUT=600 SV_MAX_LOGIN_ATTEMPTS=3 python main.py
```

| Variable | Default | Descripción |
|---|---|---|
| `SV_SESSION_TIMEOUT` | `300` | Segundos de inactividad antes de cerrar sesión |
| `SV_MAX_LOGIN_ATTEMPTS` | `5` | Intentos fallidos antes de bloquear la cuenta |
| `SV_LOCKOUT_DURATION` | `900` | Segundos que dura el bloqueo de cuenta |
| `SV_PBKDF2_ITERATIONS` | `100000` | Iteraciones para derivar la clave de cifrado. Más = más seguro pero más lento |

---

## 15. Estructura de archivos generados

Después de usar la aplicación, la carpeta del proyecto contiene:

```
SecureVault/
│
├── main.py                  ← Punto de entrada
├── auth.py                  ← Módulo de autenticación
├── crypto_engine.py         ← Motor criptográfico
├── gui.py                   ← Interfaz gráfica
├── database.py              ← Base de datos
├── security_logger.py       ← Sistema de logs
├── config.py                ← Configuración de seguridad
│
├── data/
│   └── securevault.db       ← Base de datos SQLite (usuarios, sesiones, logs)
│
├── keys/
│   └── db.key               ← Clave de cifrado de campos sensibles de la BD
│                              ⚠️ NUNCA compartir ni eliminar este archivo
│
├── logs/
│   ├── securevault.log      ← Log general de la aplicación
│   └── securevault.log.1    ← Copias de rotación automática
│
├── tests/
│   ├── test_auth.py
│   ├── test_crypto.py
│   └── test_security.py
│
└── requirements.txt
```

### Archivos críticos

| Archivo | Importancia | ¿Qué pasa si se pierde? |
|---|---|---|
| `data/securevault.db` | Alta | Se pierden todos los usuarios y el log de auditoría |
| `keys/db.key` | Crítica | Los secretos TOTP almacenados en la BD no pueden descifrarse |
| Archivos `.vault` | Alta | Sin ellos no hay nada que descifrar |

> **Advertencia:** La contraseña de cifrado de cada archivo **no se almacena en ningún lugar**. Si se olvida, el archivo cifrado es irrecuperable.

---

## 16. Preguntas frecuentes y errores comunes

### "Invalid username or password" en login
- Verificar que el usuario exista (creado en registro o primer arranque)
- La contraseña distingue mayúsculas y minúsculas
- Si hubo 5 intentos fallidos, esperar 15 minutos o ajustar `SV_LOCKOUT_DURATION`

### "Account is disabled"
- Un administrador ha deshabilitado la cuenta
- Contactar al admin para que la habilite desde el Admin Panel

### "Wrong password or the file has been tampered with"
- La contraseña ingresada no coincide con la usada al cifrar
- El archivo `.vault` fue modificado o corrompido después del cifrado
- Verificar que el archivo no haya sido renombrado, copiado o modificado

### "Could not encrypt/decrypt the file"
- El archivo de origen no existe o fue movido
- No hay permisos de escritura en la carpeta destino
- Ver `logs/securevault.log` para el detalle técnico del error

### La ventana no abre / error de dependencias
```bash
# Reinstalar dependencias
pip install -r requirements.txt --force-reinstall
```

### El QR de 2FA no aparece correctamente
- Verificar que Pillow está instalado: `pip install Pillow`
- En Linux puede ser necesario: `sudo apt install python3-tk`

### Error al ejecutar en macOS
```bash
# Si tkinter no está disponible
brew install python-tk
```

---

## 17. Resumen de controles de seguridad

| Control | Implementación | Estándar |
|---|---|---|
| Cifrado de archivos | AES-256-GCM | NIST SP 800-38D |
| Derivación de clave | PBKDF2-HMAC-SHA256, 100.000 iter. | NIST SP 800-132 |
| Hash de contraseñas | bcrypt, factor de costo 12 | OWASP Password Storage |
| Integridad de archivos | HMAC-SHA256 | RFC 2104 |
| Autenticación 2FA | TOTP RFC 6238 | RFC 6238 |
| Tokens de sesión | 256 bits aleatorios | OWASP Session Management |
| Prevención SQL Injection | Queries parametrizadas | OWASP Top 10 A03 |
| Control de acceso | RBAC (admin/user) | NIST SP 800-162 |
| Protección brute-force | Lockout tras 5 intentos | OWASP Authentication |
| Logs de auditoría | Rotación automática, structurados | ISO 27001 A.12.4 |
| Borrado seguro | 3 pasadas de sobreescritura | DoD 5220.22-M |

---

## 18. Pipeline CI/CD (GitHub Actions)

El repositorio incluye un pipeline de integración continua que se ejecuta automáticamente en GitHub cada vez que se sube código nuevo. No requiere ninguna acción manual.

### ¿Qué desencadena el pipeline?

- Cualquier `git push` a las ramas `main` o `master`
- Cualquier Pull Request hacia esas ramas

### Los 3 trabajos del pipeline

#### Job 1 — Pruebas automatizadas (pytest)

Instala Python 3.12, las dependencias del proyecto y ejecuta los 96 tests automáticos. Si algún test falla, el pipeline se marca en rojo y se notifica al equipo.

```
✅ Run Security Test Suite
   96 passed, 36 subtests passed in ~34s
```

#### Job 2 — Análisis estático de seguridad (Bandit)

Bandit analiza el código Python en busca de patrones inseguros sin ejecutarlo:
- Contraseñas o claves escritas directamente en el código
- Uso de funciones criptográficas débiles
- Queries SQL sin parametrizar
- Manejo inseguro de archivos temporales

Solo reporta problemas de severidad media y alta (`-ll -ii`). Los resultados se guardan en `bandit-report.json`.

#### Job 3 — Auditoría de dependencias (pip-audit)

Consulta la base de datos de vulnerabilidades CVE y verifica si alguna de las librerías del `requirements.txt` tiene vulnerabilidades conocidas. Los resultados se guardan en `pip-audit-report.json`.

### ¿Dónde ver los resultados?

1. Ir al repositorio en GitHub
2. Click en la pestaña **Actions**
3. Cada ejecución muestra los 3 jobs con indicadores visuales:
   - ✅ Verde = todos los checks pasaron
   - ❌ Rojo = algún job falló
4. Click en cualquier job para ver el log completo

### ¿Por qué importa esto?

El pipeline implementa la fase de **CI/CD del SSDLC**. Garantiza que:
- Ningún cambio que rompa un test llegue a la rama principal
- El código siempre es escaneado por vulnerabilidades antes de integrarse
- Las dependencias se auditan automáticamente con cada cambio

> **Nota:** En el entorno de CI, `SV_PBKDF2_ITERATIONS` está reducido a 10.000 iteraciones para acelerar los tests. En producción local el valor es 100.000.

---

*SecureVault — Desarrollado como proyecto de evaluación universitaria de Ciberseguridad*
*Implementa todas las fases del Secure Software Development Lifecycle (SSDLC)*
