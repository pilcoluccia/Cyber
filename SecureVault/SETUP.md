# SecureVault — Guía de Instalación y Arranque

---

## Requisitos previos

- Python 3.9 o superior → [python.org](https://python.org)
- Git → [git-scm.com](https://git-scm.com)

Verificar que están instalados:

```bash
python --version
git --version
```

---

## 1. Clonar el repositorio

```bash
git clone https://github.com/pilcoluccia/Cyber.git
cd Cyber/SecureVault
```

---

## 2. Crear entorno virtual

```bash
# Crear
python -m venv .venv

# Activar en Windows
.venv\Scripts\activate

# Activar en macOS / Linux
source .venv/bin/activate
```

> Sabrás que está activo porque aparece `(.venv)` al inicio de la línea en la terminal.

---

## 3. Instalar dependencias

```bash
pip install -r requirements.txt
```

Instala estas librerías de seguridad:

| Librería | Para qué sirve |
|---|---|
| `cryptography` | Cifrado AES-256-GCM y derivación de clave PBKDF2 |
| `bcrypt` | Hashear contraseñas de forma segura |
| `pyotp` | Generar y verificar códigos de 2FA (TOTP) |
| `qrcode` + `Pillow` | Mostrar el código QR para configurar el autenticador |

---

## 4. Ejecutar la aplicación

```bash
python main.py
```

---

## 5. ¿Qué pasa la primera vez?

La aplicación **no abre la ventana todavía**. Primero pide crear una cuenta de administrador directo en la terminal:

```
============================================================
  SecureVault – First Run Setup
  No admin account found. Please create one now.
============================================================
Admin username: admin
Admin password:
Confirm password:

[+] Admin account 'admin' created successfully.
```

La contraseña debe tener mínimo 12 caracteres, mayúsculas, minúsculas, número y símbolo especial.
Ejemplo válido: `Admin@Secure123!`

Después de crear el admin, **se abre la ventana gráfica** y ya puedes hacer login.

> Esta pantalla de terminal solo aparece **una vez**. En los arranques siguientes la app abre directamente la GUI.

---

## 6. ¿Qué pasa en arranques siguientes?

```bash
python main.py   # abre la GUI directamente, sin pasar por terminal
```

---

## 7. Ejecutar los tests

```bash
python -m pytest tests/ -v
```

### ¿Para qué son los tests?

Los tests **no prueban la interfaz visual** — prueban que los controles de seguridad funcionan correctamente de forma automática:

| Archivo de test | Qué verifica |
|---|---|
| `tests/test_auth.py` | Login, registro, bloqueo tras 5 intentos, 2FA, roles, sesiones |
| `tests/test_crypto.py` | Que el cifrado y descifrado son correctos, que una contraseña equivocada falla, que detecta archivos manipulados |
| `tests/test_security.py` | Que SQL injection, XSS y path traversal no funcionan |

### Resultado esperado

```
96 passed, 36 subtests passed in ~34 seconds
```

Si ves ese resultado, **toda la lógica de seguridad está funcionando correctamente**.

---

## Estructura del proyecto

```
SecureVault/
├── main.py              ← Punto de entrada — ejecutar esto
├── config.py            ← Parámetros de seguridad
├── auth.py              ← Login, 2FA, roles, sesiones
├── crypto_engine.py     ← Cifrado AES-256-GCM
├── database.py          ← Base de datos SQLite
├── security_logger.py   ← Registro de eventos
├── gui.py               ← Interfaz gráfica (Tkinter)
├── requirements.txt     ← Dependencias
├── tests/               ← Pruebas automatizadas
├── data/                ← Se crea al ejecutar (base de datos)
├── logs/                ← Se crea al ejecutar (registros)
└── keys/                ← Se crea al ejecutar (claves de cifrado)
```

> Las carpetas `data/`, `logs/` y `keys/` se crean automáticamente al arrancar por primera vez.

---

## 8. Pipeline de CI/CD (GitHub Actions)

Al hacer `git push`, GitHub ejecuta automáticamente 3 verificaciones de seguridad:

| Job | Herramienta | Qué hace |
|---|---|---|
| `security-tests` | pytest | Ejecuta los 96 tests automáticos |
| `sast-bandit` | Bandit | Analiza el código en busca de vulnerabilidades |
| `dependency-check` | pip-audit | Audita las dependencias contra CVEs conocidos |

Ver resultados: repositorio en GitHub → pestaña **Actions** → verde = todo bien, rojo = algo falló.

---

## Resumen en 4 comandos

```bash
git clone https://github.com/pilcoluccia/Cyber.git
cd Cyber/SecureVault
pip install -r requirements.txt
python main.py
```
