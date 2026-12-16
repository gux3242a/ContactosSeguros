# Contactos seguros: Gmail + AES-128

Aplicación multiplataforma (**Windows y Android**) hecha en **Delphi FireMonkey**. Lee y crea
contactos de Google, los filtra por **etiqueta** y protege con **AES de 128 bits** los datos de
las notas marcados con `**`.

## Funcionamiento

1. **Login de la app** con usuario y contraseña (o huella en Android 10+, `TBiometricAuth`).
2. **Iniciar sesión con Google** (OAuth 2.0 + PKCE): el correo y la contraseña de Gmail se escriben
   en la página oficial de Google; la app recibe el permiso en `http://127.0.0.1` y carga los
   contactos.
3. Las notas con `**` (`user **[juan]`, `pasw **Abc123.`) se **encriptan solas en Gmail**.
4. En la ficha de un contacto protegido, **Mostrar datos protegidos** los descifra.
5. **Cambiar llave privada** (Cuenta): re-encripta todas las notas y guarda la llave nueva,
   envuelta, en un contacto de configuración; Windows y Android usan la misma.

## Funciones extra

- **Huella digital** en Android para entrar y en lugar de la llave privada.
- **Recuperar contraseña** con un código de recuperación (se sincroniza entre equipos).
- **Llave privada** para ver datos protegidos, editar contactos protegidos y encriptar datos `**`.
- **Editar contactos**, botón **Salir**, casilla **Mostrar contraseña**.
- **Sesión de Google guardada (cifrada)**: después de la primera vez, los contactos cargan directo.
- Windows y Android ven lo mismo porque todo se guarda en la cuenta de Google (botón **Actualizar**).

## Documentación

`Plan_de_la_solucion_Contactos_seguros.pdf`: plan de la solución, arquitectura, flujos, APIs usadas,
capturas de la app y código fuente.

## Interfaz

**Mis contactos** (fondo negro): buscador, chips de etiquetas, tarjetas A-Z (los protegidos con
franja morada e insignia) y barra inferior **Contactos · Protegidos · Nuevo · Cuenta**.

## Arquitectura

| Archivo | Contenido |
|---|---|
| `ContactosGmail.dpr` | Programa principal |
| `uMain.pas` / `uMain.fmx` | Login, pantallas, People API, notas, cambio de llave |
| `uGoogleAuth.pas` | Inicio de sesión con Google: servidor local Indy, PKCE, abrir navegador |
| `uAES128.pas` | AES-128 (FIPS-197), modo CBC, relleno PKCS#7 |
| `uSeguridad.pas` | SHA-256, HMAC-SHA256 y PBKDF2-HMAC-SHA256 |
| `cambiar_usuario.py` | Genera la huella del usuario y la llave envuelta |

## APIs y servicios usados

- **Google People API**: `people/me/connections`, `contactGroups`, `people:createContact`,
  `people/{id}:updateContact`, `contactGroups/{id}/members:modify`
- **OAuth 2.0 para apps instaladas** (cliente "App de escritorio", loopback + PKCE) y
  **OpenID Connect userinfo**
- **FMX.BiometricAuth** para la huella en Android

## Seguridad

- La contraseña de Gmail nunca pasa por la app.
- En el código no están la contraseña de la app ni la llave privada: solo `HUELLA_USUARIO`
  (PBKDF2) y `CLAVE_ENVUELTA` (llave AES cifrada con una llave derivada del usuario + contraseña).
- La llave AES y los tokens de Google solo viven en memoria.
- `uAES128.pas` y `uSeguridad.pas` están verificadas contra FIPS-197, vectores PBKDF2 y Python.

## Configuración

En `uMain.pas` reemplaza los valores `PEGA_AQUI...`:

- `GOOGLE_CLIENT_ID` y `GOOGLE_CLIENT_SECRET` de un cliente OAuth **App de escritorio**.
- `HUELLA_USUARIO` y `CLAVE_ENVUELTA`: `python cambiar_usuario.py "TU_USUARIO" TU_CONTRASEÑA TU_LLAVE_PRIVADA`

> No subas credenciales reales al repositorio.
