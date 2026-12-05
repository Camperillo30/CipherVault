# Registro de progreso — implementación de la auditoría (4 dic 2026)

Copia original completa: `RESPALDO_ORIGINAL_CipherVault_2026-12-04.zip` (en la carpeta del proyecto,
43 archivos, SHA-256 a8e6594d7c4467db3aa56ddd32ec973ff6de33b885fbba2b4a5ea2c77a0ece50).
Para volver atrás: descomprimir ese .zip encima de la carpeta (o `git checkout -- .`).

Línea base antes de tocar nada: 93 pruebas pasan (Linux, Python 3.12, Xvfb).

| Módulo | Estado | Prueba real |
|---|---|---|
| M0 Respaldo y línea base | ✅ | zip verificado en el equipo (486.322 bytes, mismo tamaño que el original empaquetado) |
| M1 Auto-escritura segura (N3) | ✅ | `test_titulo_de_navegador` y `test_autoescritura_desde_la_app`: navegador sin dirección legible → no escribe; programa emparejado por título → pide confirmar |
| M2 Portapapeles privado (R3) | ✅ lógica / ⚠️ falta probar en Windows y Mac reales | `tests/test_portapapeles.py` (API de Windows y macOS simuladas + Tk real). R4 resultó ser un error de la auditoría: ese botón copia el código de miembro, que no es secreto |
| M3a Categoría y fortaleza cifradas (R6) | ✅ | `tests/test_mejoras_datos.py`: se guardan con `enc1:`, la tabla muestra texto, se migran las antiguas al entrar y sobreviven al cambio de contraseña maestra |
| M3b Migraciones numeradas (R7) | ✅ | `tests/test_mejoras_db.py`: base nueva, base antigua sin versión (sin perder datos), base de una versión más nueva (no se toca), idempotencia |
| M3c Respaldos con retención (R2) | ✅ | Máx. 1 por hora, 24 por hora + 7 diarios, y copia "seguro" antes de borrar/importar/cambiar la maestra/sincronizar con borrados; prueba con base real |
| M4a Reloj de confianza (R8) | ✅ | `test_atrasar_el_reloj_no_estira_el_plan`: con el reloj atrasado 60 días el plan sigue vencido |
| M4b Login en tiempo constante (R11) | ✅ | `test_usuario_inexistente_cuesta_lo_mismo`: también se deriva la clave cuando el usuario no existe |
| M4c Credenciales de desarrollador protegidas (R12) | ✅ Linux / ⚠️ DPAPI solo comprobable en Windows | archivo con permisos 600; en Windows cifrado con DPAPI (formato probado con DPAPI simulado) |
| M5 Licencias firmadas Ed25519 (N1) | ✅ código y pruebas / ⏳ activar: requiere que publiques el Worker (gratis) y agregues 1 paso en Make | `tests/test_licencias_firmadas.py` (8 pruebas): canje firmado, base editada → gratis, token de otra clave o de otro PC → rechazado, respuesta repetida → rechazada, compras que se suman, reparación, modo anterior intacto, y el `worker.js` real ejecutado con Node y verificado desde Python |
| M6 Equipo con firmas (N2) | ✅ | `tests/test_equipo_firmas.py` (7 pruebas) reproduce el ataque de la auditoría: lista alterada → se ignora; contraseña cambiada por un lector (aunque la firme con su clave) → se descarta; lista firmada por un no-admin → rechazada; editora autorizada → se acepta; código antiguo CVM1 → registro de firma con el admin; archivo v1 → el admin lo migra; quitar miembro sigue rotando la clave. Arreglado de paso: dos ediciones o edición+borrado en el mismo segundo perdían el último cambio |
| M7a Contraseñas reutilizadas por grupo (O3) | ✅ | `test_grupos_de_contrasenas_reutilizadas`; la pestaña Seguridad lista qué cuentas comparten clave |
| M7b Frases de contraseña en español (O4) | ✅ | `test_frases_de_contrasena` (1.375 palabras propias, ≈60 bits con 5 palabras) y modo «Frase» en el generador. De paso: el generador ahora garantiza al menos un carácter de cada tipo elegido |
| M7c Historial de versiones (O5) | ✅ | `test_historial_de_versiones`: guarda las 5 anteriores cifradas, sobreviven al cambio de maestra, se borran con la entrada |
| M7d Aviso de versión nueva (O6) | ✅ lógica / ⚠️ sin red aquí | probado con respuesta simulada; la API real de GitHub está bloqueada en este entorno de pruebas |
| M7e Tema claro y tamaño de letra (O7) | ✅ | contraste WCAG AA ≥ 4,5:1 comprobado por prueba; cambiar tema redibuja todas las pestañas sin error |
| M7f Importar JSON de Bitwarden (parte de O2) | ✅ | `test_importar_json_de_bitwarden` (rechaza exportaciones cifradas) |
| O1 Touch ID / O2 archivos .kdbx | ⏳ no implementados | ver informe final: requieren firma pagada de Apple / la librería libre es GPL (incompatible con tu licencia comercial) |
| M8a Pruebas antes de publicar (N4) | ✅ | `.github/workflows/pruebas.yml` (ruff + bandit + pip-audit + pytest) y `release.yml` depende de él; validados con `actionlint`. No se pudo ejecutar en GitHub desde aquí |
| M8b Acciones fijadas por hash y versiones exactas en CI (R10) | ✅ | `actions/checkout` y `setup-python` por SHA; `requirements-ci.txt` con versiones exactas |
| M8c ruff + bandit + pre-commit (R13) | ✅ | `ruff check .` sin errores y `bandit` sin hallazgos (las excepciones revisadas a mano quedan anotadas en el código) |
| M8d Separación por capas (R1) | ✅ (4 dic, segunda parte) | módulos sin Tk (`cv_fortaleza`, `cv_frases`, `cv_licencia`, `cv_portapapeles`) + 10 módulos de pantallas `ui_*.py`; el archivo principal pasó de 6.718 a 3.400 líneas. Verificado con `ruff` (ningún nombre sin definir), 134 pruebas, una base de la versión 3.3.2 y la app compilada |
| M8e Firma ad-hoc de la app de Mac (R9) | ✅ en el flujo / ⚠️ sin Mac para probar | paso `codesign --sign -` + `codesign --verify` en `release.yml` |
| R14 `.env` desfasado | ⏸ a propósito no tocado | no sobrescribo tu `.env` (tiene secretos); `.env.example` actualizado |
| R15 `probar_canje.py` | ⏸ se mantiene | ahora también valida licencias firmadas |
| M9 Verificación final | ✅ | 133 pruebas pasan; ruff, bandit y pip-audit limpios (requirements-ci y requirements-desktop); una base creada con la versión ORIGINAL 3.3.2 se abre con 3.4.0 sin perder nada (se migra al esquema 2 y cifra la categoría); la app compilada con PyInstaller y el `.spec` real arranca y queda abierta sin errores en el log |

## Archivos que debes copiar tú (las herramientas remotas no pueden escribirlos)
`.github/workflows/release.yml`, `.github/workflows/pruebas.yml` y `.pre-commit-config.yaml`: te los envié en el chat.

## Qué NO se pudo probar aquí
- Windows y macOS reales (portapapeles privado, DPAPI, Windows Hello, auto-escritura, firma ad-hoc de Mac).
- `build.ps1` (no hay PowerShell en este entorno): revísalo con `.\build.ps1`.
- GitHub Actions en GitHub y la API real de GitHub para el aviso de versión.
- El Worker en Cloudflare y el paso nuevo de Make (no se crean cuentas ni se toca tu escenario sin ti).

## Segunda parte (4 dic, noche)
| Pendiente | Estado | Prueba real |
|---|---|---|
| Servidor de firma en Cloudflare | ✅ publicado: `https://ciphervault-licencias.ciphervault-sca.workers.dev` | script y sus 2 secretos confirmados por la API de Cloudflare; la clave privada se generó DENTRO de Cloudflare y no existe en ningún otro lado. No se pudo hacer una llamada real desde aquí (sin salida a internet, Chrome desconectado): la prueba final es `python probar_canje.py` |
| Paso nuevo en Make | ✅ escenario «CipherVault - Canje de codigo» actualizado y activo | módulo HTTP → Worker; `token` y `tsig` agregados a las respuestas; `sig` se conserva (versiones viejas y FileSync Pro). Si el Worker falla, Make no se detiene |
| Clave pública en `.env` | ⏳ tú (el `.env` está protegido para las herramientas remotas) | |
| Separación del archivo principal (R1) | ✅ | ver arriba |
