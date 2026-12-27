# Arquitectura de CipherVault

## Módulos (estado actual)

| Archivo | Qué contiene | ¿Usa la interfaz (Tk)? |
|---|---|---|
| `Main.py` | Arranque y errores de inicio | Solo para mostrar errores |
| `Gestor_contrasenas_secure.py` | Configuración, base de datos (migraciones numeradas, respaldos), cifrado de la bóveda, activación de licencias y el núcleo de la interfaz (`CipherVaultApp`: arranque, login, panel principal, dashboard, avisos) | Sí |
| `ui_generador.py` | Pestaña Generador | Sí |
| `ui_contrasenas.py` | Lista, agregar, detalles, editar, historial y borrar contraseñas | Sí |
| `ui_seguridad.py` | Pestaña Análisis de seguridad | Sí |
| `ui_planes.py` | Planes (Wompi), activar licencia e información de la licencia | Sí |
| `ui_configuracion.py` | Pestaña Configuración | Sí |
| `ui_dos_pasos.py` | Verificación en dos pasos, códigos de respaldo y cambio de contraseña maestra | Sí |
| `ui_desarrollador.py` | Dev Tools y exportar / importar la bóveda | Sí |
| `ui_desarrollador_login.py` | Panel de desarrollador del login | Sí |
| `ui_autoescritura.py` | Auto-escritura y Windows Hello | Sí |
| `ui_sync_equipo.py` | Sincronización por carpeta y pestaña Equipo | Sí |
| `cv_fortaleza.py` | Fortaleza, generador con todos los tipos garantizados y contraseñas reutilizadas | No |
| `cv_frases.py` | Frases de contraseña en español | No |
| `cv_licencia.py` | Licencias firmadas Ed25519 (verificación con la clave pública) | No |
| `cv_portapapeles.py` | Copia privada (fuera del historial de Windows/macOS) | No |
| `cv_sync.py` | Sincronización por carpeta y bóveda de equipo con firmas | No |
| `cv_actualizador.py` | Descarga, comprobación (SHA-256) y ejecución del instalador nuevo en Windows | No |
| `cv_extras.py` | CSV/JSON, 2FA, kit de emergencia, auto-escritura, Windows Hello, aviso de versión | No (salvo la auto-escritura, que usa el sistema) |
| `servidor_licencias/` | Servidor de firma (Cloudflare Workers, plan gratis) | — |

Regla: los módulos `cv_*` **no importan Tkinter**. Eso permite probarlos sin pantalla y reutilizarlos.

## Cómo están separados los módulos `ui_*`

Cada `ui_*.py` es un *mixin*: una clase con métodos que `CipherVaultApp` hereda, así que se
siguen usando igual (`self._tab_team()`). Dentro de esos archivos, todo lo del módulo principal
se escribe `g.<nombre>` (`g.db()`, `g.C["bg"]`, `g.messagebox`…) y se busca **al usarlo**: por eso
la configuración que se carga al arrancar y lo que cambian las pruebas se ve igual que antes.

La separación se hizo con una herramienta que reescribe los nombres automáticamente y se
comprobó con `ruff` (detecta cualquier nombre sin definir) y con todas las pruebas.

**Para agregar una pantalla nueva:** créala en el `ui_*.py` que corresponda (o en uno nuevo,
agregándolo a la lista de clases de `CipherVaultApp` y a `hiddenimports` de los dos `.spec`) y usa
`g.` para todo lo que venga del módulo principal. `ruff check .` avisa si falta alguno.

## Siguiente paso posible (opcional)

Mover el acceso a datos (consultas a `passwords` y `users`) a un `repositorio.py` sin Tk, para
probarlo sin interfaz. Cada paso debe terminar con todas las pruebas en verde.

## Base de datos

- La versión del esquema está en `PRAGMA user_version`. Para un cambio nuevo: escribir
  `_migration_N(conn)` y agregarlo a `MIGRATIONS`. Nunca editar una migración ya publicada.
- Columnas cifradas con la bóveda (prefijo `enc1:`): servicio, usuario, notas, página web, 2FA,
  **categoría y fortaleza** (desde la versión 3.4.0). La contraseña va cifrada con Fernet.
- Respaldos automáticos en `%LOCALAPPDATA%\CipherVault\backups`: como máximo uno por hora,
  se conservan 24 por hora + uno por día de los últimos 7, y una copia `*_seguro.db` antes de
  borrar, importar, cambiar la contraseña maestra o sincronizar con borrados.
