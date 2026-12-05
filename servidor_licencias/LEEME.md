# Servidor de firma de licencias (costo $0)

**Para qué sirve.** Antes, el secreto que protegía las licencias viajaba dentro del `.exe`: quien lo extrajera podía fabricar un plan Premium. Ahora este pequeño servidor firma cada activación con una clave **privada** que nunca sale de aquí, y la app solo trae la clave **pública**: puede comprobar una licencia, pero no crearla.

**Por qué no genera costos.** Se publica en **Cloudflare Workers, plan Free**:
- No pide tarjeta. Sin tarjeta registrada no hay forma de cobrarte nada.
- Límite: 100.000 solicitudes al día (cada activación usa 1). Si algún día se supera, las solicitudes de ese día fallan; **no se cobra** y no se pasa solo a un plan pago (eso exige que tú lo contrates a propósito).
- En Make, el paso nuevo suma 1 operación por activación. En el plan gratis de Make (1.000 operaciones al mes) eso tampoco cobra nada: si se acaban las operaciones, Make se detiene hasta el mes siguiente.

Mientras no hagas estos pasos, la app sigue funcionando con el sistema anterior (no se rompe nada).

## Pasos (una sola vez, ~20 minutos)

1. **Generar las claves** (en la carpeta del proyecto, con el entorno virtual activo):
   ```powershell
   python servidor_licencias\generar_claves.py
   ```
   Imprime `CIPHERVAULT_LICENSE_PUBKEY=...` (pública) y guarda la privada y el secreto para Make en `servidor_licencias\CLAVE_PRIVADA_NO_SUBIR.txt` (git lo ignora). Guarda una copia de ese archivo en un lugar seguro y **no lo compartas**.

2. **Crear el Worker** en <https://dash.cloudflare.com> (cuenta gratis, sin tarjeta):
   *Workers & Pages → Create → Create Worker →* nombre `ciphervault-licencias` → *Deploy* → *Edit code* → pega el contenido de `worker.js` → *Deploy*.
   En *Settings → Variables and Secrets* agrega dos **Secret**: `PRIVATE_KEY` y `MAKE_SECRET` (los valores del archivo del paso 1). Anota la URL `https://ciphervault-licencias.<tu-usuario>.workers.dev`.

3. **Make** (escenario *CipherVault - Canje de codigo*): antes del módulo *Webhook response* que responde `ok: true`, agrega *HTTP → Make a request*:
   - URL: la del Worker · Método: `POST` · Cabecera `Authorization: Bearer <MAKE_SECRET>`
   - Body (JSON): `{"code_hash": "{{1.code_hash}}", "machine": "{{1.machine}}", "nonce": "{{1.nonce}}", "plan": "<plan del Data Store>", "reference": "<referencia>", "meses": "<meses>", "created_at": "<created_at>"}` (los mismos valores que hoy firmas con `sha256`)
   - *Parse response:* Sí.
   En la respuesta `ok: true` agrega `"token": "{{<módulo HTTP>.data.token}}"` y `"tsig": "{{<módulo HTTP>.data.tsig}}"` (puedes dejar `sig` mientras convivan versiones viejas de la app).

4. **Compilar con la clave pública**: agrega `CIPHERVAULT_LICENSE_PUBKEY=...` al `.env` y como secreto del repositorio en GitHub (*Settings → Secrets and variables → Actions*). `build.ps1` y el flujo de GitHub dejan entonces **fuera** del `.exe` el `CIPHERVAULT_ACTIVATION_SECRET`.

5. **Probar** con `python probar_canje.py` (con el `.env` que ya tiene la clave pública): debe decir `TODO BIEN`.

## Prueba local sin Cloudflare
```powershell
node servidor_licencias\prueba_worker.mjs <PRIVATE_KEY>
```
La suite de pruebas (`tests/test_licencias_firmadas.py`) ejecuta este mismo `worker.js` con Node y comprueba su firma desde Python.
