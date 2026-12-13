# noc-proxy-probe

Servicio temporal e independiente para validar empíricamente el comportamiento de `trust proxy`, `X-Forwarded-For` y `CF-Connecting-IP` en Render **sin** código de negocio NOC, sin PostgreSQL y sin credenciales de producción.

## Propósito y garantías

* Evalúa simultáneamente `req.ip`, `req.ips` nativos de Express (`4.22.3`) y `proxy-addr` (`2.0.8`) para `trust proxy = 0, 1, 2, 3` sin mutar estado global entre solicitudes concurrentes.
* Normaliza IPv4, IPv4 mapeada en IPv6 (`::ffff:a.b.c.d`) e IPv6 usando `ipaddr.js` (`1.9.1`).
* Anonimiza todas las direcciones mediante HMAC-SHA256 con clave aleatoria en memoria (`ephemeralSalt`); nunca devuelve ni registra IPs reales ni cabeceras originales.
* Compara la IP resuelta contra la IP pública real del equipo (`x-expected-ip`) en memoria sin exponerla.
* **Importante:** Este servicio mide el comportamiento empírico puntual observado en Render; las rutas internas o número de saltos de proveedores externos pueden cambiar con el tiempo y no constituyen garantía contractual permanente si no están documentados por el proveedor.

## Variables de entorno

* `PROBE_TOKEN`: secreto aleatorio de al menos 256 bits (`32` bytes / `64` caracteres hex). Obligatorio para autorizar `GET /probe`; cualquier petición sin token válido devuelve HTTP `404`.
* `PORT`: proporcionado automáticamente por Render (`3000` por defecto en local).

## Ejecución local

```powershell
$env:PROBE_TOKEN = -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
npm test
npm audit
npm start
```

## Publicación temporal independiente y eliminación posterior

1. Crear un repositorio independiente vacío (privado de preferencia) con **solo** los archivos de `C:\Users\manue\noc-proxy-probe` (`server.js`, `package.json`, `package-lock.json`, `.gitignore`, `README.md`, `test/probe.test.js`).
2. Antes de crear el servicio en Render, verificar en **Billing / Free Instance Hours** que existe cuota suficiente en el pool mensual de `750` horas gratuitas del workspace.
3. Crear un **Web Service** separado llamado `noc-proxy-probe` usando plan **Free** (`$0`), en la misma región de `fallas-noc`, **sin** compartir Environment Groups ni secretos con producción, definiendo únicamente `PROBE_TOKEN` (generado localmente con >= 256 bits).
4. Ejecutar las pruebas desde Wi-Fi y desde el hotspot móvil del teléfono.
5. **Eliminar el Web Service `noc-proxy-probe` inmediatamente al terminar** para evitar consumo continuo de horas gratuitas compartidas con `fallas-noc`.
