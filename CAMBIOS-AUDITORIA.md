# Correcciones de la auditoría sobre whalibmob 5.42.1

Lista de lo que cambia al usar esta copia. El detalle de cada fallo está en el informe de auditoría.

## Lo que puede obligarte a tocar tu código

| Antes | Ahora |
|---|---|
| Una sesión web dañada se tomaba por inexistente y se escribía otra encima | `connectWeb()` lanza `SESSION_UNREADABLE` y el archivo queda intacto |
| `send*` devolvía `status: 'sent'` aunque el servidor no contestara | Tras 20 s sin respuesta devuelve `status: 'unconfirmed'` |
| `hasWhatsapp()`, `queryBlockList()` y `queryStatusPrivacy()` devolvían una lista vacía o por defecto si no había respuesta | Lanzan un error |
| `sendStatus()` publicaba a todos si no podía leer las exclusiones | Lanza un error; con `recipients` eliges tú los destinatarios |
| `checkNumberStatus()` y `wa registration --check` pedían un código real si `/exist` no bastaba | Responden `unknown`. Para pedir el código: `{ requestCode: true }` o `--send-code` |
| `downloadMedia()` descargaba de cualquier dirección | Solo https en los servidores de WhatsApp. `allowAnyHost: true`, en la función de `lib/MediaService`, es para direcciones que elijas tú |
| Un proxy mal escrito se ignoraba y se salía directo | Todas las conexiones fallan |
| `WA_SOCKS_LIB` cargaba código de la ruta indicada | Ya no existe |
| El `.env` de la carpeta actual fijaba cualquier variable | Solo se leen `WA_*`, `SOCKS_PROXY` y `TOR_PROXY` |
| La librería terminaba el proceso con Ctrl+C o SIGTERM | Guarda sus datos y, si tu programa atiende la señal, lo deja terminar a él |
| Los scripts de Frida escuchaban en toda la red | Solo en el propio teléfono: hace falta `adb forward` o `iproxy` |

## Lo que cambia sin que hagas nada

- Los archivos de sesión quedan con permisos 0600 y las carpetas nuevas con 0700. Los que ya existían se ajustan al usarlos o reescribirlos. Si otro usuario del sistema los leía, dejará de poder hacerlo.
- Los archivos dañados de Signal, historial y mensajes se conservan con el sufijo `.damaged-…`, y las claves reemplazadas al registrar con `.replaced-…`.
- La conexión se cierra y se rehace tras tres pings sin respuesta.
- `identity_change` también avisa, con `source: 'session'`, cuando la clave de un contacto cambia dentro de una sesión.
- `presence` avisa cuando alguien escribe o graba, con el campo `type`.
- Las imágenes de más de 40 megapíxeles (16 en GIF) ya no se decodifican dentro del proceso; se dejan a ffmpeg o a la librería de imágenes si están instalados.

## Pruebas

`test/security-hardening.test.js` reproduce los ataques. Se adaptaron tres pruebas que ya existían: `web-parity` y `default-iphone` usaban servidores que no son de WhatsApp, y `cli-link-flow` dependía de la zona horaria.
