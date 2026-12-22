# Página Admin — usuarios, pesos del veredicto, umbrales y logs

*English: [admin.md](admin.md)*

La página **Admin** (cabecera → **Admin**, o `/admin`) tiene dos pestañas: **Pesos del veredicto**, que se describe aquí, y **Logs** ([§ Logs](#logs)). Los pesos controlan cómo convierte IntelChecker las respuestas en bruto de cada fuente CTI en las dos puntuaciones que se muestran en cada consulta — el **Knowledge Score** y el **Risk Score** — y en la etiqueta de **cuadrante** que aparece debajo.

Nada de esta página cambia *qué* fuentes se consultan ni *qué* devuelven. Solo cambia cuánto cuenta cada respuesta.

> **Solo admins.** La página Admin y la API de pesos están restringidas a usuarios con el rol **Admin**. La gestión de usuarios está en el [§ 0](#0-usuarios-y-roles).

---

## 0. Usuarios y roles

Todas las páginas y llamadas a la API requieren iniciar sesión. Hay tres roles:

| Rol | Lanzar consultas | Consultar el Historial | Compartir en una MISP | Editar pesos · gestionar usuarios |
|---|:-:|:-:|:-:|:-:|
| **Admin** | ✅ | ✅ | ✅ | ✅ |
| **Analista** | ✅ | ✅ | según el usuario | — |
| **Lector** | — | ✅ | — | — |

Los Lectores no ven el buscador de la página de inicio: entran directamente en el Historial. Cada nueva entrada del Historial registra el usuario que la lanzó.

**Primer admin.** En el primer arranque (aún sin usuarios) el backend crea un admin a partir de `ADMIN_USERNAME` / `ADMIN_PASSWORD` en `backend/.env` (el usuario por defecto es `admin`). Si `ADMIN_PASSWORD` está vacío, la contraseña es **`admin`**, así que un despliegue nuevo entra con `admin` / `admin`. No se obliga a cambiarla, pero se muestra un aviso en todas las páginas hasta que se cambia (**Mi cuenta**) — hazlo antes de pasar a producción. Esas variables se ignoran en cuanto existe algún usuario.

Página **Usuarios** (cabecera → **Usuarios**, o `/users` — solo visible para admins):

- **Buscar** — el cuadro sobre la lista filtra los usuarios por nombre mientras escribes, sin distinguir mayúsculas ni acentos.
- **Crear usuario** — nombre de usuario, contraseña temporal (≥ 8 caracteres) y rol. El usuario debe elegir su propia contraseña en su primer acceso.
- **Rol** — se cambia en el desplegable; se aplica en la siguiente petición del usuario.
- **Puede compartir IOCs** — solo en analistas, activado por defecto: si ese usuario puede crear eventos en una MISP. Sin él no ve la pestaña Share ni los botones *Subir a MISP*, y sus tokens de API tampoco pueden subir. Se aplica en la siguiente petición del usuario; el Historial le sigue mostrando lo que se ha subido.
- **Comprobador global** — solo en analistas, desactivado por defecto: el usuario puede comprobar en **todos** los grupos de Check (clientes, redes, infraestructuras) y sus herramientas, también los que se creen después, sin añadirlo a cada grupo, y lee todas las comprobaciones del historial. En cada grupo no aparece en la lista de miembros sino en otra aparte, oculta tras **Mostrar comprobadores globales**. Al desactivarlo solo le quedan los grupos de los que es miembro.
- **Restablecer contraseña** (icono de llave) — pone una nueva contraseña temporal y cierra todas las sesiones del usuario.
- **Desactivar / Activar** (icono de encendido) — un usuario desactivado no puede iniciar sesión y se le desconecta al momento. Su historial se conserva.
- **Eliminar** — borra la cuenta; sus consultas pasadas siguen en el Historial con su nombre.
- Salvaguardas: siempre queda al menos un admin activo, y no puedes cambiar tu propio rol, desactivarte ni eliminarte.

- **Tokens de API** (botón de tarjeta, con el número de tokens activos) — crea un token para scripts e integraciones (nombre + caducidad), lista los tokens del usuario con su último uso y los revoca. El token completo se muestra **una sola vez**. Un token actúa como su usuario con el rol que tenga en cada momento y deja de funcionar si el usuario se desactiva o se elimina; restablecer la contraseña no lo revoca. Uso: [api.md](api.md).
- **Tokens de consulta** (botón de monedas, con los que le quedan al usuario; `∞` en los admins) — el saldo de ese usuario, sus ajustes propios y los tokens extra. Ver [Tokens de consulta](#tokens-de-consulta).

Cualquier usuario puede cambiar su contraseña desde **Mi cuenta** (su nombre en la cabecera); al hacerlo se cierran sus demás sesiones.

Las **sesiones** duran `SESSION_TTL_HOURS` (12 por defecto) y viven en una cookie HttpOnly y SameSite=Strict. Si se sirve por HTTPS, pon `SESSION_COOKIE_SECURE=true`. Tras 5 inicios de sesión fallidos en 15 minutos, la cuenta rechaza más intentos hasta que pasa esa ventana. Los usuarios, los hashes de contraseña (scrypt) y las sesiones se guardan en `backend/data/users.db`.

**¿Sin acceso?** Si ningún admin puede iniciar sesión, para el stack, borra `backend/data/users.db` (el historial, los pesos y los conectores no se tocan; se pierden los usuarios, las sesiones y los tokens de API) y vuelve a arrancarlo: se vuelve a crear el primer admin.

### Tokens de consulta

Los tokens de consulta limitan cuántas consultas puede lanzar cada analista. No son los tokens de API, que son credenciales.

- **Qué gasta un token** — una consulta de cualquier tipo, sea cual sea el número de fuentes: desde la página de resultados, `POST /lookup` o un `POST /analyze/{engine}` directo. **Bulk** gasta uno por artefacto, salvo los que se muestran desde el Historial. La web y la API salen de la misma cuenta. Son gratis las sugerencias de actores y empresas al buscar, cambiar el sector o el país en un informe de empresa, abrir el resultado que se ofrece cuando un indicador se consultó hace poco, el Historial y Share.
- **Quién los tiene** — los analistas. **Los admins no tienen límite** y los lectores no lanzan consultas.
- **Ajustes generales** (página Usuarios, cuadro **Tokens de consulta**) — cuántos tokens hay, cada cuánto se renuevan, si los no usados se acumulan y cuánto tiempo se conservan tras acabar su periodo, y cuántos se ganan por evento compartido en una MISP. Los valores iniciales son 20 al día, sin acumular, y 1 por evento compartido.
- **Un usuario concreto** (botón de monedas de su fila) — **Guardar para este usuario** le da su propia cantidad, periodo y acumulación, p. ej. 100 cada 72 horas; **Usar los ajustes generales** vuelve a los comunes. Los tokens por evento compartido son los mismos para todos.
- **Tokens extra** (en el mismo sitio) — **Añadir** le da tokens a ese usuario en cualquier momento. Estos, y los ganados al compartir, no caducan.
- **Orden** — primero se gastan los conservados de periodos anteriores, luego los del periodo actual y al final los extra.
- **Renovación** — los periodos empiezan a las 00:00 UTC del día en que el usuario recibió esa duración: una cuota diaria se renueva a medianoche UTC.
- **Los cambios se aplican al momento**, sin dar ni quitar tokens de periodos pasados. Lo ya gastado en el periodo actual sigue contando: quien haya gastado 15 de 20 y pase a 100 tiene 85. Al desactivar la acumulación se pierden los conservados.

Un usuario sin tokens ve cuándo se renuevan en lugar de los resultados; no se consulta nada ni se guarda en el Historial. Los clientes de la API reciben un `429 NoTokensLeft`. Los saldos se guardan en `backend/data/users.db` y los cambios, en `config.log`.

### Consultas recientes

**Admin → Consultas** define cuándo la página de resultados ofrece un resultado guardado antes de lanzar una consulta ([guía de usuario](user-guide.es.md#consultas-recientes)):

- **Ofrecer el resultado guardado de consultas recientes** — activado por defecto. Desactivado, todas las consultas se lanzan directamente.
- **Ofrecer las de los últimos** — la antigüedad máxima de la consulta, la lanzara quien la lanzara: 30 días por defecto, de 1 hora a 365 días.
- **Recomendar abrirlo hasta** — hasta esa antigüedad el botón destacado abre el resultado guardado; a partir de ahí, es la consulta en vivo. 24 horas por defecto.

Los cambios se aplican al momento y quedan en `config.log`. Se guardan en `backend/data/settings.json`. La opción de **Bulk** tiene su propia ventana, que se elige en cada lote, y `POST /lookup` siempre consulta en vivo.

### Conectores (API keys, MISP y OpenCTI)

Página **Conectores** (cabecera → **Conectores**, o `/connectors` — solo visible para admins):

- **Disposición** — una tabla por sección (API keys, MISP, OpenCTI, Share) con las columnas *Fuente · Estado · Clave · Acciones*, pestañas de filtro con recuentos (**Todas / Configuradas / Sin configurar / Sin clave**) y **Probar todas**, que prueba cada conector visible tras confirmar cuántas peticiones reales va a enviar. Cada fila tiene dos columnas de acciones fijas: la clave (**Añadir clave** o **Cambiar clave**; **Completar** o **Editar** en las instancias) y **Probar**. El editor se abre bajo la fila con el nombre de la variable de `.env`, un enlace **Obtener clave** y **Quitar** (o **Eliminar** en una instancia). El editor tiene dos campos: **Clave actual** (oculta; el ojo la muestra) y **Clave nueva**. Los resultados de las pruebas también se abren bajo la fila.
- **API keys** — una fila por clave, con los tipos que admite o las fuentes que alimenta (la clave de abuse.ch sirve a ThreatFox, URLhaus, MalwareBazaar y YARAify). **Añadir clave / Cambiar clave** la guarda; **Quitar** borra el valor guardado aquí. Estado: *Configurada* (guardada aquí), *Desde .env* (solo en `backend/.env`) o *Sin configurar*. Una clave guardada aquí tiene prioridad sobre `.env`; al quitarla se vuelve al valor de `.env`, si lo hay. **SEC EDGAR** no es un secreto: la SEC pide a cada cliente que se identifique, así que su fila lleva el nombre de tu organización y un email de contacto (`Acme SOC soc@acme.com`), que solo se envía a sec.gov en el User-Agent; hasta que se rellena, la fuente queda apagada.
- **Clave obligatoria u opcional** — el recuadro superior indica qué claves obligatorias faltan y qué fuentes funcionan sin ella; cada fila dice *Clave obligatoria* o *Clave opcional*. Una clave opcional sin poner aparece como *Funciona sin clave* y cuenta en **Sin clave**, no en **Sin configurar**. El botón **?** junto a cada conector explica qué aporta, para qué sirve su clave y sus límites.
- **Instancias MISP** — **Añadir instancia** (nombre, URL, API key, *Verificar el certificado TLS*, certificado / clave de cliente mTLS opcional, elegidos entre los ficheros de `backend/certs/`, y **Etiquetas de riesgo**: etiquetas de MISP con el riesgo, 1–10, que informa la fuente cuando las lleva el atributo encontrado o su evento; `*` = cualquier texto), **Editar** (deja la clave vacía para conservarla) y **Eliminar**, dentro del editor. Cada instancia es una fuente propia; sus pesos se ajustan en la página Admin (las nuevas empiezan con 0 / 9). Las instancias de `MISP_<N>_*` en `.env` se muestran hasta el primer cambio de MISP aquí, que las copia; a partir de entonces esas variables se ignoran.
- **Share · subida a MISP** — una sección propia para la MISP que recibe los eventos creados en la [pestaña Share](user-guide.es.md#compartir-artefactos-misp). Es independiente de las instancias MISP: no se consulta como fuente ni tiene pesos, así que un servidor que se use para las dos cosas se añade en ambas secciones. **Añadir destino** pide los mismos datos de conexión (nombre, URL, API key, TLS, mTLS), la **Distribución** de sus eventos (los usuarios no pueden cambiarla), el nivel de amenaza por defecto, las **Etiquetas fijas** (las llevan todos los eventos; los analistas las ven pero no pueden quitarlas), las **Etiquetas opcionales** (entre las que eligen los analistas; ninguna se aplica sola), los **Grupos de selección única** (cada uno con un nombre que ven los analistas y al menos dos etiquetas, de las que solo pueden elegir una — p. ej. `tlp:clear` / `tlp:green` / `tlp:amber` / `tlp:red`; en un grupo marcado como **Obligatorio** hay que elegir una antes de subir; una etiqueta fija o que esté en un grupo anterior se quita del grupo, y una agrupada se quita de las opcionales), cada etiqueta **Global** (por defecto: viaja con el evento cuando MISP lo sincroniza) o **Local** (se queda en esa MISP, salvo con los servidores que tenga como internos; los analistas no ven cuál es cuál), la **Marca IDS** (*Seleccionable*, por defecto: el usuario la elige en cada artefacto; *Obligatoria*: todos los atributos van con `to_ids`, salvo los ASN y CVE, incluidos los de riesgo bajo y los escritos a mano) y **Permitir publicar** (desactivado por defecto). El rol de la clave necesita `perm_add`, además de `perm_tagger` para las etiquetas y `perm_publish` para publicar; **Probar** muestra lo que puede hacer la clave sin crear nada. Puede haber varios destinos. Cada subida queda registrada en `backend/data/history.db` y en `auth.log`.
- **Instancias OpenCTI** — la misma tabla, formulario y reglas que MISP (nombre, URL, **token de API**, TLS, mTLS; `OPENCTI_<N>_*` en `.env` hasta el primer cambio aquí). Usa el token de un usuario de OpenCTI dedicado y de solo lectura. Cada instancia responde a IP, dominio, URL, hash, actor de amenaza y CVE; las nuevas empiezan con risk 0 / knowledge 9.
- **Fuentes sin clave** — aparecen en *Fuentes sin clave · siempre activas* para poder probarlas también: Tor Exit Nodes, MITRE ATT&CK, RIPEstat, TweetFeed, CIRCL hashlookup, RDAP, Tranco, OpenPhish, SSLBL, Feodo Tracker, CISA KEV, EPSS, OSV, Exploit-DB, Metasploit, PoC-in-GitHub, Certificate Transparency y las fuentes de empresa Wikidata, GLEIF, ransomware.live, Hudson Rock, Have I Been Pwned, GDELT, Annuaire des Entreprises, BORME y Threat landscape. PhishTank, Malpedia, Spamhaus y NVD funcionan sin su clave opcional y aparecen con las API keys. Todas las credenciales, dónde conseguirlas y las limitaciones de cada fuente: [connectors.md](connectors.md).
- **Probar** — cada fila tiene uno (desactivado hasta que se pone una clave obligatoria). Hace una búsqueda real de un indicador inofensivo (8.8.8.8, example.com, el hash de EICAR, CVE-2021-44228…) contra cada fuente que alimenta la fila — las cuatro en el caso de la clave de abuse.ch —, con una barra de progreso y el tiempo transcurrido mientras se ejecuta. El resultado aparece bajo la fila, por fuente: el **artefacto de prueba** enviado y su tipo, el tiempo de respuesta, el resultado — *OK* (devolvió datos), *OK · sin registros* (respondió y aceptó la clave, pero no sabe nada del artefacto) o *Error* con el motivo — y la respuesta JSON en bruto de la fuente (**Ver respuesta**, recortada a partir de 60 000 caracteres). **Ocultar resultado** lo pliega a un resumen de una línea (**Mostrar resultado** lo recupera) y ✕ lo descarta. Se pueden probar varias filas a la vez. Consume una petición de la cuota de la fuente — cuidado con las 50 semanales de GreyNoise Community y la pequeña cuota mensual de CrowdSec.

La página de inicio solo lista las fuentes configuradas, así que es en esta página donde se encuentran las que no lo están. Los cambios se aplican en la siguiente consulta, sin reiniciar. La lista solo muestra los cuatro últimos caracteres de cada clave. El ojo de *Clave actual* pide la clave completa al momento: solo admins, desde una sesión de navegador (nunca con un token de API), enviada con `Cache-Control: no-store` y registrada en `auth.log` (`secret.reveal`, ver [Logs](#logs)). Las claves se guardan en `backend/data/connectors.json` con permisos 0600, **en claro** (igual que `backend/.env`): protege el volumen de datos y sus copias de seguridad en consecuencia.

### Grupos y herramientas de Check

La pestaña **Check** (*Grupos y herramientas*, solo admins) contiene los grupos —un cliente, una red, una infraestructura— y las herramientas de seguridad de cada uno, en las que los analistas buscan artefactos (ver la guía de usuario). Cada grupo tiene un nombre, un tipo (*Cliente*, *Red*, *Infraestructura*, *Otro*), una descripción y los **analistas que pueden usarlo**: un analista solo ve y comprueba en sus grupos; los admin, y los analistas marcados como **Comprobador global** en la página Usuarios, usan todos. Los lectores no pueden usar Check.

Añade herramientas a un grupo desde **Añadir herramienta**. Cada tipo pide sus propias credenciales (basta con lectura):

| Herramienta | Credenciales | Permisos |
|---|---|---|
| CrowdStrike Falcon | Nube, client id + secret del cliente de API; *member CID* para un CID hijo (Flight Control) | Lectura: **IOCs (Indicators of Compromise)**, **Hosts**, **IOC Management**, **Alerts** |
| Microsoft Defender XDR | Tenant id, id de la aplicación (client) + secret, región de la API, días hacia atrás (1–30) | Permisos de aplicación de *WindowsDefenderATP*: **AdvancedQuery.Read.All**, **Ti.Read.All**, con consentimiento de administrador |
| Akamai | Host de la API (`akab-….luna.akamaiapis.net`), client token, client secret, access token; *account switch key* para partners | Lectura: **Network Lists**, **Property Manager** |
| Imperva Cloud WAF | API id + key, id de cuenta (vacío = la de la clave), días hacia atrás (1–90) | Un rol que lea sitios, políticas y **Attack Analytics** |
| Trend Vision One | Región de la API, API key (*Administration → API Keys*), días hacia atrás (1–30) | Un rol con *View, filter, and search* en **Search** y en **Threat Intelligence → Suspicious Object Management** |
| Google SecOps | Región, ID del proyecto de Google Cloud, customer ID (*SIEM Settings → Profile*), clave de la cuenta de servicio (el fichero JSON pegado entero; se comprueba al guardar), días hacia atrás (1–90) | La cuenta de servicio necesita **chronicle.events.udmSearch** sobre la instancia (p. ej. el rol *Chronicle API Viewer*) |
| Google SecOps SOAR | Autenticación: URL del SOAR + API key (*Settings → Advanced → API Keys*; **Google las desactiva el 31 de marzo de 2027**) o cuenta de servicio (región, proyecto, customer ID, clave JSON); entornos (opcional, separados por comas: indícalos en un SOAR con varios clientes), días hacia atrás (1–365) | API key: un grupo de permisos con **Search**. Cuenta de servicio: **chronicle.legacySearches.searchCases** y **searchEntities**, asociada a un grupo de permisos del SOAR (*Settings → Advanced → Group Mappings*) |

Qué comprueba cada herramienta y todas las peticiones que envía a su API (con las consultas KQL de Defender, las búsquedas de Trend Vision One, las búsquedas UDM de Google SecOps y las del SOAR) están en [check-tools.md](check-tools.md) (en inglés).

**Probar** inicia sesión y prueba cada permiso con consultas inofensivas, para ver si falta alguno antes de que se lo encuentre un analista. Una herramienta desactivada sigue configurada pero no se le pregunta. Los secretos no se vuelven a mostrar (solo sus cuatro últimos caracteres); deja un campo vacío para mantener el valor guardado. Los grupos y herramientas se guardan en `backend/data/checks.json` con permisos 0600, **en claro**, como `connectors.json`. Cada cambio se registra en `config.log` (`check.group.*`, `check.tool.*`, los secretos solo por su nombre), y cada comprobación en `auth.log` (`check.run`, y `check.tool` con lo que encontró cada herramienta). Las comprobaciones se guardan en `history.db` (`check_runs`, `check_results`).

### Logo de la empresa

Para mostrar el logo de tu empresa en la cabecera, junto a la marca de IntelChecker, guárdalo en la raíz del repositorio en el servidor, un fichero por tema, y reconstruye con `docker compose up --build -d`:

| Fichero | Se usa en |
|---|---|
| `logo-light.png` | Tema claro: un logo con letras oscuras |
| `logo-dark.png` | Tema oscuro: un logo con letras blancas o claras |

Si solo hay uno de los dos, se usa en ambos temas; si no hay ninguno, no se muestra nada. Para cambiar o quitar un logo, sustituye o borra su fichero y reconstruye. Lo ideal es un PNG con fondo transparente y poco margen vacío.

### Logs

El backend escribe cuatro logs en **`backend/data/logs/`** (dentro del volumen de datos), rotados a medianoche (`app.log.2026-12-08`…) y conservados `LOG_RETENTION_DAYS` días (90 por defecto):

| Fichero | Contenido |
|---|---|
| `app.log` | Log general: arranque, avisos, errores y trazas (`LOG_LEVEL`, `INFO` por defecto). También sale en `docker compose logs backend`. |
| `auth.log` | Registro de auditoría de seguridad, una línea `evento clave=valor` por evento con la IP del cliente: `login.success`, `login.failure` (con el motivo real en `reason`: `unknown_user`, `bad_password`, `disabled` — el usuario solo ve "Usuario o contraseña incorrectos"), `login.throttled`, `logout`, `password.change` / `password.change_failure`, `token.rejected` (token de API desconocido, caducado o revocado), `access.denied` (el rol no tiene el permiso), `user.create` / `user.update` / `user.delete`, `token.create` / `token.revoke`, `secret.reveal`, `misp.event.create` / `misp.event.publish` (quién, instancia, id del evento, número de artefactos y tokens de consulta ganados) y `user.bootstrap`. Nunca se escriben contraseñas ni tokens (solo el prefijo público de un token). |
| `config.log` | Cambios de configuración de los admins, mismo formato que `auth.log` (quién, IP): `connector.key.set` / `connector.key.delete` (solo el nombre de la variable), `connector.instance.create` / `.update` / `.delete` (MISP, OpenCTI y destinos de Share: nombre, URL, cada campo cambiado como `antes->después`; una clave nueva solo como `key=changed`), `weights.update` y `weights.reset` (cada valor cambiado, p. ej. `engines.virustotal.risk=8->3 thresholds.risk=5->6`), y los tokens de consulta: `quota.policy.update`, `quota.user.update` y `quota.user.grant`; `settings.update`. Nunca se escribe el valor de una clave. |
| `access.log` | Una línea por petición en el *Combined Log Format* de Apache — cliente, usuario, hora, línea de petición, estado, bytes, referer, user agent — más el tiempo de respuesta en microsegundos (`%D` de Apache). Las rutas son las del backend, sin el prefijo `/api`. Se conserva la query string (p. ej. `/history?indicator=…`); los indicadores de las consultas van en el cuerpo de la petición y no se registran. |

La dirección del cliente es la cabecera `X-Real-IP` que pone el proxy nginx. Las peticiones enviadas directamente al puerto del backend (`BACKEND_PORT`) pueden poner esa cabecera ellas mismas, así que no expongas ese puerto fuera del host si necesitas fiarte de la IP de los logs. Otros ajustes en `backend/.env`: `LOG_DIR`, `LOG_ACCESS_STDOUT` (imprimir también las líneas de acceso por stdout).

**Consultarlos.** Los admins leen los cuatro logs en **Admin → Logs** (`/admin?section=logs`), los más recientes primero: una pestaña por log, **Fichero** (hoy o un día anterior ya rotado), **Buscar** (texto en cualquier parte de la entrada: usuario, IP, ruta, evento…), **Nivel** (ese nivel o superior; app, auth y config), **Evento** (auth y config; `login.*`, `token.*`… incluyen todos los eventos del grupo), **Estado** (access: 2xx, 3xx, 4xx, 5xx o errores), **Mostrar** (las últimas 200–5000 entradas que coinciden), **Actualizar** / **Actualizar solo (10 s)** y **Exportar** (las entradas mostradas, como líneas en bruto en un fichero `.log`). Al pulsar una fila se ve la entrada completa (trazas, user agent, línea en bruto). El filtrado se hace en el backend sobre el fichero entero (`GET /logs`, `GET /logs/{name}`, solo admin), no solo sobre las filas en pantalla.

---

## 1. Las dos puntuaciones en un minuto

Cada fuente consultada acaba en uno de cinco estados:

| Estado | Significado | Ejemplo |
|---|---|---|
| **Señal de riesgo** (`hit`) | Devolvió una señal de maliciosidad | Detecciones de VirusTotal, un atributo de MISP, un reporte de TweetFeed |
| **Evaluado limpio** (`clean`) | Evaluó explícitamente el indicador como benigno | Escaneo de fichero en VirusTotal con 0/70 detecciones, GreyNoise RIOT, lista blanca de AbuseIPDB |
| **Solo contexto** (`context`) | Tiene datos, pero ningún veredicto de riesgo | Puertos abiertos en Shodan, geolocalización de IPinfo |
| **Sin registro** (`no_data`) | Respondió, pero no conoce el indicador (incluido «no encontrado») | OTX con 0 pulses, TweetFeed `found: false` |
| **Sin respuesta** (`excluded`) | La consulta falló o aún está cargando | Clave no válida, límite de peticiones, tiempo agotado |

Las fuentes **sin API key**, **desactivadas** por el analista o que **no admiten** el tipo de indicador no forman parte de la consulta y nunca aparecen en ninguna puntuación.

### Knowledge Score (0–10) — *cuánta de nuestra cobertura tiene información*
Cada fuente configurada y activa que admite el tipo de indicador cuenta en el total — salvo las que fallaron por un motivo temporal (ver más abajo). Cada una suma su peso Knowledge × la **profundidad de su registro** (`Ninguna` = 0, `Básica` = 0,5, `Rica` = 1). Las fuentes *Sin registro* suman 0.

```
cobertura = Σ(peso_knowledge × profundidad) / Σ(peso_knowledge de todas las fuentes contadas para ese tipo)
knowledge = round( 10 × min(1, cobertura ÷ knowledge_full_at) )      knowledge_full_at = 70 % por defecto
```

Consecuencias:
- El Knowledge **solo crece** a medida que aportan las fuentes — una fuente nunca puede bajarlo por no conocer el indicador.
- **Satura**: en cuanto el `knowledge_full_at` % del peso contado tiene registro, el Knowledge es 10 — un indicador no necesita que lo conozcan *todas* las fuentes (ver 2.5). Con 100 % no hay saturación y 10 significa que todas las fuentes tienen un registro rico.
- Una fuente que falla por un motivo **temporal** — límite de peticiones, tiempo agotado, error de red, servicio no disponible / error HTTP, o la aplicación no pudo llegar al backend — **queda fuera del total**: un fallo puntual de una API no dice nada del indicador. El desglose la muestra como *error temporal — no cuenta*.
- Un fallo **persistente** (API key no válida, acceso denegado) y una fuente **que aún está cargando** cuentan en el total con profundidad 0, así que el Knowledge solo sube a medida que llegan resultados.
- El Knowledge solo se muestra cuando ha respondido al menos una fuente.

### Risk Score (0–10) — *cuánto riesgo, según las fuentes que emitieron veredicto*
Solo participan las fuentes en **Señal de riesgo** o **Evaluado limpio**. *Sin registro* y *Solo contexto* quedan fuera: no conocer un indicador no es lo mismo que confirmar que es benigno.

```
risk = round( Σ(peso_risk × subpuntuación) / Σ(peso_risk) )
```

Si ninguna fuente emitió veredicto — o no se sabe nada del indicador — el Risk Score muestra **Sin datos**, nunca `0`.

---

## 2. Qué puedes cambiar

La página tiene cuatro bloques: un cuadro de explicación (solo lectura), **Umbrales de cuadrante**, **Saturación del Knowledge** y la tabla de **pesos por fuente**. Una barra al final contiene **Guardar**, **Descartar cambios** y **Restablecer valores por defecto**.

### 2.1 Peso Risk (por fuente)

*Columna **Risk**. Rango 0–10 (control deslizante o número; la página no acepta valores fuera del rango).*

Cuánto cuenta la subpuntuación de riesgo 0–10 de esa fuente en el Risk Score, **en relación con las demás fuentes que emitieron veredicto en la misma consulta**. Solo importa la proporción entre pesos: poner todos los pesos a 10 o todos a 1 da el mismo resultado.

| Si… | Efecto |
|---|---|
| Lo subes | El veredicto de la fuente arrastra más el Risk Score hacia su propia subpuntuación — hacia arriba si reporta una amenaza, **hacia abajo si reporta limpio o una señal débil**. |
| Lo bajas | Su veredicto importa menos; dominan las demás fuentes. |
| Lo pones a `0` | La fuente se sigue consultando y mostrando, pero nunca afecta al Risk Score. |

**Cuidado con los pesos dominantes.** Un peso muy alto también amplifica las subpuntuaciones *bajas*. Ejemplo con datos reales de una IP reportada como infraestructura de un atacante:

| Fuente | Peso Risk | Subpuntuación |
|---|:-:|:-:|
| Recorded Future | **10** | 1,0 |
| AbuseIPDB | 7 | 2,1 |
| AlienVault OTX | 6 | 4,0 |
| TweetFeed | 4 | 7,0 |

`risk = round((10×1,0 + 7×2,1 + 6×4,0 + 4×7,0) / 27) = round(2,84) = 3`. Con el peso Risk de Recorded Future a **0** queda `round(66,7 / 17) = round(3,92) = 4`. La señal fuerte de TweetFeed se diluye menos.

**El peso Risk no hace nada en fuentes solo de contexto** — Shodan, IPinfo, RIPEstat, MITRE ATT&CK, Malpedia, CIRCL Passive DNS, Certificate Transparency, OSV, Picus, ipapi.is y Spur nunca devuelven subpuntuación de riesgo, así que subir su peso Risk no cambia nada. Su valor está en el Knowledge Score.

### 2.2 Peso Knowledge (por fuente)

*Columna **Knowledge**. Rango 0–10 (control deslizante o número; la página no acepta valores fuera del rango).*

La parte del Knowledge Score que puede aportar esa fuente: su peso dividido entre el peso Knowledge total de todas las fuentes configuradas y activas para el tipo de indicador.

| Si… | Efecto |
|---|---|
| Lo subes | Que esa fuente conozca el indicador suma más. También agranda el total, así que la parte de cada una de las *demás* se reduce un poco — y si esta fuente no tiene registro o falla, el indicador queda con menos Knowledge que antes. |
| Lo bajas | Su respuesta importa menos. Recomendado para fuentes que responden a casi todo (IPinfo, RIPEstat) o que solo dicen sí/no (lista de salida Tor, Safe Browsing), para que no inflen el Knowledge por sí solas. |
| Lo pones a `0` | La fuente nunca afecta al Knowledge Score (tampoco cuenta en el total). |

### 2.3 Peso Knowledge por tipo (por fuente)

*Botón **Por tipo** en cada fila.*

Permite que una fuente tenga un peso Knowledge distinto para un tipo de indicador concreto (IP, Dominio, URL, Hash, ASN, Actor, CVE). Solo se muestran los tipos que admite la fuente; las empresas no se puntúan, así que no tienen.

- **Vacío** → se usa el valor Knowledge general para ese tipo.
- **Un número** (0–10) → sustituye al valor general solo para ese tipo.

El ejemplo integrado es **RIPEstat**: peso Knowledge 1 para IPs (responde para cualquier IP enrutada, así que dice poco), pero **6 para ASNs**, donde es una de las pocas fuentes disponibles. Los pesos por tipo solo afectan al Knowledge Score — el peso Risk es siempre el mismo para todos los tipos.

### 2.4 Umbrales de cuadrante

*Bloque **Umbrales de cuadrante (0–10)**.*

| Campo | Por defecto | Significado |
|---|:-:|---|
| **Knowledge ≥** | 4 | A partir de este Knowledge Score, el indicador cuenta como **conocido**. |
| **Risk ≥** | 5 | A partir de este Risk Score, el indicador cuenta como **riesgo alto**. También es el nivel que debe alcanzar la subpuntuación de una *sola* fuente para contar como «señal fuerte» (ver Conocido · Benigno más abajo). |

Los umbrales se comparan con las puntuaciones **redondeadas** y son inclusivos (`≥`).

Cómo se traducen en la etiqueta de cuadrante:

| | Risk < umbral | Risk ≥ umbral |
|---|---|---|
| **Knowledge ≥ umbral** | Conocido · Benigno / Conocido · Señales débiles / Conocido · Sin veredicto de riesgo | Malicioso · Confirmado |
| **Knowledge < umbral** | Desconocido | Señal aislada · Verificar |

En la casilla «conocido, riesgo bajo» la etiqueta depende de *por qué* el riesgo es bajo:

- **Conocido · Benigno** — al menos una fuente lo **evaluó explícitamente como limpio**, *y* ninguna fuente sola devolvió una subpuntuación ≥ el umbral de riesgo.
- **Conocido · Señales débiles** — la media está por debajo del umbral pero está formada por señales de riesgo, o una señal fuerte quedó diluida por las demás. No es una confirmación de que sea benigno.
- **Conocido · Sin veredicto de riesgo** — las fuentes tienen contexto, pero ninguna emitió veredicto de riesgo.

| Si… | Efecto |
|---|---|
| Subes **Knowledge ≥** | Menos indicadores cuentan como «conocidos»: más etiquetas *Desconocido* y *Señal aislada*, menos *Confirmado*/*Benigno*. Útil si quieres corroboración de más fuentes antes de fiarte de un veredicto. |
| Bajas **Knowledge ≥** | Basta con menos pruebas para considerar algo conocido. |
| Subes **Risk ≥** | Menos indicadores llegan a *Malicioso · Confirmado* / *Señal aislada*. Las señales fuertes individuales también tienen que ser más fuertes para impedir un *Conocido · Benigno*. |
| Bajas **Risk ≥** | Más indicadores se marcan como riesgo alto (más alertas, más falsos positivos). |

Ejemplo: un indicador con Knowledge 4 es *conocido* con el umbral por defecto (4); si subes el umbral a 5 pasa a *Desconocido*. Como una fuente que falla baja el Knowledge, una consulta durante una caída de un proveedor también puede quedar por debajo del umbral.

Los umbrales solo cambian la **etiqueta** — nunca afectan a las dos puntuaciones.

---

### 2.5 Saturación del Knowledge

*Bloque **Saturación del Knowledge**. Rango 10–100 %, 70 % por defecto.*

La parte del peso Knowledge contado (ponderado por profundidad) con la que el Knowledge Score llega a 10. Sin ella, un indicador bien documentado que tres fuentes generalistas simplemente no tienen (p. ej. AbuseIPDB, URLhaus y Shodan para la IP de un C2) se quedaría en torno a 5 aunque las fuentes más fuertes lo conozcan a fondo.

| Si… | Efecto |
|---|---|
| La subes | Cuesta más llegar a un Knowledge alto: más fuentes tienen que conocer el indicador. **100 %** = sin saturación (la fórmula lineal original). |
| La bajas | Bastan menos fuentes para considerar algo bien conocido. Con valores muy bajos, *Señal aislada* se vuelve rara. |

Ejemplo (consulta real): 29,5 de 54 de peso contado → cobertura 0,546 → `round(10 × min(1, 0,546 ÷ 0,70)) = 8` (era 5 sin saturación y con VirusTotal, que estaba limitado por peticiones, aún contado).

Las entradas archivadas del Historial conservan el valor vigente cuando se hicieron; las guardadas antes de que existiera este ajuste se reproducen con 100 %.

## 3. Botones

| Botón | Qué hace |
|---|---|
| **Guardar** | Valida y guarda todos los pesos y ambos umbrales. Solo está activo si hay cambios sin guardar. Cada peso y umbral está limitado a 0–10 (la saturación del Knowledge a 10–100 %): los campos recortan a ese rango, y el backend rechaza cualquier valor fuera de él con un mensaje, sin guardar nada. |
| **Descartar cambios** | Deshace las ediciones sin guardar y vuelve a mostrar los valores guardados. |
| **Restablecer valores por defecto** | Tras confirmar, borra todos los cambios de administración y vuelve a los valores integrados (tabla más abajo). No se puede deshacer. |

---

## 4. Cuándo se aplican los cambios

- Las **consultas nuevas** usan los nuevos valores. Una página de resultados ya abierta mantiene los valores que cargó — recárgala (o repite la búsqueda) para ver el efecto.
- **El historial no se reescribe.** Las entradas archivadas conservan las puntuaciones, el cuadrante y los pesos vigentes cuando se hicieron. Las entradas anteriores al modelo de dos puntuaciones solo tienen Risk Score; su Knowledge aparece como `—`.
- **Orden.** La lista de fuentes de la página de inicio y la página de resultados ordenan las fuentes por peso Risk y luego por peso Knowledge, así que cambiar los pesos también cambia el orden.
- Para ver cómo afecta un cambio a un indicador concreto, abre sus resultados y usa **Ver matriz** (recorrido paso a paso desde (0, 0) por cada fuente) o **¿Cómo se calcula?** (desglose por fuente y fórmulas).
- Las etiquetas `R` / `K` de la página de inicio y de cada tarjeta de resultado muestran siempre los pesos actuales. En las tarjetas, la etiqueta `K` muestra además la profundidad de esa fuente en esa consulta (`Ninguna` / `Básica` / `Rica`).

---

## 5. Dónde se guardan los valores

- **Escala 0–10.** Todos los pesos usan el rango 0–10. Un `weights.json` guardado por una versión antigua con valores por encima de 10 (o un `MISP_<N>_*WEIGHT` mayor que 10 en `.env`) se recorta a 10 al cargarlo, así que revisa esas filas y pulsa **Guardar** una vez.
- Los valores guardados están en **`backend/data/weights.json`** — el mismo volumen de Docker que el historial de consultas —, así que sobreviven a reinicios, reconstrucciones y actualizaciones.
- Guardar almacena el **conjunto completo** de valores de la página. Tras el primer guardado, una versión futura que cambie un valor *por defecto* de una fuente existente no sobrescribirá tu valor guardado; usa **Restablecer valores por defecto** para recoger los nuevos. Las fuentes añadidas en una versión futura reciben sus pesos por defecto automáticamente.
- Las **instancias MISP y OpenCTI** empiezan con risk 0 / knowledge 9 cuando se añaden en la página Conectores; las importadas de `backend/.env` empiezan con `MISP_<N>_WEIGHT` / `MISP_<N>_KNOWLEDGE_WEIGHT` (`OPENCTI_<N>_…` para OpenCTI). Una vez guardado desde Admin, manda el valor de Admin hasta que pulses **Restablecer valores por defecto**.

---

## 6. Referencia: valores por defecto y reglas por fuente

### Pesos por defecto

| Fuente | Risk | Knowledge | Notas |
|---|:-:|:-:|---|
| Recorded Future | 10 | 9 | |
| MITRE ATT&CK | 0 | 9 | solo contexto |
| MISP (cada instancia) | 0 (o `.env`) | 9 (o `.env`) | |
| OpenCTI (cada instancia) | 0 (o `.env`) | 9 (o `.env`) | |
| VirusTotal | 8 | 8 | |
| MalwareBazaar | 8 | 7 | |
| AlienVault OTX | 6 | 7 | |
| AbuseIPDB | 7 | 6 | |
| ThreatFox | 7 | 6 | |
| URLhaus | 7 | 6 | |
| ANY.RUN | 0 | 6 | |
| urlscan.io | 5 | 5 | |
| Shodan | 0 | 5 | solo contexto |
| Hybrid Analysis | 0 | 5 | |
| GreyNoise | 0 | 5 | |
| PhishTank | 7 | 4 | |
| TweetFeed | 4 | 4 | |
| Safe Browsing | 0 | 3 | |
| Lista de salida Tor | 5 | 2 | |
| IPinfo | 0 | 1 | solo contexto |
| RIPEstat | 0 | 1 (ASN: 6) | solo contexto |
| CrowdSec CTI | 7 | 6 | |
| Malpedia | 0 | 7 | solo contexto |
| CIRCL hashlookup | 4 | 5 | sobre todo veredictos limpios |
| RDAP | 4 | 3 | solo dominios recientes |
| Tranco | 2 | 3 | solo veredictos limpios |
| Spamhaus | 8 | 5 (ASN: 6) | |
| OpenPhish | 7 | 3 | |
| YARAify | 5 | 4 | |
| SSLBL | 8 | 1 | solo hashes SHA-1 de certificados |
| CIRCL Passive DNS | 0 | 4 | solo contexto |
| Certificate Transparency | 0 | 3 | solo contexto |
| NVD | 6 | 9 | solo CVE |
| EPSS | 8 | 6 | solo CVE |
| OSV | 0 | 3 | solo CVE, solo contexto |
| Picus | 0 | 0 | actor y CVE, solo contexto; solo cuenta en Knowledge si se le da peso |
| CISA KEV | 10 | 3 | solo CVE; solo CVE listados |
| VulnCheck KEV | 10 | 4 | solo CVE; solo CVE listados |
| Exploit-DB | 7 | 2 | solo CVE; solo CVE listados |
| Metasploit | 8 | 2 | solo CVE; solo CVE listados |
| PoC-in-GitHub | 6 | 1 | solo CVE; repositorios sin verificar |
| Feodo Tracker | 6 | 1 | solo IP; C&C sobre todo históricos, puntuados por antigüedad |
| Triage | 7 | 5 | |
| ipapi.is | 0 | 2 | solo IP, solo contexto |
| Spur | 0 | 3 | solo IP, solo contexto |
| Kaspersky OpenTIP | 8 | 6 | también emite veredictos limpios (Green) |
| ransomware.live | 10 | 6 | actores de amenaza (grupos de ransomware, solo contexto); sus resultados de empresa no se puntúan |

ANY.RUN, Hybrid Analysis, GreyNoise y Safe Browsing vienen con peso Risk 0: se puntúan, pero no mueven el Risk Score hasta que les das un peso.

En los **CVE** el Risk Score significa *riesgo de explotación*: NVD aporta la severidad (CVSS), EPSS la probabilidad de explotación y CISA KEV la explotación confirmada, por eso KEV tiene el peso Risk más alto y un peso Knowledge bajo (la mayoría de los CVE no están en él). Exploit-DB, Metasploit y PoC-in-GitHub añaden si hay código de exploit público —un módulo de Metasploit armado es lo que más pesa—, con pesos Knowledge bajos por el mismo motivo. Los cuadrantes mantienen su lógica pero con etiquetas de vulnerabilidad (*Riesgo de explotación alto*, *Conocido · Riesgo moderado*…).

Las **empresas** no se puntúan: una consulta de empresa solo recopila información (sin Risk, sin Knowledge, sin cuadrante), así que las fuentes que solo se usan para empresas — Wikidata, GLEIF, Hudson Rock, Have I Been Pwned, GDELT, SEC EDGAR, Companies House, Annuaire des Entreprises, BORME y Threat landscape — no tienen pesos en esta página, y ninguna fuente tiene un peso Knowledge específico para *Empresa*.

CIRCL hashlookup, Tranco, CrowdSec, Kaspersky OpenTIP y EPSS son las fuentes que más a menudo emiten un veredicto **limpio** explícito, que es lo que necesita el cuadrante *Conocido · Benigno*. Un veredicto limpio solo cuenta con un peso Risk mayor que 0, y además baja el Risk Score cuando otras fuentes marcan el indicador; por eso Tranco (los dominios populares pueden alojar abusos) y hashlookup (las herramientas de doble uso vienen en las distribuciones) tienen pesos Risk bajos.

### Subpuntuación de riesgo (0–10) por fuente

«Sin veredicto» significa que la fuente queda fuera del Risk Score en esa consulta.

| Fuente | Regla |
|---|---|
| VirusTotal | detecciones maliciosas + sospechosas: 0 → limpio (0), 1–2 → 3, 3–5 → 6, >5 → 10. En **IPs y dominios**, 0 detecciones en un perfil sin votos de la comunidad ni etiquetas → sin veredicto. Los **comentarios** de la comunidad (y sus hashtags) solo se muestran en la tarjeta y nunca puntúan. |
| AbuseIPDB | confianza de abuso ÷ 10. Confianza 0 y 0 reportes → sin veredicto; en lista blanca → limpio. |
| AlienVault OTX | pulses: 0 → sin veredicto, 1–2 → 4, 3–5 → 7, >5 → 10. **CVE**: visto explotado → 9, exploit público → 7, solo pulses → sin veredicto (contexto). |
| ThreatFox | sin coincidencia → sin veredicto; coincidencia → 7 + (confianza ÷ 100 × 3); en un dominio o URL solo cuenta el propio indicador (o el host de la URL), no otras URLs del mismo host |
| URLhaus | sin coincidencia → sin veredicto; URL activa → 9, inactiva → 6 |
| MalwareBazaar | muestra registrada → 10; si no, sin veredicto |
| Recorded Future | puntuación de riesgo ÷ 9,9. Puntuación 0 sin reglas de riesgo → sin veredicto. Actor de amenaza → solo contexto. |
| urlscan.io | escaneos previos: 0 → sin veredicto, 1–2 → 3, 3–5 → 5, >5 → 6 |
| PhishTank | no está en la BD → sin veredicto; marcado como no válido → limpio; sin verificar → 5; verificado → 10 |
| ANY.RUN | sin registro → sin veredicto; nivel de amenaza 0 → limpio; 1 (sospechoso) → 5; 2 (malicioso) → 9 |
| GreyNoise | no observado → sin veredicto; malicioso → 9; benigno o RIOT → limpio; escaneando sin clasificar → 4 |
| Hybrid Analysis | malicioso → 9; sospechoso → 5; en lista blanca / sin amenaza específica → limpio; nada o solo «sin veredicto» → sin veredicto |
| Safe Browsing | en una lista de amenazas → 9; no listado → limpio (una comprobación real en tiempo real) |
| Lista de salida Tor | nodo de salida → 7; si no, sin veredicto |
| MISP | atributo marcado `to_ids` (IDS) → 9; atributo o evento con una de las etiquetas de riesgo de la instancia (Conectores) → el riesgo de esa etiqueta; manda el más alto; las coincidencias sin ninguna de las dos cosas son solo contexto (cuentan para el Knowledge, sin veredicto de riesgo); sin coincidencia → sin veredicto |
| OpenCTI | un indicador **activo** (no revocado y aún válido al consultar) → su puntuación ÷ 10 (7 si no tiene; puntuación 0 → sin veredicto); sin indicador activo → contexto. CVE: en CISA KEV → 9, relacionado con un actor / malware / campaña → 8. Actor de amenaza → solo contexto. Nunca limpio. |
| TweetFeed | no reportado → sin veredicto; 1 reportante → 5; 2 → 6; ≥3, o una familia de malware / campaña → 7 (limitado: los reportes no están verificados) |
| CrowdSec CTI | no reportada o *unknown* → sin veredicto; falso positivo conocido, *safe* o *benign* → limpio; *known* → 4; *suspicious* → 6; *malicious* → 9 |
| CIRCL hashlookup | fichero conocido → limpio; marcado además `KnownMalicious` → sin veredicto; no encontrado → sin veredicto |
| RDAP | dominio registrado hace < 7 días → 7; < 30 días → 5; más antiguo, sin registrar o sin fecha → sin veredicto |
| Tranco | el propio dominio registrado en el top 100 000 → limpio; posición inferior, un subdominio o no listado → sin veredicto |
| Spamhaus | por código de respuesta: DROP, ASN-DROP, DBL phishing / malware / C&C → 9; SBL → 8; XBL, DBL spam → 7; CSS → 6; DBL legítimo abusado → 5–6; solo PBL o no listado → sin veredicto |
| OpenPhish | URL listada → 9; dominio / IP que aloja phishing listado → 7; URL en un host que sirve otro phishing listado → 6; no listado → sin veredicto |
| YARAify | firma de ClamAV → 7; solo reglas YARA, o no encontrado → sin veredicto |
| SSLBL | certificado listado → 9; si no, sin veredicto |
| NVD | la puntuación base CVSS tal cual (versión más reciente: 4.0 → 3.1 → 3.0 → 2.0, primero la evaluación propia de NVD); rechazado, no encontrado o aún sin puntuar → sin veredicto |
| CISA KEV | listado (explotado activamente) → 9; además usado en campañas de ransomware → 10; no listado → sin veredicto |
| EPSS | probabilidad de explotación a 30 días: ≥ 50 % → 10, ≥ 20 % → 8, ≥ 5 % → 6, ≥ 1 % → 3, < 1 % → limpio; sin puntuación → sin veredicto |
| VulnCheck KEV | listado (explotación reportada públicamente u observada por los canaries de VulnCheck) → 9; además usado en ransomware → 10; no listado → sin veredicto. |
| Exploit-DB | un exploit verificado → 8; sin verificar → 7; solo PoC de denegación de servicio → 5; no listado → sin veredicto |
| Metasploit | un módulo de exploit con rango *good* o mejor → 9; cualquier otro módulo de exploit → 8; solo módulos auxiliares / post → 6; ninguno → sin veredicto |
| PoC-in-GitHub | 1–4 repositorios → 6; ≥ 5 repositorios o uno con ≥ 50 estrellas → 7; ninguno → sin veredicto |
| Feodo Tracker | en línea y visto en los últimos 30 días → 10; última vez en línea hace ≤ 30 días → 9, ≤ 1 año → 7, más → 4; no listado → sin veredicto |
| Triage | IP / dominio / URL nombrado como C2 en una configuración de malware extraída → 9. Hash: puntuación más alta de sus análisis 10 → 10, 8–9 → 8, 6–7 → 5, menos → limpio; sin análisis → sin veredicto |
| Kaspersky OpenTIP | Zona: Red → 9, Orange → 7, Yellow → 5, Green → limpio; Grey (sin categorizar), no encontrado o un SHA-512 → sin veredicto. |
| Shodan, IPinfo, RIPEstat, MITRE ATT&CK, Malpedia, CIRCL Passive DNS, Certificate Transparency, OSV, Picus, ransomware.live, ipapi.is, Spur | nunca devuelven subpuntuación de riesgo |

### Profundidad del registro por fuente (Knowledge Score)

| Fuente | Ninguna (0) | Básica (0,5) | Rica (1) |
|---|---|---|---|
| Recorded Future | no encontrado | registro sin reglas de riesgo; actor sin relaciones | ≥1 regla de riesgo; actor relacionado con malware / técnicas / infraestructura |
| MISP | 0 atributos | 1–2 atributos | ≥3 atributos o ≥2 eventos |
| OpenCTI | sin coincidencia | entidad sin indicadores, relaciones ni informes | indicadores, relaciones o informes |
| MITRE ATT&CK | no encontrado | perfil sin técnicas | técnicas o software |
| VirusTotal | no encontrado | perfil sin detecciones, votos ni etiquetas | detecciones, votos o etiquetas |
| AlienVault OTX | 0 pulses | 1–2 pulses | ≥3 pulses (CVE: también visto explotado o con exploit público) |
| MalwareBazaar | sin muestra | — | muestra registrada |
| AbuseIPDB | 0 reportes | 1–9 reportes | ≥10 reportes o en lista blanca |
| ThreatFox | sin coincidencia | — | ≥1 IOC |
| URLhaus | sin coincidencia | 1 URL relacionada, o la URL sin payloads | ≥2 URLs, o la URL con payloads |
| ANY.RUN | sin registro | nivel de amenaza 0 | nivel de amenaza ≥1 |
| Shodan | no encontrado / ASN con 0 hosts | 1–2 puertos, sin vulns ni etiquetas | ≥3 puertos, vulns o etiquetas; ASN con hosts |
| Hybrid Analysis | sin resultados | solo «sin veredicto» | cualquier veredicto |
| urlscan.io | 0 escaneos | 1–2 escaneos | ≥3 escaneos |
| GreyNoise | no observado | escaneando, sin clasificar | clasificado o RIOT |
| PhishTank | no está en la BD | sin verificar | verificado |
| TweetFeed | no reportado | 1 reportante, 1 tweet | ≥2 reportantes, ≥2 tweets, o parte de una campaña |
| Safe Browsing | no listado | — | listado |
| Lista de salida Tor | no es nodo de salida | — | nodo de salida |
| IPinfo | bogon | cualquier respuesta | — |
| RIPEstat | sin ruta anunciada | prefijo anunciado (IP) | titular del ASN encontrado (ASN) |
| CrowdSec CTI | no reportada | *known* / *unknown*, sin comportamientos | comportamientos, falso positivo o una reputación firme |
| CIRCL hashlookup | no encontrado | una sola fuente (trust 50) | trust > 50 o paquetes padre |
| RDAP | no registrado | registro de alta | — |
| Tranco | no listado o un subdominio | posición 100 001 – 1M | top 100 000 |
| Malpedia | ningún actor coincide | solo perfil | descripción o familias atribuidas |
| Spamhaus | no listado | solo PBL | cualquier listado puntuado |
| OpenPhish | no listado | otras URLs del mismo host | listado él mismo (URL) / host que sirve phishing |
| YARAify | nunca enviado | enviado, sin coincidencias | coincidencias YARA o ClamAV |
| SSLBL | no listado / no es SHA-1 | — | listado |
| CIRCL Passive DNS | sin registros | 1–4 registros | ≥5 registros |
| Certificate Transparency | sin certificados | 1–4 certificados | ≥5 certificados |
| NVD | no encontrado | rechazado, o aún sin CVSS | registro puntuado |
| CISA KEV | no listado | — | listado |
| EPSS | sin puntuación | — | puntuado |
| OSV | sin avisos | sin paquete afectado indicado | paquetes afectados |
| Picus | ningún actor / ninguna amenaza para la CVE | 1–2 amenazas | ≥3 amenazas |
| VulnCheck KEV | no listado | — | listado |
| Exploit-DB, Metasploit | no listado | — | listado |
| PoC-in-GitHub | ningún repositorio | 1–2 repositorios | ≥3 repositorios |
| Feodo Tracker | no listado | — | listado |
| Triage | ningún análisis | análisis listados, ninguno leído | una puntuación o una configuración extraída |
| ipapi.is | bogon / sin datos | solo propietario | VPN, proxy, Tor, hosting, abuso, rastreador o salida gestionada |
| Spur | sin datos | solo infraestructura o propietario | túneles, redes de proxy o etiquetas de riesgo |
| Kaspersky OpenTIP | no encontrado / no aplica | Grey (conocido, sin categorizar) | Red / Orange / Yellow / Green |
| ransomware.live | no existe ese grupo | grupo sin víctimas | grupo con víctimas |

Estas reglas están fijas en el código (`frontend/src/verdictEngine.ts`); la página Admin solo cambia cuánto cuenta el resultado de cada fuente.
