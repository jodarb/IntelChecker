# Pendientes

Lo que queda por hacer o decidir, ordenado por prioridad dentro de cada bloque. Al final, lo ya hecho en esta tanda.

Última actualización: 2026-12-09 (registros oficiales de empresas —SEC EDGAR, Companies House, Annuaire des Entreprises— y países de presencia en el panorama de amenazas). Estado: `tsc -b` y ESLint sin errores; 61 tests del frontend; los checks del backend (`actor_resolve`, `feeds_persist`, `company_unscored`, `ransomwarelive_actor`, `kev_match`, `landscape`, `registries`) en verde; paridad del veredicto 3000 casos sin diferencias; esquema de OpenCTI (6.0 y master) OK.

## Verificación con datos reales

- [ ] **OpenCTI contra una instancia real.** `ACTOR_CONTEXT` (300 relaciones, `x_mitre_id`, `observable_value`, `pattern`) valida contra el esquema 6.0 y master, pero no se ha probado con datos reales ni se ha medido el tamaño de la respuesta. Comprobar también el país de origen (`originates-from` → `Country`).
- [ ] **Caché de ransomware.live con el servicio real.** La persistencia en `backend/data/feeds/` está probada sin red; la lista Tor ya se guarda y se restaura en Docker (`tor-exit-nodes.gz`), pero las de ransomware.live todavía no existen (comprobado en el contenedor tras `61c79e7`): se crearán con la primera consulta de actor o empresa que use esa fuente. Comprobar entonces que aparecen y que un reinicio no da `RateLimitExceeded`.

## Actores

- [ ] **Heurísticas de identidad.**
  - La agrupación por alias en común (claves de 3 o más caracteres) podría unir actores distintos que comparten un alias genérico.
  - La detección de "persona" depende de las categorías de Recorded Future.
  - Probar con más casos: APT28/APT29, subgrupos de Lazarus, nombres comunes como "Play" o "Medusa".
- [ ] **País de origen desde la descripción de MITRE.** Es heurístico (dos primeras frases, patrones como "China-based" o "attributed to Russia's…"). Revisarlo con más grupos y vigilar falsos positivos.
- [ ] **Arsenal atribuido frente a mencionado.** Atribuido si una fuente dice que lo usa, si lleva su nombre o si lo dan varias fuentes; mencionado si lo nombra una sola fuente por coocurrencia. Revisar la regla con más actores.
- [ ] **OTX para actores.**
  - La búsqueda de pulses es de texto libre y devuelve 10 resultados por relevancia, no por fecha, así que los "informes en 90 días" pueden quedarse cortos.
  - Para "Gentleman" dio timeout.
  - Valorar el endpoint de adversarios de OTX, si lo hay, o paginar.
- [ ] **Actividad.**
  - El Threat Map de Recorded Future da 403 en este despliegue (falta privilegio), así que no aporta informes.
  - La lista del historial no muestra la actividad de los actores, solo su Knowledge. Valorar guardar el nivel de actividad al guardar la entrada.
- [ ] **ransomware.live y los alias de Malpedia.** Ahora prueba los alias de MITRE ATT&CK; los que solo da Malpedia ("Storm-1567" para Akira) no, porque exigirían llamadas externas. Valorar usar los sinónimos que Malpedia ya devuelve en la misma consulta de actor (habría que pasarlos al backend) si se ven casos reales.
- [ ] **Historial antiguo.** Las entradas anteriores no tienen leak sites, `exact` de Malpedia, `persona` de RF ni la lista completa de víctimas. Se muestran con valores por defecto: sin fila Sites, la coincidencia exacta deducida de los alias y solo las 15 últimas víctimas (la tabla lo avisa).
- [ ] **Tamaño del historial.** Cada búsqueda de un grupo de ransomware guarda ahora todas sus víctimas (hasta 5.000, cinco campos): unos cientos de KB por entrada en los grupos grandes. Vigilar `history.db`; si crece demasiado, guardar solo las últimas en el snapshot.
- [ ] **Títulos de leak sites.** Son texto controlado por el atacante. El resumen ya no los muestra; quedan en el JSON crudo de ransomware.live.

## Empresas

- [ ] **Actores más probables: probar con datos reales.**
  - OpenCTI: las dos consultas nuevas (`TARGET_ENTITIES`, `TARGETED_BY`) validan contra el esquema 6.0 y master, pero no hay ninguna instancia configurada. Comprobar con una real que los sectores se encuentran por nombre (busca "Health", "Finance"…, y filtra con la regex del sector) y el volumen de relaciones *targets* (hoy hasta 500).
  - Tabla de sectores (`core/sectors.py`): Wikidata → 12 categorías de ransomware.live por regex; construcción pasa a Manufactura, como la clasifica ransomware.live. Revisar con más empresas, sobre todo medios y telecomunicaciones.
  - MITRE: el sector y el país salen de buscar texto en la descripción; vigilar falsos positivos.
  - Ninguna empresa del historial aparece en ransomware.live: la cronología desplegable y "Ya publicó esta empresa" se probaron inyectando una reivindicación en el navegador.
- [ ] **SEC EDGAR: configurar el contacto y probar.** Sin `SEC_EDGAR_USER_AGENT` (organización + email, en Conectores) la fuente queda desactivada: `www.sec.gov` responde 403 a quien no se identifica. `data.sec.gov` (submissions) se probó con datos reales; la lista de tickers y el anexo de filiales (Exhibit 21 / 8) solo con datos simulados. Revisar con empresas reales cómo se leen los anexos (HTML con tablas o texto).
- [ ] **Companies House: probar con una clave.** No hay `COMPANIES_HOUSE_API_KEY` configurada; el servicio está probado con respuestas simuladas (búsqueda + perfil, clave inválida).
- [ ] **Perfil del panorama con más empresas.** La elección de sede y sector (`landscape._profile`) se probó con Airbus, Renault, Orange, Sanofi y Mapfre; Wikidata limitaba las peticiones durante parte de las pruebas. Vigilar homónimos en los registros (por eso un registro solo fija la sede si la entidad es grande: PLC o GE / ETI francesa) y la presencia de multinacionales con decenas de filiales (se toman 8 países).
- [ ] **OpenCTI `Organization`.** La consulta nueva (`ORGANIZATION`: sectores y *located-at*) valida contra el esquema, sin instancia real para probarla.
- [ ] **Desambiguación en Recorded Future.** `entity-match` elige por nombre y alias; no se puede filtrar por dominio. "Iberia" encuentra la aerolínea, pero otros nombres ambiguos pueden fallar. El endpoint de riesgo de terceros (`/v2/company`) necesita un permiso que la clave actual no tiene.

---

## Hecho (2026-12-09)

**Empresas**
- [x] **Sector y países más precisos** para los actores más probables.
  - **Registros oficiales**, tres sources nuevas de empresa (sin puntuación, con su tarjeta): **SEC EDGAR** (empresas que cotizan en EE. UU.: código SIC, constitución, dirección, filiales por país del anexo 21 / 8 del informe anual; pide `SEC_EDGAR_USER_AGENT` con organización y email, que no se rellena por defecto), **Companies House** (Reino Unido, clave gratuita: SIC 2007, domicilio) y **Annuaire des Entreprises** (Francia, sin clave: NAF, sede, tamaño, plantilla, facturación). Solo nombre exacto (sin forma jurídica); los códigos de holding o de sede (64.20, 70.10) no dan sector.
  - Códigos → sector en `core/industry.py` (divisiones NACE, que comparten NAF y UK SIC 2007, y SIC de EE. UU.); nombres de países sin dependencias en `core/countries.py` (generado de CLDR).
  - **Perfil** (`landscape._profile`): sector del registro del país de la sede, luego SEC, OpenCTI (*Organization* → sectores) y Wikidata (industria, tipo y, como último recurso, de qué son subclase: P279); sede de Wikidata, GLEIF, SEC, OpenCTI y un registro solo si la entidad es grande. Cada dato dice de qué fuente sale.
  - **Países de presencia** (hasta 8, "También en"): filiales de Wikidata, hijas de GLEIF, anexo de filiales de la SEC, ubicaciones de OpenCTI y registros corroborados. En ransomware cuentan 1 punto por víctima del sector en esos países (3 en el de la sede); en APT, sector + país de presencia = 2 puntos (un país de presencia solo no cuenta). **Cambiar** conserva la presencia.
  - Las consultas de Wikidata, GLEIF y los registros se comparten entre su tarjeta y el panorama (`core/memo.py`: llamadas simultáneas unidas, resultado bueno 30 s, nunca errores).
  - Comprobado: Wikidata no tiene códigos NACE / NAICS en sus industrias, y la entidad *Company* de Recorded Future solo trae nombre y alias (sin sector ni país), así que no se usan para esto.
  - Tests: `backend/tests/registries_check.py` (10), `landscape_check.py` (7 → 13), paridad con las tres sources nuevas (0 diferencias), consulta `ORGANIZATION` de OpenCTI OK en 6.0 y master.
- [x] **Actores más probables** (source nueva `landscape`, *Threat landscape*, sin puntuación). Sector y país desde Wikidata (industria, sede) y GLEIF (domicilio), traducidos a las 12 categorías de ransomware.live (`core/sectors.py`). Dos listas por puntos, con nivel alto / medio / bajo y cada motivo con su fuente:
  - **Ransomware**: víctimas de cada grupo en los últimos 12 meses en el mismo sector y país (3 puntos cada una, hasta 10), en el sector y en el país (1 punto por cada 10, hasta 10), a la mitad si no tiene víctimas en 90 días. Del volcado de ransomware.live que ya se descargaba.
  - **APT y estatales (fase 2)**: galaxia de actores de MISP (víctimas CFR y sectores, lo que muestra Malpedia; descarga nueva de GitHub, 24 h y en disco), descripciones de MITRE ATT&CK y relaciones *targets* de cada instancia de OpenCTI. 3 puntos por fuente que da sector y país, 1 si da uno.
  - En el informe (`LikelyActors.tsx`) se combinan con los grupos que ya publicaron la empresa y los actores que Recorded Future vincula a ella, que van primero. **Cambiar** sector / país llama a `GET /company/landscape` (`analyze`); ese resultado no se guarda.
  - Tests: `backend/tests/landscape_check.py` (7), `frontend/tests/landscape.test.ts` (3), paridad con la nueva profundidad de registro (0 diferencias), esquema de OpenCTI (2 consultas nuevas OK).
- [x] **Cronología desplegable** (`components/company/Timeline.tsx`). Cada fila se abre con todo lo que da la fuente (ransomware: víctima, grupo, sector, país, fechas, datos robados, descripción y la página `.onion` como texto; Hudson Rock: cifras, familias, terceros; HIBP: cuentas, datos expuestos, verificada / sensible, descripción; GDELT: medio, idioma, país), *Ver en la fuente* y, para un grupo, su informe de actor. Filtros por tipo, *Ver todo* pasadas 20 filas, exportar CSV / JSON (helpers comunes en `lib/export.ts`). Hudson Rock pasa de una línea por fecha a "Infecciones de empleados (N)" / "de clientes (N)".

**Actores**
- [x] **CVE del actor × CISA KEV.** `GET /cve/kev?ids=…` (`history:read`, hasta 500) cruza todas las CVE de una vez con el catálogo que ya se descarga (`cisakev.match`, sin una consulta por CVE). La tabla pone primero las que están en KEV, con la fecha de alta y la marca *Ransomware* (`knownRansomwareCampaignUse`), y el botón dice cuántas hay. Es el catálogo de hoy también en el historial (dato de referencia, no forma parte de la instantánea). Test: `backend/tests/kev_match_check.py` (3). Probado con el catálogo real (1815 entradas); en el historial no hay ningún actor con CVE, así que la tabla se probó añadiendo CVE a una respuesta en el navegador.

**Documentación**
- [x] **Captura del README** (`docs/screenshot.png`) con la nueva vista de actor: entrada 19 del historial (The Gentlemen), modo claro, en inglés, 1499 px de ancho a 2x; encuadre de la cabecera al final del resumen (botones incluidos). El aviso de contraseña por defecto se ocultó solo en la captura.

**Calidad**
- [x] **Sin `any` en el frontend.** Fuera los bloques `eslint-disable no-explicit-any` de `actorProfile.ts`, `actorActivity.ts`, `intelAggregates.ts`, `components/company/CompanyReport.tsx` y `scripts/verdict-cli.ts`. Cada fuente se lee con una interfaz mínima de los campos que usa, como en `verdictEngine.ts`; las comprobaciones en tiempo de ejecución (`?.`, `str()`, `arr()`, `typeof`) siguen igual.
  - `actorProfile.ts` exporta `OtxPulse`, `RansomwareLiveResponse`, `RansomwareLiveVictim` y `hasErrorPayload`, que reutiliza `actorActivity.ts`.
  - `CompanyReport.tsx`: `source<T>()` devuelve el payload tipado de Wikidata, GLEIF, ransomware.live, Hudson Rock, HIBP y GDELT (campos según los servicios del backend, `null` incluido).
  - `verdict-cli.ts`: los motores son `EngineConfig[]` con un componente vacío, sin `as any`.
  - Sin cambios de lógica: `aggregateIntel`, `computeActorProfile` y `computeActorActivity` dan exactamente la misma salida antes y después en las 19 entradas reales del historial. Únicas diferencias posibles, en datos mal formados: un título que falte en una campaña o incidente de OpenCTI, en una brecha de HIBP o en una noticia de GDELT pasa a ser `''` (antes `undefined`, que podía romper la deduplicación o mostrarse como "undefined"), y las fechas que no son texto ni número se ignoran.

## Hecho (2026-11-27)

**Nueva vista de actores** (`components/actor/ActorReport.tsx`, rehecha desde cero)
- [x] **Resumen arriba, resultados por fuente debajo.** Nombre; alias como tags (*Ver más*: tabla de cada alias con sus fuentes); la descripción de la fuente con más peso de Knowledge y el botón *Otras descripciones*; a la derecha, un cuadro solo con la Actividad y el Knowledge.
- [x] **Campo: valor con fuentes** (nombre completo de cada fuente al lado de cada valor): Tipo (lo que dice cada fuente agrupado en tipos comunes, `profile.types`), código MITRE, País (un código ISO por país), Sites (leak sites, *DLS* → *Leak Site*, texto para copiar), Activo desde, Linaje (`lineage` de ransomware.live, enlace al grupo), Víctimas publicadas (*Ver víctimas*: tabla con todas) e Identificado por. Debajo, sectores y países más atacados.
- [x] **Cinco botones con tabla filtrable y exportable (CSV / JSON)**: TTPs, Arsenal (atribuido / mencionado), CVE (enlace a NVD), IOCs (por riesgo) e Informes y campañas. *Consultar →* lanza la búsqueda del valor y no se exporta.
- [x] **ransomware.live devuelve todas las víctimas** del grupo (`victims`, hasta 5.000, solo fecha, víctima, dominio, sector y país).
- [x] **Sin Risk en las tarjetas de actor**: fuera "Sin puntuación" y el peso R (`HideScores value="risk"`); queda K.
- [x] Quitadas las pestañas fijas, las cifras clave y la columna lateral; las claves de i18n que dejaron de usarse, borradas.

**Decisiones aplicadas**
- [x] **Las empresas no se puntúan** (`2f8f3c8`). `computeVerdict` / `compute_verdict` devuelven un veredicto vacío para `company` (sin Risk, Knowledge ni cuadrante); `POST /history` guarda nulos, `POST /lookup` los devuelve (y `outcome` / `subscore` / `depth` nulos por fuente); las entradas antiguas conservan su puntuación en la base de datos pero la API ya no la devuelve. Admin no muestra las fuentes solo de empresa (Wikidata, GLEIF, Hudson Rock, Have I Been Pwned, GDELT) ni el ajuste por tipo "Empresa". Quitadas las etiquetas `quadrant.company.*`. La valoración interna por fuente solo ordena las tarjetas del informe. Con esto deja de tener sentido el peso de Recorded Future en empresas, que estaba pendiente.
- [x] **Botón "Volver" unificado** (`2f8f3c8`, `components/BackButton.tsx`): en todas las vistas salvo las tres de búsqueda y el inicio de sesión, siempre primero, a la izquierda del título, con el texto "Volver". Vuelve a la pantalla anterior de la app; si la página se abrió directamente, a su vista padre.
- [x] **"Búsqueda" siempre lleva a Artefactos**: no recuerda la última pestaña (decidido; ya era así).

**Funcionalidades**
- [x] **Relanzar desde el historial** (`d655752`). Botón ↻ en cada fila y "Relanzar" en el detalle (`lib/rerun.ts`): artefactos con el mismo tipo, actores con el nombre guardado, empresas con `Nombre (dominio, Q-id, LEI)`. Solo con permiso `analyze`.
- [x] **País de origen del actor** (`d655752`). `lib/countries.ts` normaliza a ISO (códigos, nombres oficiales, nombres en español, gentilicios); `profile.origins` cuenta cuántas fuentes dan cada país. Insignia "Origen" (+N si no coinciden) y bloque "País de origen" en el lateral. Fuentes: MITRE (descripción), Malpedia (país y patrocinador), RF ("<país> Nation State Sponsored"), OpenCTI (`originates-from`, que ya no se cuenta como país atacado).
- [x] **Lista del historial** (`aba56c3`). Marca de tiempo, artefacto (icono, indicador, tipo) y usuario con icono; puntuaciones a la derecha. En móvil la hora va en su propia línea; las IPs ya no se recortan.

**Fuentes y backend**
- [x] **ransomware.live por alias.** Si ningún grupo tiene el nombre buscado, prueba los alias de MITRE ATT&CK del actor (ya en memoria, sin llamadas extra): "GOLD SAHARA" → `akira`. La tarjeta dice con qué alias se encontró y la identidad no cuenta como coincidencia exacta. Los alias que solo da Malpedia (p. ej. "Storm-1567") no se prueban, porque harían falta llamadas externas.
- [x] **Caché de `/actor/resolve`.** Las búsquedas en Malpedia y Recorded Future se guardan 15 min por término (hasta 500), con la API key de RF en la clave; los fallos no se guardan. Repetir o reformular una búsqueda ya no gasta cuota.
- [x] **Caché persistente** (`d655752`, `2c0e291`). `CachedFeed(persist=…)` guarda la última descarga buena en `backend/data/feeds/` (gzip): ransomware.live (víctimas y grupos) y Tor Exit Nodes (dan.me.uk, que responde 403 al pasar el límite: `rate_limit_status`). Al reiniciar se parte de la copia; si caducó y la descarga falla, se sirve la antigua.
- [x] **"LockBit 3.0"** casa con `lockbit3` (`0da5beb`).

**Interfaz**
- [x] **Admin en móvil**: cada fuente apilada (nombre, Risk, Knowledge con su etiqueta, ajuste por tipo); desde `sm`, la tabla de siempre.
- [x] **Revisión visual** con Playwright en escritorio, tablet y móvil, modo claro y oscuro (`0da5beb`, `d655752`).
- [x] **Cabecera y menú**: se reparte en varias líneas; iconos entre `md` y `xl`; desplegable en móvil; pestañas con scroll.
- [x] **`<button>` dentro de `<button>`**: las 20 cabeceras de tarjeta son `div role="button"` con teclado (`lib/a11y.ts`).
- [x] **Contraste en modo claro** de píldoras, insignias y actividad.
- [x] **Ficha del actor**: cifras en filas equilibradas, chips largos recortados, plural "1 fuente", modal "Cómo se calcula" solo con Knowledge.
- [x] **`docs/screenshot.png`** con el informe de actor.

**Calidad**
- [x] **ESLint en verde en todo el proyecto** (antes 54 errores). `verdictEngine.ts`: cada fuente se lee con una interfaz mínima de los campos que usa (sin cambiar la lógica: paridad 0 diferencias, también con el historial real) y sin bloques `eslint-disable`; `summaryRegistry.ts`: helpers `at()` / `val()` y test de los extractores; el contexto de motores y `useEngines()` pasan a `hooks/useEngines.ts`; `buttonVariants` deja de exportarse.
- [x] **Tests**: frontend `npm test` (54, con los extractores del resumen, y 58 al cerrar la tanda; antes 47: perfil, actividad, `relevantPulses`, países, empresas sin puntuación, ransomware.live por alias); backend `actor_resolve_check.py` (13, con la caché), `feeds_persist_check.py` (10), `company_unscored_check.py` (3) y `ransomwarelive_actor_check.py` (5); paridad del veredicto sin diferencias.
- [x] **`archivedAt`** memorizado en `HistoryDetailPage`.
