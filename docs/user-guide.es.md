# Guía de usuario — cómo leer una consulta

*English: [user-guide.md](user-guide.md)*

Cómo convierte IntelChecker las respuestas de cada fuente CTI en un veredicto, y cómo leer la página de resultados. El mismo contenido está en la aplicación (cabecera → **Docs**, en inglés y en español) junto con los pesos en vivo de este despliegue. Cada ajuste de Admin se explica en [admin.es.md](admin.es.md).

---

## 1. Hacer una consulta

Inicia sesión con la cuenta que te ha dado tu admin (la primera vez se te pedirá que elijas tu propia contraseña). Lanzar consultas requiere el rol **Analista** o **Admin**; los **Lectores** solo pueden consultar el Historial. Los roles se describen en [admin.es.md § 0](admin.es.md#0-usuarios-y-roles).

Tres pestañas bajo la cabecera cambian entre las herramientas de búsqueda: **Artefactos** (indicadores), **Actores** (actores de amenaza) y **Empresas**. Todas las fuentes que admiten el tipo se consultan **en paralelo**, y cada tarjeta aparece en cuanto responde su fuente.

**Tokens de consulta.** Cada consulta de un analista gasta un token, y una consulta masiva uno por artefacto; las consultas por API salen de la misma cuenta. La cabecera muestra cuántos te quedan y **Mi cuenta**, cuándo se renuevan. Abrir un resultado guardado, desde el **Historial** o desde el [aviso de consulta reciente](#consultas-recientes), es gratis. Cada evento que compartas en una MISP puede darte tokens. Los admins no tienen límite. Detalles: [admin.es.md](admin.es.md#tokens-de-consulta).

### Artefactos

Escribe un indicador en la página de inicio, elige su tipo (IP, Dominio, URL, Hash de fichero, ASN, Vulnerabilidad (CVE)) y pulsa **Analizar**.

- La lista de fuentes bajo el buscador muestra solo las fuentes configuradas (los admins ven además cuántas faltan, con un enlace a **Conectores**). Su interruptor apaga una fuente en ese navegador; las fuentes desactivadas no se consultan y no cuentan en ninguna puntuación.
- Cada fuente muestra su peso **R** (risk) y **K** (knowledge). Las fuentes se ordenan por peso Risk y luego por peso Knowledge.
- Las fuentes sin API key quedan fuera de la consulta y **no aparecen en la página de resultados** (el Resumen dice cuántas son).
- **Orden de las tarjetas en la página de resultados** (y en las entradas del Historial): primero las fuentes con resultado, de mayor a menor subpuntuación de riesgo — limpio (0) antes que solo contexto — y, a igualdad, la de mayor aportación al Knowledge (peso Knowledge × profundidad). Después las que siguen cargando y, al final, las que no tienen resultado: sin registro, con error y las que has apagado. Las tarjetas suben a medida que llegan sus respuestas.
- Las consultas son siempre en vivo: no se cachea nada. Si el indicador se consultó hace poco, primero se te [ofrece ese resultado](#consultas-recientes).
- **Bulk** (junto a **Analizar**) analiza muchos artefactos a la vez. Pégalos uno por línea, o adjunta / arrastra un fichero `.txt`. El tipo de cada línea se detecta automáticamente (IP, dominio, URL, hash, ASN o CVE). Se aceptan valores desactivados como `hxxp://` o `example[.]com`. Se omiten las líneas no reconocidas, los duplicados y las que empiezan por `#`. Se analizan hasta 200 artefactos por lote, de tres en tres, con las fuentes activas en la página de inicio. La tabla muestra el Risk, el Knowledge y el cuadrante de cada artefacto según termina, enlaza cada uno a su entrada del Historial y se exporta a CSV. Cada artefacto gasta la cuota de todas las fuentes de su tipo.
- **No repetir lo consultado en las últimas…** (Bulk, desactivado por defecto; de 1 h a 168 h) muestra el resultado guardado de esos artefactos en vez de volver a lanzarlos: no consultan ninguna fuente ni gastan tokens. La lista indica cuándo se consultó cada artefacto por última vez, esté o no marcada la opción. En los resultados aparecen como *Resultado guardado*, con su antigüedad y quién los lanzó, y el CSV lleva su fecha en `saved_at`.
- **Check** busca un artefacto en tus propias herramientas de seguridad (CrowdStrike, Defender, Trend Vision One, Akamai, Imperva, Google SecOps, Google SecOps SOAR): ver [Comprobar en nuestra infraestructura](#comprobar-en-nuestra-infraestructura-check).
- **Share** (última pestaña) sube artefactos a una MISP: ver [Compartir artefactos](#compartir-artefactos-misp).

### Actores de amenaza

La pestaña **Actores** busca actores de amenaza por nombre o alias (p. ej. `APT28`) solo con las fuentes de actores, y abre la misma página de resultados con un informe de actor (ver [§ 3](#resumen)).

- Al pulsar **Buscar actor** se listan primero los actores que coinciden — aunque esté mal escrito: `Gentleman` encuentra *The Gentlemen* — con sus alias, sus fuentes y si es un grupo de ransomware. El elegido se consulta por el nombre que conocen más fuentes.
- Las personas y los usuarios de foros que solo conoce Recorded Future se listan aparte. *Buscar tal cual* se salta la lista.
- Las respuestas de Malpedia y Recorded Future se reutilizan durante 15 minutos, así que repetir o reformular una búsqueda no vuelve a gastar su cuota.

### Empresas

La pestaña **Empresas** (`/companies`) tiene sus propias fuentes y un **informe de empresa** en lugar de los resultados de artefactos. Las empresas **no se puntúan**: una consulta de empresa solo recopila información, sin Risk, sin Knowledge y sin cuadrante.

Un nombre de empresa es ambiguo («Iberia» es una aerolínea, una suite para piano y una península), así que al pulsar **Buscar empresa** se listan primero las organizaciones de **Wikidata** que coinciden, con su país, dominio e id de Wikidata. Al elegir una se busca como `Nombre (dominio, Q-id[, LEI])`, de modo que todas las fuentes — y el historial — se refieren a esa entidad exacta. *Buscar tal cual* usa solo lo que has escrito. También puedes escribir ese formato tú mismo, p. ej. `Iberia (iberia.com)`, o solo un dominio. Hudson Rock y Have I Been Pwned buscan por dominio: sin él lo indican y quedan fuera del Knowledge.

El informe muestra el perfil (sector, sede, países, entidad legal, matriz, empleados, web), cuatro recuadros de exposición (dark web · ransomware, infostealers, brechas de datos, incidentes en las noticias), los **actores más probables**, una **cronología de incidentes** y, al final, las tarjetas por fuente.

**Actores más probables** (la fuente *Threat landscape*) lista quién ha atacado a empresas como esta, en dos columnas:

- **Grupos de ransomware** — víctimas que cada grupo ha publicado en leak sites en los últimos 12 meses: del sector *y* el país de la empresa, 3 puntos cada una (hasta 10); del sector en cualquier país y del país en cualquier sector, 1 punto por cada 10 víctimas (hasta 10 cada uno); del sector en los demás países donde la empresa tiene entidades, 1 punto por víctima (hasta 10). Se reduce a la mitad si la última publicación del grupo tiene más de 90 días.
- **APT y actores estatales** — catálogos que dicen que el actor ataca al sector o al país: los threat actors de la galaxia de MISP (con las víctimas sospechadas del CFR, los datos que muestra Malpedia), las descripciones de grupos de MITRE ATT&CK y las relaciones *targets* de cada instancia de OpenCTI. 3 puntos por cada fuente que da sector y país, 2 por el sector y otro país donde la empresa tiene entidades, 1 por cada fuente que da solo el sector o solo el país. Estos catálogos no tienen fechas, así que dicen quién *ha* atacado, no quién está activo.
- Cada actor muestra un nivel (alto / medio / bajo), sus puntos y cada motivo con su fuente. Los grupos que ya publicaron a la empresa (ransomware.live) y los actores que Recorded Future relaciona con ella van primero, como alto. Es una clasificación, no una probabilidad.
- **El perfil de la empresa** decide la clasificación. El sector sale primero del registro oficial del país de la sede (el NAF francés, los códigos SIC de Reino Unido), después de SEC EDGAR (SIC de EE. UU.), OpenCTI y Wikidata; el país, de Wikidata, GLEIF, SEC EDGAR y OpenCTI; y los demás países donde la empresa tiene entidades (*También en*, hasta 8), de sus filiales en Wikidata, GLEIF y el informe anual de la SEC. Todo se traduce a los doce sectores de ransomware.live, cada uno con la fuente de la que sale. **Cambiar** permite al analista elegir otros (ese resultado se muestra, pero no se guarda con la consulta).

La **cronología de incidentes** tiene una fila por evento — publicación en un leak site, infecciones por infostealer de empleados y de clientes, brecha, titular de noticias —, de más reciente a más antiguo; al pulsar una fila se abre todo lo que su fuente devolvió sobre él (ransomware: víctima, grupo, sector, país, fechas de ataque y de publicación, datos robados, la descripción del post y su página .onion como texto para copiar; Hudson Rock: recuentos, familias de stealer, dominios de terceros; HIBP: cuentas, datos expuestos, verificada / sensible, descripción; GDELT: medio, idioma, país), con *Ver en <fuente>* y, para un grupo, su informe de actor. Filtros por tipo, *Ver todo* a partir de 20 filas y exportación a CSV / JSON de lo que se muestra. Las entradas del Historial de empresas se abren en el mismo informe.

## 2. Las dos puntuaciones

Cada consulta produce **dos puntuaciones independientes** y un cuadrante que combina ambas.

### Resultados por fuente

Antes de puntuar, la respuesta de cada fuente se clasifica:

| Resultado | Significado | Knowledge | Risk |
|---|---|:-:|:-:|
| **Señal de riesgo** | Devolvió una señal de maliciosidad | ✓ | ✓ |
| **Evaluado limpio** | Lo evaluó explícitamente como benigno (escaneo de fichero en VT 0/70, GreyNoise RIOT, lista blanca de AbuseIPDB) | ✓ | ✓ |
| **Solo contexto** | Tiene datos pero ningún veredicto (puertos de Shodan, geolocalización de IPinfo) | ✓ | — |
| **Sin registro** | Respondió pero no lo conoce («no encontrado») | suma 0 | — |
| **Sin respuesta** | La consulta falló o aún está cargando | suma 0 | — |

**«No encontrado» nunca es «limpio».** Una fuente que nunca ha visto un indicador no ha respondido por él.

### Knowledge Score (0–10) — cuánto se sabe

Mide cuánta de la cobertura configurada tiene información sobre el indicador, sea buena o mala. Cada fuente valora la **profundidad de su registro**: `Ninguna` (0), `Básica` (0,5 — un perfil genérico, un único reporte) o `Rica` (1 — varios reportes, muestras, veredictos…).

```
cobertura = Σ(peso_knowledge × profundidad) / Σ(peso_knowledge de todas las fuentes contadas para el tipo)
knowledge = round(10 × min(1, cobertura ÷ knowledge_full_at))      # knowledge_full_at = 70 % por defecto
```

- **Solo crece** a medida que responden las fuentes; una fuente sin registro no suma nada.
- **Satura**: en cuanto el `knowledge_full_at` % del peso contado tiene registro, el Knowledge ya es 10 — un indicador no necesita que lo conozcan *todas* las fuentes.
- Una fuente que falla por un motivo **temporal** (límite de peticiones, tiempo agotado, red, servicio no disponible) queda fuera del total. Un fallo persistente (clave no válida, acceso denegado) o una fuente que aún está cargando cuenta con profundidad 0.
- Las fuentes que responden a casi todo (IPinfo, RIPEstat) o que solo dicen sí/no (lista de salida Tor, Safe Browsing) tienen pesos Knowledge bajos, para que no inflen la puntuación.

### Risk Score (0–10) — cuánto riesgo, según las fuentes con veredicto

```
risk = round(Σ(peso_risk × subpuntuación) / Σ(peso_risk))
```

Solo participan las fuentes con un veredicto real (*Señal de riesgo* o *Evaluado limpio*). Si ninguna lo emitió, Risk muestra **Sin datos**, nunca un `0` limpio. Una fuente con mucho peso arrastra la media hacia su propia subpuntuación en ambos sentidos.

### Cuadrante

| | Risk < umbral | Risk ≥ umbral |
|---|---|---|
| **Knowledge ≥ umbral** | Conocido · Benigno / Conocido · Señales débiles / Conocido · Sin veredicto de riesgo | Malicioso · Confirmado |
| **Knowledge < umbral** | Desconocido | Señal aislada · Verificar |

En la casilla «conocido, riesgo bajo» la etiqueta depende de *por qué* el riesgo es bajo:

- **Conocido · Benigno** — al menos una fuente lo evaluó explícitamente como limpio, y ninguna fuente sola llegó al umbral de riesgo.
- **Conocido · Señales débiles** — la media es baja pero está formada por señales de riesgo (o una señal fuerte quedó diluida). No es una confirmación de que sea benigno.
- **Conocido · Sin veredicto de riesgo** — las fuentes tienen contexto, pero ninguna emitió veredicto.

Las **vulnerabilidades (CVE)** usan los mismos cuadrantes con etiquetas sobre *riesgo de explotación*: *Riesgo de explotación alto*, *Riesgo alto · Pocos datos*, *Conocido · Riesgo bajo*, *Conocido · Riesgo moderado* (p. ej. un CVE grave con explotación improbable), *Conocido · Sin puntuar* y *CVE desconocido*. El Risk combina el CVSS de NVD, la probabilidad EPSS, CISA KEV y VulnCheck KEV (explotación conocida) y OTX (visto explotado, exploits públicos).

Las **empresas** no tienen puntuaciones: su consulta solo recopila información (el perfil, los recuadros de exposición y la cronología de incidentes del informe de empresa), así que no tienen Risk, ni Knowledge, ni cuadrante — ni en pantalla, ni en el Historial, ni en la API.

Los **actores de amenaza** no tienen Risk ni cuadrante (ninguna fuente emite veredicto de riesgo sobre un actor): su informe muestra la **Actividad** junto al Knowledge — *Activo* (visto en los últimos 90 días), *Activo recientemente* (último año), *Inactivo* (más antiguo) o *Sin datos de actividad* —, con la última operación (víctimas publicadas en su leak site según ransomware.live, last seen de OpenCTI), el último informe (pulses de OTX, informes de OpenCTI, cambios en el Threat Map de Recorded Future) y los recuentos de los últimos 90 días. Las ediciones de perfil (MITRE ATT&CK, Malpedia) no cuentan. En el Historial se mide desde el día de la consulta, y la lista del Historial solo muestra su Knowledge. La actividad no forma parte del veredicto.

Umbrales por defecto: knowledge ≥ 4, risk ≥ 5 (ambos editables en Admin). Las reglas de subpuntuación y profundidad de cada fuente están en [admin.es.md § 6](admin.es.md#6-referencia-valores-por-defecto-y-reglas-por-fuente).

## 3. La página de resultados

### Resumen

- **Panel de puntuaciones** (derecha) — una tarjeta con el borde y el brillo del color del cuadrante, con la **etiqueta del cuadrante**, el indicador de **Risk** (semicírculo, degradado verde → rojo, con una marca en el umbral de «riesgo alto»), la barra de **Knowledge** (su marca vertical, con su etiqueta debajo, es el umbral de «conocido»), cuántas fuentes han respondido y los botones **Ver matriz** / **¿Cómo se calcula?**.
- **Marcado por** — dice «**N** fuentes lo marcan como malicioso · M han respondido · K sin configurar»: N fuentes devolvieron una señal de riesgo (cada una con su subpuntuación), M respondieron y K admiten el tipo pero no tienen API key (solo aparece si K > 0). Debajo se listan las fuentes que dieron un veredicto limpio. Las fuentes con peso Risk 0 aparecen con borde discontinuo (lo marcaron pero no cuentan en el Risk).
- **Familias de malware** — solo de campos estructurados (ThreatFox, MalwareBazaar, OTX, galaxias de MISP, malware relacionado de OpenCTI, VirusTotal, Hybrid Analysis, ANY.RUN, Triage, TweetFeed, Malpedia, SSLBL, Feodo Tracker), con los alias fusionados (Qbot / QakBot / Pinkslipbot) mediante una tabla integrada más los alias de software de MITRE ATT&CK. Las familias que solo vienen de pulses masivos de OTX (resúmenes semanales, feeds con ≥ 100 indicadores) se descartan. Pulsa una familia para ver exactamente de dónde sale: fuente, campo, valor en bruto y pulse / evento de MISP.
- **Relación con actores de amenaza** — una fila por actor con todas las fuentes que relacionan el indicador con él (adversarios de pulses de OTX, galaxias de actor de MISP, actores relacionados de OpenCTI, actores y malware que Recorded Future relaciona con el indicador (solo si su riesgo RF es ≥ 25: por debajo, las relaciones describen qué usa esa infraestructura), el perfil de actor de Malpedia y nombres de actores encontrados en las etiquetas de cualquier fuente, comparados con MITRE ATT&CK). Las reglas «Linked to APT» de Recorded Future aparecen como relación sin nombre. Si las fuentes respondieron y ninguna lo relaciona con un actor, el bloque lo indica. Las campañas (TweetFeed) se listan debajo.
- **Ventana de actividad** — la primera fecha en que se vio y la última, entre todas las fuentes.
- **GeoIP · ASN · ISP · Tor · Anonimizador / hosting · Puertos** — contexto de red, con cuántas fuentes coinciden en cada valor. *Anonimizador / hosting* indica si la IP es una VPN (y cuál), un proxy (incluidas redes de proxies residenciales), Tor o un servidor de hosting, según ipapi.is y Spur: es contexto, no un indicio de malicia.
- **Perfil y exposición de empresa** — en consultas de empresa: publicaciones en leak sites de ransomware (número · grupos · última), infostealers (empleados / usuarios infectados), brechas públicas, titulares de incidentes, sector, país de la sede, países con filiales, entidad legal (LEI) y empleados. Los grupos de ransomware que la publicaron aparecen como relación con actores, y las familias de infostealer como familias de malware.
- **Informe de actor de amenaza** — los actores tienen su propio **Resumen**, con las tarjetas por fuente debajo, como en los artefactos. De arriba abajo:
  - A la derecha, un cuadro solo con la **Actividad** (activo / activo recientemente / inactivo, hace cuántos días y la fecha de la última operación o informe, con su fuente) y, debajo, el nivel de **Knowledge**.
  - A la izquierda, el **nombre**; los **alias** como etiquetas (hasta 10: todos los demás nombres que dan las fuentes, primero los alias reales y después variantes del nombre; *Ver N*, siendo N todos los nombres, abre una tabla con todos ellos y las fuentes que da cada uno); y la **descripción** de la fuente con más peso Knowledge (Admin; a igualdad, MITRE ATT&CK, Malpedia, OpenCTI, ransomware.live), con su fuente encima, recortada a tres líneas con *Leer más*, y un botón *Otras descripciones* para las de las demás fuentes (el mismo texto en dos fuentes — OpenCTI suele copiar el de MITRE — cuenta una vez, con ambas).
  - Después, filas **campo: valor**, cada valor con el nombre completo de las fuentes que lo dan: **Tipo** (lo que dice cada fuente agrupado en tipos comunes: ransomware y RaaS de ransomware.live, categorías de Recorded Future, *threat actor types* de OpenCTI, el patrocinador estatal de Malpedia y el tipo de incidente del CFR → ransomware, RaaS, patrocinado por un Estado, espionaje, cibercrimen, hacktivista, sabotaje, insider, persona / usuario de foros; cualquier otra cosa, tal como la escribe la fuente), **Código MITRE ATT&CK** (enlazado), **País** de origen, **Sites** (cuando una fuente asocia sitios al actor — hoy, los leak sites, chats de negociación y servidores de ficheros de ransomware.live —: cada dirección una vez, en línea / caída, su tipo y las fuentes que la reportan; como texto para copiar, nunca se abren), **Activo desde** (la fecha en que cada fuente lo vio por primera vez: la primera víctima en ransomware.live, el *first seen* de OpenCTI), **Linaje** (el grupo del que procede — ransomware.live: Akira → Conti, BlackSuit → Royal —, a un clic de su propio informe), **Víctimas publicadas** (grupos de ransomware; *Ver víctimas* abre una tabla con todas las víctimas que lista ransomware.live — fecha, víctima, dominio (a un clic de su consulta), sector, país —, exportable; las entradas guardadas antes solo muestran las 15 últimas) e **Identificado por**; debajo, los **sectores y países más atacados**.
  - Cinco botones grandes que abren la lista completa en una tabla filtrable y exportable a CSV o JSON (se exportan las filas que se muestran): **TTPs (N)**; **Arsenal (N)**, que distingue *atribuido* (una fuente dice que lo usa, lleva su nombre o varias fuentes coinciden) de *mencionado junto a él* (una sola fuente lo nombra junto al actor); **CVE (N)** (Recorded Future, OpenCTI, Picus y MITRE ATT&CK, que las nombra en los procedimientos y campañas del grupo — su frase se muestra como *Evidencia*; cruzadas con el catálogo CISA KEV de hoy — también en las entradas del Historial —: primero las que están en él, con la fecha en que CISA las añadió y una marca *Ransomware* si CISA conoce campañas de ransomware que las usan; después las que tienen código de exploit público, según los índices de hoy de Exploit-DB y Metasploit — *Metasploit* en rojo si un módulo de exploit la arma (su mejor rango en el tooltip), *MSF auxiliar* si solo hay escáneres o comprobaciones, *Exploit-DB N* con el número de exploits —; el botón cuenta ambas; el CVE abre NVD y *Consultar* lo lanza con las fuentes de CVE); **IOCs (N)** (IPs, dominios, URLs y hashes que Recorded Future y OpenCTI asocian al actor, primero los de más riesgo, con quién da ese riesgo; *Consultar* lanza cada uno); e **Informes y campañas (N)** (informes, campañas e incidentes de OpenCTI y los pulses de OTX que nombran al actor, con fecha, tipo, fuente y enlace al original).
  - El **País** funciona como el país de una IP: el valor de cada fuente se normaliza a un único código ISO («RU», «Russian Federation», «Russia-based» → RU Rusia) y cada país aparece una vez con las fuentes que lo dan — MITRE ATT&CK (su descripción: «China-based», «attributed to Russia's…»), Malpedia (país, patrocinador estatal), Recorded Future («China Nation State Sponsored») y OpenCTI (*originates-from*) —; primero el que dan más fuentes, con un aviso si no coinciden. No son los *países más atacados*, que son los de sus víctimas.
  - Antes de construirlo, el informe comprueba **qué actor ha identificado cada fuente** y las agrupa por nombres compartidos: un actor confirmado (un catálogo curado coincide exactamente, o dos fuentes coinciden) tiene el Resumen tal cual; una sola fuente o la coincidencia más parecida, un usuario de foros de Recorded Future («una persona o alias, no un grupo») o fuentes que han encontrado actores distintos (con un enlace para buscar cada uno de los otros) llevan una línea de aviso arriba; y si ninguna fuente identifica un actor no hay Resumen, solo sugerencias *¿Buscabas…?* y las menciones en texto libre de OTX, sin verificar.
  - Las tarjetas por fuente no muestran la subpuntuación ni el peso R de un actor (no hay Risk), solo K. Las entradas del Historial se abren en el mismo informe.
- **CVSS · Explotada (KEV) · EPSS** — en consultas de CVE: la puntuación y severidad CVSS, si es una vulnerabilidad explotada conocida (lo indican CISA KEV, VulnCheck KEV y NVD) y la probabilidad EPSS con su percentil. La fecha de publicación en NVD es la *primera vez visto* del CVE. **Código de exploit público** muestra, por fuente, los exploits de Exploit-DB (con cuántos verificó OffSec), los módulos de Metasploit (módulos de exploit y su mejor rango, o solo auxiliares) y los repositorios de GitHub que dicen tener una prueba de concepto (PoC-in-GitHub, sin verificar).

### Vista de matriz y desglose

- **Ver matriz** representa Knowledge (X) × Risk (Y) y reproduce el veredicto fuente a fuente desde (0, 0), por peso Risk y después por peso Knowledge. Pasa el ratón por un paso para resaltarlo.
- **¿Cómo se calcula?** muestra la contribución de cada fuente (peso, profundidad, subpuntuación) y las fórmulas con los números de la consulta.

### Tarjetas por fuente

Cada tarjeta enlaza al indicador en la herramienta original y tiene un botón `RAW` con el JSON exacto que devolvió. Su distintivo separa estas situaciones:

| Distintivo | Significado |
|---|---|
| Píldora sólida (verde → rojo) | Un veredicto de riesgo real de 0 a 10. El `0` es un «evaluado y limpio» explícito. |
| `Sin resultados` (suave, amarillo) | La fuente no tiene registro del indicador. |
| `Sin puntuación` (suave, amarillo) | Datos reales, pero nada que puntuar (host de Shodan, geolocalización de IPinfo). |
| `Error` (suave, rojo) | La consulta falló; la tarjeta dice por qué (clave no válida, límite de peticiones, tiempo agotado…). |
| Apagada (gris, icono de apagado) | Desactivada en la página de inicio: no se consulta ni cuenta en ninguna puntuación. Aparece al final de la lista. (Las fuentes sin API key no se muestran.) |

## 4. Historial y frecuencia de búsqueda

Cada consulta completada se guarda en `backend/data/history.db` con el usuario que la lanzó (las hechas a través de la [API](api.md) llevan la marca **API**) y una **instantánea congelada**: ambas puntuaciones, el cuadrante, la contribución de cada fuente y su respuesta en bruto. **Historial** (cabecera) las lista, con filtro opcional por indicador; al abrir una se ve el resultado tal como fue — los cambios posteriores en los pesos nunca reescriben el historial. Las entradas anteriores al modelo de dos puntuaciones solo tienen Risk Score. **Relanzar** (en cada fila y arriba en cada entrada; Analistas y Admins) lanza en vivo la consulta del mismo indicador: los artefactos con el mismo tipo, los actores con el nombre guardado y las empresas con su `Nombre (dominio, Q-id, LEI)`, sin tener que volver a elegir.

<a id="consultas-recientes"></a>**Consultas recientes.** Si tú o cualquier otro usuario consultasteis el mismo indicador en los últimos 30 días (un admin puede [cambiarlo](admin.es.md#consultas-recientes)), la página de resultados (artefactos, actores y empresas) pregunta antes de consultar las fuentes. Muestra quién lanzó esa consulta, hace cuánto, su veredicto y cuántas fuentes respondieron. **Abrir ese resultado** muestra gratis la entrada del Historial; **Consultar en vivo** vuelve a consultar las fuentes, y es el botón destacado cuando ese resultado tiene más de 24 horas. Al recargar una página de resultados, o volver a ella, también pregunta, así que ya no se gasta un token sin querer. **Relanzar**, en el Historial, no pregunta. Nunca se ofrecen, ni los reutiliza **Bulk**, las consultas a las que respondieron menos de la mitad de las fuentes conectadas ahora.

La tarjeta de **Frecuencia de búsqueda** cuenta cuántas *otras* veces se consultó el mismo indicador (la consulta actual nunca se cuenta a sí misma). Su color es el de la ventana más grave; cualquier coincidencia en las últimas 72 h es al menos amarilla:

| Nivel | 24 h | 72 h | 30 d |
|---|:-:|:-:|:-:|
| ⬜ Gris — sin otra actividad | 0 | 0 | 0 |
| 🟩 Verde — solo actividad antigua | — | — | 1–3 |
| 🟨 Amarillo | 1–2 | 1–4 | 4–8 |
| 🟧 Naranja | 3–4 | 5–7 | 9–15 |
| 🟥 Rojo | 5+ | 8+ | 16+ |

Pulsa la tarjeta para abrir el Historial filtrado por ese indicador.

### Compartir artefactos (MISP)

La pestaña **Share**, junto a Artefactos, Actores y Empresas, crea un evento en una MISP con los artefactos que elijas. Pueden usarla los admins y los analistas a los que un admin permita compartir, cuando un admin haya añadido el destino en [Conectores](admin.es.md#conectores-api-keys-misp-y-opencti) (sección **Share**). Los artefactos pueden venir de:

- **Artefactos del historial**, en la pestaña: márcalos en la lista. Muestra las últimas consultas, y la búsqueda recorre todo el Historial.
- **Añadir artefactos a mano**, en la pestaña: uno por línea, con detección del tipo.
- **Subir a MISP** en la página de resultados (cuando han respondido todas las fuentes), en una entrada del Historial, en varias filas marcadas del Historial o en un lote de **Bulk** terminado. Abre la pestaña Share con ellos. Estos botones solo aparecen si hay un destino.

Pon nombre al evento, indica su fecha, nivel de amenaza y estado del análisis, y elige sus etiquetas entre las opcionales que un admin haya configurado para el destino. Las que aparecen en un grupo con nombre (p. ej. *TLP · elige una*) solo admiten una: elegir otra la sustituye; si el grupo dice *obligatorio*, el evento no se puede subir hasta elegir una. Las etiquetas fijas del destino, con un candado, se añaden siempre. La distribución también la define el admin y se muestra bajo el destino. Después revisa cada artefacto: tipo MISP, categoría, marca **IDS** (`to_ids`) y comentario. Hasta 500 artefactos por evento; los actores de amenaza y las empresas no se pueden subir.

- **IDS** solo viene marcado en las consultas cuyo Risk llegó al umbral. Los artefactos escritos a mano empiezan sin marcar, y los ASN y CVE nunca la llevan. Si el admin la ha hecho obligatoria en el destino, los demás artefactos van todos marcados y la casilla no se puede cambiar. Otras herramientas pueden alertar o bloquear con los valores marcados.
- El **comentario** solo lleva la fecha, las dos puntuaciones y el cuadrante, nunca datos de las fuentes.
- Un **aviso** indica los artefactos que ya se subieron a esa MISP desde IntelChecker, con el evento en el que están, su fecha y quién lo creó. Aun así puedes subirlos. Solo cuenta los eventos creados desde IntelChecker, según su propio registro.
- **Debajo de cada artefacto** salen los números de todos los eventos de esa MISP en los que está, los haya creado quien los haya creado. Para buscarlos, los valores se envían al destino en cuanto los añades.
- El evento siempre se crea **sin publicar**. Después aparece un botón **Publicar** solo si un admin lo ha permitido; publicar puede sincronizar el evento con otras organizaciones.
- Tras un timeout, **Reintentar** busca primero el evento, así que nunca se crea dos veces. Los artefactos o etiquetas que MISP rechace se indican con el resultado.

La página de resultados y la entrada del Historial enlazan los eventos a los que se subió un artefacto. Tus propias subidas no cuentan como evidencia: la tarjeta de MISP las menciona, pero ninguna puntuación las usa. También es así si el evento se sincroniza con otra de tus instancias.

### Comprobar en nuestra infraestructura (Check)

La pestaña **Check**, junto a Share, busca una IP, dominio, URL o hash en las herramientas de seguridad que han configurado los admin, agrupadas por cliente, red o infraestructura (*grupos*). Los analistas solo ven los grupos de los que un admin les ha hecho miembros; los admin los ven todos. Una comprobación no consulta ninguna fuente de inteligencia ni gasta tokens de búsqueda.

Escribe o pega el artefacto (se aceptan valores desactivados y el tipo se detecta; los ASN, CVE, actores y empresas no aplican), elige los grupos (salen todos listados y marcados por defecto: pulsa un nombre para desmarcarlo o volver a marcarlo, o usa **Marcar todos** / **Desmarcar todos**; también puedes buscar por nombre y marcar un tipo entero de una vez) y pulsa **Comprobar**. Se pregunta a cada herramienta por separado y su tarjeta aparece en cuanto responde. La línea sobre las tarjetas cuenta en cuántas herramientas se ha **visto**, está **bloqueado**, **permitido**, en lista o detección, sin rastro o ha fallado. Desde los resultados de una consulta, una entrada del Historial o su fila en el Historial, el botón **Comprobar en nuestra infraestructura** (o el icono de escaneo de la fila) abre esta pestaña con el artefacto y su tipo ya escritos, sin lanzarla: elige los grupos y pulsa **Comprobar**. El botón solo sale si alguna herramienta de tus grupos puede comprobar ese tipo de artefacto. Cada tarjeta muestra lo que ha encontrado esa herramienta:

| Sección | Qué significa | Herramientas |
|---|---|---|
| **Visto en la telemetría** | Equipos o incidentes en los que ha aparecido el artefacto, con cuántos eventos y cuándo | CrowdStrike (equipos que lo han ejecutado / contactado), Defender (Advanced Hunting, hasta 30 días), Trend Vision One (actividad de endpoint, hasta 30 días), Imperva (incidentes de Attack Analytics liderados por esa IP), Google SecOps (eventos de todas las fuentes de logs del SIEM, con los activos y las fuentes, hasta 90 días), Google SecOps SOAR (la entidad en cada entorno: en cuántos casos, sospechosa, activo interno) |
| **Listas, IOC y reglas** | IOC personalizados, indicadores, network lists, ACL y políticas que lo contienen, con su acción: *Bloqueado*, *Detección*, *Permitido* o solo *En lista* | CrowdStrike, Defender, Trend Vision One (objetos sospechosos: bloqueo o registro; excepciones: permitido), Akamai (network lists), Imperva (ACL de sitios, políticas de cuenta) |
| **Alertas** | Alertas sobre ese hash, o casos del SOAR en los que es una entidad implicada (abiertos / cerrados y por qué) | CrowdStrike, Google SecOps SOAR |
| **Sitios protegidos** | El dominio es uno de los sitios que sirve / protege la herramienta | Akamai (propiedades), Imperva (sitios) |

- La mayoría de herramientas buscan una URL en la telemetría por su host; Defender busca además la URL completa entre sus indicadores. Trend Vision One, Google SecOps y Google SecOps SOAR buscan la URL completa exacta.
- Conviene fijarse en **Permitido**: un permiso explícito significa que esa herramienta no lo va a parar.
- *No aplica* significa que la herramienta no puede comprobar ese tipo de artefacto (p. ej. un hash en Akamai o Imperva). *Incompleto* significa que ha fallado una de sus secciones, normalmente porque a sus credenciales les falta ese permiso: el mensaje dice cuál.
- Cómo busca cada herramienta, petición a petición: [check-tools.md](check-tools.md) (en inglés).
- Cada comprobación queda registrada con quién la hizo y qué respondió cada herramienta; **Comprobaciones recientes**, bajo el formulario, las vuelve a abrir. Los analistas solo ven los resultados de sus grupos.

## 5. Qué sale de tu red

Las consultas son **pasivas**: IntelChecker solo busca lo que cada fuente ya tiene. Nunca envía un fichero, una URL o una muestra para analizarla o escanearla: urlscan.io busca en su índice público, y ANY.RUN e Hybrid Analysis en sus informes existentes.

- El indicador sí se envía a cada fuente activa que admite su tipo, así que **el proveedor ve lo que has consultado**.
- Las fuentes que descargan una lista completa (nodos de salida Tor, OpenPhish, SSLBL, Feodo Tracker, CISA KEV, Exploit-DB, Metasploit, MITRE ATT&CK) la comprueban en el servidor: a ellas no se les envía el indicador. A Spamhaus se le pregunta por DNS, a través de tu resolver. BORME se busca en un índice local; después solo se piden los boletines en los que aparece la empresa.
- **Share** es la excepción: envía los artefactos que elijas, con sus comentarios, a la MISP de destino.
- **Check** envía el artefacto que compruebas a las API de las herramientas de los grupos elegidos (las nubes de CrowdStrike, Microsoft, Akamai e Imperva), con las credenciales que les haya puesto un admin.
- Apaga una fuente con su interruptor bajo el buscador (se recuerda en este navegador). Los admins deciden qué fuentes están configuradas en **Conectores**; la credencial y las limitaciones de cada una están en [connectors.md](connectors.md).
- En investigaciones sensibles, deja activas solo tus instancias MISP / OpenCTI y las fuentes de confianza.
