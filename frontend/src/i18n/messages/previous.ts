// The latest lookup of the same indicator, offered before running another one.
const en = {
  'previous.byYou': 'You looked this up {ago}',
  'previous.by': '{username} looked this up {ago}',
  'previous.byUnknown': 'This was looked up {ago}',
  'previous.responded': '{responded} of {queried} sources responded',
  'previous.help': 'You can open that result as it was saved, or query the sources again.',
  'previous.helpTokens': 'You can open that result as it was saved, for free, or query the sources again, which costs a token.',
  'previous.open': 'Open that result',
  'previous.live': 'Run a live lookup',

  'bulk.skip': 'Don’t repeat what was looked up in the last',
  'bulk.skipFound_one': '{n} artifact in this batch',
  'bulk.skipFound_other': '{n} artifacts in this batch',
  'bulk.skipHelp': 'Their saved result is shown instead: no sources queried, no tokens used.',
  'bulk.skipError': 'Could not check the History, so nothing was run. Try again, or untick the option.',
  'bulk.showSaved': 'Show the saved results',
  'bulk.fromHistory_one': '{n} from History',
  'bulk.fromHistory_other': '{n} from History',
  'bulk.saved': 'Saved result, {ago}',
}
const es: Record<keyof typeof en, string> = {
  'previous.byYou': 'Ya consultaste esto {ago}',
  'previous.by': '{username} consultó esto {ago}',
  'previous.byUnknown': 'Esto se consultó {ago}',
  'previous.responded': 'Respondieron {responded} de {queried} fuentes',
  'previous.help': 'Puedes abrir ese resultado tal como se guardó o volver a consultar las fuentes.',
  'previous.helpTokens': 'Puedes abrir gratis ese resultado tal como se guardó o volver a consultar las fuentes, lo que gasta un token.',
  'previous.open': 'Abrir ese resultado',
  'previous.live': 'Consultar en vivo',

  'bulk.skip': 'No repetir lo consultado en las últimas',
  'bulk.skipFound_one': '{n} artefacto de este lote',
  'bulk.skipFound_other': '{n} artefactos de este lote',
  'bulk.skipHelp': 'Se muestra su resultado guardado: sin consultar fuentes ni gastar tokens.',
  'bulk.skipError': 'No se pudo comprobar el Historial, así que no se ha lanzado nada. Inténtalo de nuevo o desmarca la opción.',
  'bulk.showSaved': 'Ver los resultados guardados',
  'bulk.fromHistory_one': '{n} del Historial',
  'bulk.fromHistory_other': '{n} del Historial',
  'bulk.saved': 'Resultado guardado, {ago}',
}
export default { en, es }
