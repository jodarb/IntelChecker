// Every area file exports { en, es } with `es` typed against `en`, so a missing or
// misspelled Spanish key is a compile error. Add new areas to both spreads below.
import common from './common'
import layout from './layout'
import home from './home'
import results from './results'
import summary from './summary'
import verdict from './verdict'
import history from './history'
import admin from './admin'
import cards from './cards'
import auth from './auth'
import connectors from './connectors'
import connectorHelp from './connectorHelp'
import company from './company'
import actor from './actor'
import activity from './activity'
import actorReport from './actorReport'
import companyReport from './companyReport'
import logs from './logs'
import bulk from './bulk'
import mispEvent from './mispEvent'
import quota from './quota'
import previous from './previous'
import check from './check'

export const messages = {
  en: {
    ...common.en, ...layout.en, ...home.en, ...results.en, ...summary.en,
    ...verdict.en, ...history.en, ...admin.en, ...cards.en, ...auth.en, ...connectors.en, ...connectorHelp.en, ...company.en, ...actor.en, ...activity.en, ...actorReport.en, ...companyReport.en, ...logs.en, ...bulk.en, ...mispEvent.en, ...quota.en, ...previous.en, ...check.en
  },
  es: {
    ...common.es, ...layout.es, ...home.es, ...results.es, ...summary.es,
    ...verdict.es, ...history.es, ...admin.es, ...cards.es, ...auth.es, ...connectors.es, ...connectorHelp.es, ...company.es, ...actor.es, ...activity.es, ...actorReport.es, ...companyReport.es, ...logs.es, ...bulk.es, ...mispEvent.es, ...quota.es, ...previous.es, ...check.es
  },
}
