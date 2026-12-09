// CSV / JSON downloads for the report tables (actor lists, company timeline).

export function download(name: string, type: string, body: string) {
  const url = URL.createObjectURL(new Blob([body], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

export const csvCell = (v: string) => (/[",\n;]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v)

/** A safe file name from a title ("The Gentlemen_cves"). */
export const fileBase = (name: string) => name.replace(/[^\w.-]+/g, '_')

/** CSV with a BOM, so Excel reads UTF-8. */
export function downloadCsv(file: string, headers: string[], rows: string[][]) {
  download(`${fileBase(file)}.csv`, 'text/csv;charset=utf-8',
    '﻿' + [headers.map(csvCell).join(','), ...rows.map(r => r.map(csvCell).join(','))].join('\n'))
}

export function downloadJson(file: string, data: unknown) {
  download(`${fileBase(file)}.json`, 'application/json', JSON.stringify(data, null, 2))
}
