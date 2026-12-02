/**
 * Formats a scan report as formatted JSON.
 * @param {object} report
 */
export function formatJsonReport(report) {
  return JSON.stringify(report, null, 2);
}
