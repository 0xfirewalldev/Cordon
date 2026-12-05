/**
 * Why a run whose finish was not written to the audit log is stored as failed.
 * Shared so the runs API and the dashboard cannot drift apart on the wording.
 */
export const UNAUDITED_FINISH_MESSAGE =
  'Run completed but its completion could not be audited';
