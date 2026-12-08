import type { Finding, Status } from './types.ts';

/** Shared markers: the cross-file check in core recognises a "decided by the caller" finding by these. */
export const UNRESOLVED_ALGORITHM_NOTE = 'The algorithm comes from a value the tool cannot read here, such as a variable or a setting; check this line by hand.';
export const ESCAPING_REFERENCE_RULE_ID = 'crypto-reference-escapes';
/** A file over --max-file-size: reported, never read, so nothing else is done with it. */
export const TOO_LARGE_RULE_ID = 'file-too-large';
export const isTooLarge = (findings: readonly Finding[]): boolean => findings.some((item) => item.ruleId === TOO_LARGE_RULE_ID);

export function finding(file: string, line: number, ruleId: string, category: Finding['category'], algorithm: string | null, status: Status, note?: string, trace: Finding['trace'] = []): Finding {
  return { file, line, ruleId, category, algorithm, status, note, trace };
}

/** A finding about a live server (`tls://host:port`, `smtp://host:port`) rather than a file. */
export const isLive = (item: { file: string }): boolean => /^[a-z][a-z0-9]*:\/\//.test(item.file);
