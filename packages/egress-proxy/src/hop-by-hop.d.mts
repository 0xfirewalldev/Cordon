export declare const HOP_BY_HOP_HEADERS: ReadonlySet<string>;

export type HeaderBag = Record<string, string | string[] | undefined>;

export declare function endToEndHeaders(
  headers: HeaderBag
): Record<string, string | string[]>;
