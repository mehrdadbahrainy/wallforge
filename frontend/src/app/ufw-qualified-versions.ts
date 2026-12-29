// Exact package qualification used only by lazy inventory/catalogue/status readers.
export const qualifiedVersion='0.36.2-6';
export const jammyVersion='0.36.1-4ubuntu0.1';
export type QualifiedUfwVersion=typeof qualifiedVersion|typeof jammyVersion;
export const isQualifiedUfwVersion=(v:unknown):v is QualifiedUfwVersion=>v===qualifiedVersion||v===jammyVersion;
export const expectedQualifiedUfwVersion=(v:unknown)=>isQualifiedUfwVersion(v)?v:qualifiedVersion;
