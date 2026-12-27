export const JOURNAL_UNITS=['ufw.service','ssh.service','nginx.service'] as const;
export const JOURNAL_LIMIT=50;
export interface JournalEntry {timestamp:string;message:string;displayTime:string;dateTime:string|null;}
const formatter=new Intl.DateTimeFormat(undefined,{year:'numeric',month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23',timeZoneName:'short'});
export const journalTimeZone=formatter.resolvedOptions().timeZone;
export function isJournalUnit(unit:string):boolean{return JOURNAL_UNITS.some(known=>known===unit);}
export function journalTime(timestamp:string):{displayTime:string;dateTime:string|null}{
  // systemd's __REALTIME_TIMESTAMP is microseconds since the UTC epoch. Explicit
  // offset ISO dates are also accepted, never infer seconds or a local date.
  let value=NaN;
  if(/^\d{1,20}$/.test(timestamp))value=Number(BigInt(timestamp)/1000n);
  else if(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(timestamp))value=Date.parse(timestamp);
  const date=new Date(value);
  if(!Number.isFinite(date.getTime()))return {displayTime:'Time unavailable',dateTime:null};
  return {displayTime:formatter.format(date),dateTime:date.toISOString()};
}
export function parseJournal(value:unknown):JournalEntry[]|null{
  const entries=(value as {entries?:unknown}|null)?.entries;
  if(!Array.isArray(entries)||entries.length>JOURNAL_LIMIT)return null;
  if(!entries.every(x=>x&&typeof x.timestamp==='string'&&x.timestamp.length<=32&&typeof x.message==='string'&&x.message.length<=2000))return null;
  return entries.map(x=>({...journalTime(x.timestamp),timestamp:x.timestamp,message:x.message}));
}
export function filterJournal(entries:JournalEntry[],query:string):JournalEntry[]{
  const term=query.trim().toLocaleLowerCase();return term?entries.filter(e=>e.message.toLocaleLowerCase().includes(term)):entries;
}
