import { randomBytes } from 'node:crypto';
// Test-only session timing comparable to the idle/absolute server policy.
export function fixtureSession(userName='fixture', role='admin', mode='native', remainingMs=20*60*1000){
 const now=Date.now();
 return {userName,role,mode,issuedAtUtc:new Date(now).toISOString(),
 expiresAtUtc:new Date(now+remainingMs).toISOString(),absoluteExpiresAtUtc:new Date(now+8*60*60*1000).toISOString(),
 serverTimeUtc:new Date(now).toISOString(),instance:randomBytes(16).toString('hex').toUpperCase()};
}
export const refreshFixtureClock = session => ({...session,serverTimeUtc:new Date().toISOString()});
export function renewFixtureSession(session){
 const now=Date.now();
 return {...session,serverTimeUtc:new Date(now).toISOString(),
 expiresAtUtc:new Date(Math.min(now+20*60*1000,Date.parse(session.absoluteExpiresAtUtc))).toISOString()};
}
