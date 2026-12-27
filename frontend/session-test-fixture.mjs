// Test-only session timing comparable to the fixed, non-sliding server policy.
export function fixtureSession(userName='fixture', role='admin', mode='native', remainingMs=20*60*1000){
 const now=Date.now();
 return {userName,role,mode,issuedAtUtc:new Date(now).toISOString(),
 expiresAtUtc:new Date(now+remainingMs).toISOString(),serverTimeUtc:new Date(now).toISOString()};
}
export const refreshFixtureClock = session => ({...session,serverTimeUtc:new Date().toISOString()});
