import { Injectable, signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { Observable, Subscription } from 'rxjs';

// The root broker intentionally accepts one request at a time. Only these explicitly
// read-only service/package requests share a view-scoped queue; no mutation uses it.
export function isAgentReadContention(error:unknown):boolean {
  return error instanceof HttpErrorResponse && error.status===409 &&
    error.error?.error==='Another firewall request is in progress.';
}
@Injectable()
export class ServiceReads {
  private tail:Promise<void>=Promise.resolve();
  private count=signal(0);
  readonly reading=()=>this.count()>0;
  read<T>(request:()=>Observable<T>):Observable<T>{
    return new Observable<T>(subscriber=>{
      this.count.update(n=>n+1);
      const previous=this.tail;let resolveTail!:()=>void;
      this.tail=new Promise<void>(resolve=>{resolveTail=resolve;});
      let inner:Subscription|undefined;let delay:ReturnType<typeof setTimeout>|undefined;
      let released=false,counted=true,started=false,attempt=0;
      const uncount=()=>{if(counted){counted=false;this.count.update(n=>n-1);}};
      const release=()=>{if(!released){released=true;uncount();resolveTail();}};
      const fail=(error:unknown)=>{
        if(subscriber.closed){release();return;}
        if(attempt<3&&isAgentReadContention(error)){delay=setTimeout(start,attempt===1?300:700);return;}
        subscriber.error(error);release();
      };
      const start=()=>{
        delay=undefined;started=true;
        if(subscriber.closed){release();return;}
        attempt++;
        try{inner=request().subscribe({next:value=>subscriber.next(value),error:fail,complete:()=>{subscriber.complete();release();}});}
        catch(error){fail(error);}
      };
      void previous.then(start);
      return ()=>{uncount();if(delay!==undefined){clearTimeout(delay);delay=undefined;}inner?.unsubscribe();if(started)release();};
    });
  }
}
