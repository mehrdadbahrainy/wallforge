import { bootstrapApplication } from '@angular/platform-browser';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { AppComponent } from './app/app.component';
import { sessionInterceptor } from './app/session-interceptor';

bootstrapApplication(AppComponent, { providers: [provideHttpClient(withInterceptors([sessionInterceptor]))] })
  .catch(error => console.error('Unable to start WallForge interface', error));
