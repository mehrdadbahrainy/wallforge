/* LINK-TIME TEST WRAPPERS ONLY. Never compiled into the installed root helper.
 * Exercise the actual production helper's result classification without
 * altering host PAM/NSS libraries, service files or account state. */
#define _GNU_SOURCE
#include <errno.h>
#include <pwd.h>
#include <shadow.h>
#include <security/pam_appl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
static int is(const char *scenario) {
    const char *selected = getenv("WF_STATUS_TEST_SCENARIO");
    return selected && strcmp(selected,scenario)==0;
}
uid_t __wrap_geteuid(void) { return is("nonroot") ? 1000 : 0; }
struct passwd *__wrap_getpwnam(const char *name) {
    (void)name;
    static struct passwd user;
    if (is("missing-user")) { errno=0;return NULL; }
    if (is("nss-error")) { errno=EIO;return NULL; }
    user.pw_uid=is("system-user")?999:1501;
    return &user;
}
struct spwd *__wrap_getspnam(const char *name) {
    (void)name;
    static struct spwd shadow;
    if (is("missing-shadow")) { errno=0;return NULL; }
    if (is("shadow-error")) { errno=EIO;return NULL; }
    if (is("malformed-shadow")) shadow.sp_pwdp=NULL;
    else if (is("locked")) shadow.sp_pwdp="!fixture";
    else if (is("disabled")) shadow.sp_pwdp="*";
    else if (is("empty-password")) shadow.sp_pwdp="";
    else shadow.sp_pwdp="fixture-not-a-password";
    shadow.sp_expire=is("shadow-expired")?1:-1;
    return &shadow;
}
int __wrap_pam_start(const char *service,const char *name,const struct pam_conv *conv,pam_handle_t **handle) {
    (void)service;(void)name;(void)conv;
    static int fixture_handle;
    if (is("pam-start-system")) { *handle=NULL;return PAM_SYSTEM_ERR; }
    *handle=(pam_handle_t *)&fixture_handle;return PAM_SUCCESS;
}
int __wrap_pam_authenticate(pam_handle_t *handle,int flags) {
    (void)handle;(void)flags;return is("login-denied")?PAM_AUTH_ERR:PAM_SUCCESS;
}
int __wrap_pam_acct_mgmt(pam_handle_t *handle,int flags) {
    (void)handle;(void)flags;
    if (is("account-expired")) return PAM_ACCT_EXPIRED;
    if (is("password-change")) return PAM_NEW_AUTHTOK_REQD;
    if (is("password-expired")) return PAM_AUTHTOK_EXPIRED;
    if (is("pam-denied")) return PAM_PERM_DENIED;
    if (is("pam-user-unknown")) return PAM_USER_UNKNOWN;
    if (is("pam-system")) return PAM_SYSTEM_ERR;
    if (is("pam-service")) return PAM_SERVICE_ERR;
    if (is("pam-abort")) return PAM_ABORT;
    if (is("pam-auth-unavailable")) return PAM_AUTHINFO_UNAVAIL;
    if (is("pam-conversation")) return PAM_CONV_ERR;
    if (is("pam-memory")) return PAM_BUF_ERR;
    return PAM_SUCCESS;
}
int __wrap_pam_end(pam_handle_t *handle,int status) {
    (void)handle;(void)status;return is("pam-end-error")?PAM_SYSTEM_ERR:PAM_SUCCESS;
}
