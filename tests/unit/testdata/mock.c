#include "mock.h"
#include <assert.h>
#include <fcntl.h>
#include <unistd.h>

char jail_errmsg[JAIL_ERRMSGLEN];
struct MockState mock_state;
static int mock_mode;

void mock_reset(int mode) {
    memset(&mock_state, 0, sizeof(mock_state));
    mock_state.list_fd[0] = mock_state.list_fd[1] = -1;
    jail_errmsg[0] = '\0';
    mock_mode = mode;
}
static void record(int call, int ref) {
    mock_state.calls++;
    mock_state.call = call;
    mock_state.ref = ref;
    errno = EBUSY; /* Successful calls deliberately leave stale errno. */
}
static void inputs(JailParamInputT **params, size_t count) {
    assert(count <= 8);
    mock_state.count = (int)count;
    for (size_t i = 0; i < count; i++) {
        snprintf(mock_state.keys[i], 128, "%s", params[i]->key);
        mock_state.nulls[i] = params[i]->value == NULL;
        snprintf(mock_state.values[i], 128, "%s", params[i]->value ? params[i]->value : "");
    }
}
static void status(struct JailParamStatusT *s, const char *name, bool import, bool get, const char *message) {
    s->name = strdup(name);
    s->init_status = true;
    s->import_status = import;
    s->param_get_status = get;
    snprintf(s->error, sizeof(s->error), "%s", message);
}
static int set_result(int *jid, struct JailParamStatusT **s, size_t *n) {
    *jid = -1; *s = NULL; *n = 0;
    if (mock_mode == MOCK_ERRNO_ONLY) { errno = ENOMEM; return -1; }
    if (mock_mode == MOCK_SET_ERROR) {
        *n = 3; *s = calloc(*n, sizeof(**s));
        status(&(*s)[0], "name", true, false, "first set failure");
        status(&(*s)[1], "path", true, false, "second set failure");
        status(&(*s)[2], "persist", false, false, ""); /* Unreached, not an error. */
        errno = EIO;
        return -1;
    }
    *jid = 42;
    return 0;
}
void jail_param_statuses_free(struct JailParamStatusT *s, size_t n) {
    if (s != NULL) mock_state.statuses_freed++;
    for (size_t i = 0; i < n; i++) free(s[i].name);
    free(s);
}
void jail_ls_free(struct JailLsInfoT *items, size_t n) {
    for (size_t i = 0; i < n; i++) {
        free(items[i].name); free(items[i].ip4); free(items[i].ip6);
#ifdef ENABLE_JAILS_DESCRIPTORS
        if (items[i].desc >= 0) close(items[i].desc);
#endif
    }
    free(items);
}
int jail_ls(struct JailLsInfoT **items, size_t *n, struct JailParamStatusT **s, size_t *sn) {
    record(MOCK_LIST, 0);
    *items = NULL; *n = 0; *s = NULL; *sn = 0;
    if (mock_mode == MOCK_LIST_EMPTY) return 0;
    *n = 2; *items = calloc(*n, sizeof(**items));
    for (size_t i = 0; i < *n; i++) {
        (*items)[i].jid = 42 + (int)i;
        (*items)[i].name = strdup(i ? "second" : "first");
        (*items)[i].ip4 = strdup("192.0.2.1");
        (*items)[i].ip6 = strdup("");
#ifdef ENABLE_JAILS_DESCRIPTORS
        (*items)[i].desc = open("/dev/null", O_RDONLY);
        assert((*items)[i].desc >= 0);
        mock_state.list_fd[i] = (*items)[i].desc;
#endif
    }
    if (mock_mode == MOCK_LIST_ERROR) {
        *sn = 1; *s = calloc(1, sizeof(**s));
        status(*s, "name", false, false, "list get failure");
        errno = EIO; return -1;
    }
    return 0;
}
#ifdef ENABLE_JAILS_DESCRIPTORS
int jail_create(JailParamInputT **p, size_t n, int *jid, int *fd, struct JailParamStatusT **s, size_t *sn) {
    record(MOCK_CREATE, -1); inputs(p, n); *fd = -1;
    int rc = set_result(jid, s, sn);
    if (rc == 0) { *fd = open("/dev/null", O_RDONLY); assert(*fd >= 0); }
    return rc;
}
int jail_create_or_update(JailParamInputT **p, size_t n, int *jid, int *fd, struct JailParamStatusT **s, size_t *sn) {
    record(MOCK_UPSERT, -1); inputs(p, n); *fd = -1;
    int rc = set_result(jid, s, sn);
    if (rc == 0) { *fd = open("/dev/null", O_RDONLY); assert(*fd >= 0); }
    return rc;
}
int jail_update(JailParamInputT **p, size_t n, int *jid, int fd, struct JailParamStatusT **s, size_t *sn) {
    record(MOCK_UPDATE, fd); inputs(p, n); return set_result(jid, s, sn);
}
#else
int jail_create(JailParamInputT **p, size_t n, int *jid, struct JailParamStatusT **s, size_t *sn) {
    record(MOCK_CREATE, -1); inputs(p, n); return set_result(jid, s, sn);
}
int jail_create_or_update(JailParamInputT **p, size_t n, int *jid, struct JailParamStatusT **s, size_t *sn) {
    record(MOCK_UPSERT, -1); inputs(p, n); return set_result(jid, s, sn);
}
int jail_update(JailParamInputT **p, size_t n, int *jid, struct JailParamStatusT **s, size_t *sn) {
    record(MOCK_UPDATE, -1); inputs(p, n); return set_result(jid, s, sn);
}
#endif
int jail_update_param(int ref, const char *key, const char *value, int *jid, struct JailParamStatusT **s, size_t *sn) {
    record(MOCK_UPDATE_PARAM, ref);
    JailParamInputT item = {key, value}; JailParamInputT *p = &item;
    inputs(&p, 1); return set_result(jid, s, sn);
}
static int get_result(int ref, const char **names, size_t count, struct JailParamStatusT **s, size_t *sn, JailParamOutT **out, size_t *on) {
    *s = NULL; *sn = 0; *out = NULL; *on = 0;
    assert(count <= 8);
    mock_state.count = (int)count;
    for (size_t i = 0; i < count; i++) snprintf(mock_state.keys[i], 128, "%s", names[i]);
    if (mock_mode == MOCK_ERRNO_ONLY) { errno = ENOMEM; return -1; }
    if (mock_mode == MOCK_GET_ERROR || mock_mode == MOCK_EXPORT_ERROR) {
        *sn = count + 1; *s = calloc(*sn, sizeof(**s));
        for (size_t i = 0; i < count; i++) {
#ifdef ENABLE_JAILS_DESCRIPTORS
            bool imported = false;
#else
            bool imported = strcmp(names[i], "jid") == 0;
#endif
            status(&(*s)[i], names[i], imported, mock_mode == MOCK_EXPORT_ERROR,
                   mock_mode == MOCK_EXPORT_ERROR ? "export failure" : "get failure");
        }
#ifdef ENABLE_JAILS_DESCRIPTORS
        status(&(*s)[count], "desc", true, mock_mode == MOCK_EXPORT_ERROR,
               mock_mode == MOCK_GET_ERROR ? "selector get failure" : "");
#else
        /* If requested, jid already occupies an output slot in the real C layer. */
        bool requested_jid = false;
        for (size_t i = 0; i < count; i++) if (strcmp(names[i], "jid") == 0) requested_jid = true;
        if (requested_jid) *sn = count;
        else status(&(*s)[count], "jid", true, mock_mode == MOCK_EXPORT_ERROR,
                    mock_mode == MOCK_GET_ERROR ? "selector get failure" : "");
#endif
        errno = EIO; return -1;
    }
    *on = count; *out = calloc(count, sizeof(**out));
    for (size_t i = 0; i < count; i++) {
        (*out)[i].key = strdup(names[i]);
        (*out)[i].value = strdup(strcmp(names[i], "jid") == 0 ? "42" : "demo");
    }
    return 0;
}
int jail_get_params(int ref, const char **names, size_t count, struct JailParamStatusT **s, size_t *sn, JailParamOutT **out, size_t *on) {
    record(MOCK_GET_PARAMS, ref); return get_result(ref, names, count, s, sn, out, on);
}
int jail_get_param(int ref, const char *name, struct JailParamStatusT **s, size_t *sn, JailParamOutT **out, size_t *on) {
    record(MOCK_GET_PARAM, ref); return get_result(ref, &name, 1, s, sn, out, on);
}
int jail_remove(int ref) {
    record(MOCK_REMOVE, ref);
    if (mock_mode != MOCK_OK) { errno = EPERM; return -1; }
    return 0;
}
int jail_remove_jd(int ref) {
    record(MOCK_REMOVE_FD, ref);
    if (mock_mode != MOCK_OK) { errno = EPERM; return -1; }
    return 0;
}
int jail_getid(const char *name) {
    record(MOCK_GET_ID, 0);
    if (mock_mode != MOCK_OK) { strcpy(jail_errmsg, "lookup failure"); errno = ENOENT; return -1; }
    return 42;
}
char *jail_getname(int jid) {
    record(MOCK_GET_NAME, jid);
    if (mock_mode != MOCK_OK) { strcpy(jail_errmsg, "lookup failure"); errno = ENOENT; return NULL; }
    return strdup("demo");
}
