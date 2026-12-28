#ifndef YMIR_LIBJAIL_GO_BINDINGS_H
#define YMIR_LIBJAIL_GO_BINDINGS_H

/* Internal C wrapper declarations will be added with the implementation. */


#include <sys/param.h>
#include <sys/jail.h>
#include <errno.h>
#include <jail.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct JailParamStatusT {
    bool init_status;
    bool import_status;
    bool export_status;
    bool param_set_status;
    bool param_get_status;
    char error[JAIL_ERRMSGLEN];
    char *name;
};

enum JailParamStatusType {
    INIT,
    IMPORT,
    EXPORT,
    SET,
    GET
};

struct JailLsInfoT {
    int jid;
    char *name;
    char *ip4;
    char *ip6;
#ifdef ENABLE_JAILS_DESCRIPTORS
    /* Owned by this item; jail_ls_free closes it. -1 means no descriptor. */
    int desc;
#endif
};

struct JailParamInputT {
    const char *key;
    const char *value; /* NULL for boolean flags */
};

void jail_ls_free(struct JailLsInfoT *items, size_t count);
void jail_param_statuses_free(struct JailParamStatusT *statuses, size_t count);
int jail_ls(struct JailLsInfoT **jls_ptr, size_t *jls_len,
            struct JailParamStatusT **jps_ptr, size_t *jps_len);
/* input_params is an array of pointers to caller-owned inputs; desc is reserved.
 * On failure JID/FD are -1. Free returned statuses even on failure.
 * On success the caller owns the returned descriptor and must close it.
 * param_set_status describes the whole batch; a set error is copied to all statuses.
 */
#ifdef ENABLE_JAILS_DESCRIPTORS
int jail_create(struct JailParamInputT **input_params, size_t params_count,
                int *created_jail_id, int *created_jail_fd,
                struct JailParamStatusT **jps_ptr, size_t *jps_len);
/* Update selects by the borrowed jail_fd; never closes it or creates a new FD. */
int jail_update(struct JailParamInputT **input_params, size_t params_count,
                int *updated_jail_id, int jail_fd,
                struct JailParamStatusT **jps_ptr, size_t *jps_len);

#else
int jail_create(struct JailParamInputT **input_params, size_t params_count,
                int *created_jail_id,
                struct JailParamStatusT **jps_ptr, size_t *jps_len);
/* Update requires a nonempty name or jid in input_params. */
int jail_update(struct JailParamInputT **input_params, size_t params_count,
                int *updated_jail_id,
                struct JailParamStatusT **jps_ptr, size_t *jps_len);
#endif
/* Create or update selects by a nonempty name or jid in input_params.
 * Only supplied parameters are applied. Immutable changes may fail; no recreation.
 * desc is reserved. The caller frees statuses even on failure.
 * With descriptors enabled, a new FD is returned and owned by the caller.
 */
#ifdef ENABLE_JAILS_DESCRIPTORS
int jail_create_or_update(struct JailParamInputT **input_params, size_t params_count,
                          int *result_jail_id, int *result_jail_fd,
                          struct JailParamStatusT **jps_ptr, size_t *jps_len);
#else
int jail_create_or_update(struct JailParamInputT **input_params, size_t params_count,
                          int *result_jail_id,
                          struct JailParamStatusT **jps_ptr, size_t *jps_len);
#endif
/* Update one parameter. jail_ref is a borrowed FD with descriptors enabled,
 * otherwise a positive JID. jid and desc cannot be updated; name can.
 * The Go wrapper must free returned statuses with jail_param_statuses_free,
 * including on failure. value may be NULL for boolean flags.
 */
int jail_update_param(int jail_ref, const char *key, const char *value,
                      int *updated_jail_id,
                      struct JailParamStatusT **jps_ptr, size_t *jps_len);
#endif
