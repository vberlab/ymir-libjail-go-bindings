//go:build freebsd && cgo

#include "jail_freebsd.h"
#include <limits.h>

#ifdef ENABLE_JAILS_DESCRIPTORS
#include <unistd.h>
#endif

static void set_status(struct JailParamStatusT *s, bool status, int status_type){
    switch (status_type)
    {
    case JP_INIT:
        s->init_status = status;
        break;
    case JP_IMPORT:
        s->import_status = status;
        break;
    case JP_EXPORT:
        s->export_status = status;
        break;
    case JP_SET:
        s->param_set_status = status;
        break;
    case JP_GET:
        s->param_get_status = status;
        break;
    default:
        break;
    }
}
static void set_import_status(struct JailParamStatusT *s, bool status) {
    s->import_status = status;
}

static void set_export_status(struct JailParamStatusT *s, bool status){
    s->export_status = status;
}

static void record_error(struct JailParamStatusT *s) {
    snprintf(s->error, sizeof(s->error), "%s", jail_errmsg);
}

static void set_name(struct JailParamStatusT *s, const char *name) {
    free(s->name);
    s->name = name ? strdup(name) : NULL;
}

static void write_jp_init_status(struct JailParamStatusT *s, const char *name, bool init_status, bool error) {
    set_status(s, init_status, JP_INIT);
    set_name(s, name);
    if (error) {
        record_error(s);
    }
}

void jail_ls_free(struct JailLsInfoT *items, size_t count) {
    if (items == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(items[i].name);
        free(items[i].ip4);
        free(items[i].ip6);
#ifdef ENABLE_JAILS_DESCRIPTORS
        if (items[i].desc >= 0) {
            close(items[i].desc);
        }
#endif
    }
    free(items);
}

void jail_param_statuses_free(struct JailParamStatusT *statuses, size_t count) {
    if (statuses == NULL) {
        return;
    }
    for (size_t i = 0; i < count; i++) {
        free(statuses[i].name);
    }
    free(statuses);
}

int jail_ls(struct JailLsInfoT **jls_ptr, size_t *jls_len,struct JailParamStatusT **jps_ptr, size_t *jps_len) {
    enum LsParams {
        JP_LASTJID,
        JP_JID,
        JP_NAME,
        JP_ADDR4,
        JP_ADDR6,
#ifdef ENABLE_JAILS_DESCRIPTORS
        JP_DESC,
#endif
        LS_PARAMS_COUNT
    };
    static const char *const ls_params_names[LS_PARAMS_COUNT] = {
        [JP_LASTJID] = "lastjid",
        [JP_JID]     = "jid",
        [JP_NAME]    = "name",
        [JP_ADDR4]   = "ip4.addr",
        [JP_ADDR6]   = "ip6.addr",
#ifdef ENABLE_JAILS_DESCRIPTORS
        [JP_DESC]    = "desc",
#endif
    };

    *jls_ptr = NULL;
    *jls_len = 0;
    *jps_ptr = NULL;
    *jps_len = 0;

    int rc = -1;
    int saved_errno = 0;
    size_t jp_inited = 0;
    size_t jps_filled = 0;
    size_t jails_count = 0;
    int lastjid = 0;
#ifdef ENABLE_JAILS_DESCRIPTORS
    /* Owns the descriptor until it is transferred into items. */
    int fd = -1;
#endif
    struct jailparam jailparams[LS_PARAMS_COUNT];
    struct JailLsInfoT *items = NULL;

    struct JailParamStatusT *jp_statuses = calloc(LS_PARAMS_COUNT, sizeof(*jp_statuses));
    if (jp_statuses == NULL) {
        return -1;
    }

    for (enum LsParams pi = 0; pi < LS_PARAMS_COUNT; pi++) {
        if (jailparam_init(&jailparams[pi], ls_params_names[pi]) == -1) {
            saved_errno = errno;
            write_jp_init_status(&jp_statuses[pi], ls_params_names[pi], false, true);
            jps_filled = (size_t)pi + 1;
            goto cleanup;
        }
        write_jp_init_status(&jp_statuses[pi], ls_params_names[pi], true, false);
        jp_inited++;
        jps_filled = jp_inited;
    }

    if (jailparam_import_raw(&jailparams[JP_LASTJID], &lastjid, sizeof(lastjid)) == -1) {
        saved_errno = errno;
        set_status(&jp_statuses[JP_LASTJID], false, JP_IMPORT);
        record_error(&jp_statuses[JP_LASTJID]);
        goto cleanup;
    }

    set_import_status(&jp_statuses[JP_LASTJID], true);

#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_import_raw(&jailparams[JP_DESC], &fd, sizeof(fd)) == -1){
        saved_errno = errno;
        set_status(&jp_statuses[JP_DESC], false, JP_IMPORT);
        record_error(&jp_statuses[JP_DESC]);
        goto cleanup;
    }
    set_import_status(&jp_statuses[JP_DESC], true);
#endif

    for (;;) {
#ifdef ENABLE_JAILS_DESCRIPTORS
        int jid = jailparam_get(jailparams, LS_PARAMS_COUNT, JAIL_GET_DESC);
#else
        int jid = jailparam_get(jailparams, LS_PARAMS_COUNT, 0);
#endif
        if (jid == -1) {
            if (errno == ENOENT) {
                break;
            }
            saved_errno = errno;
            for (size_t pi = 0; pi < LS_PARAMS_COUNT; pi++){
                set_status(&jp_statuses[pi], false, JP_GET);
                record_error(&jp_statuses[pi]);
            }
            goto cleanup;
        }
        for (size_t pi = 0; pi < LS_PARAMS_COUNT; pi++){
            set_status(&jp_statuses[pi], true, JP_GET);
        }
        struct JailLsInfoT *tmp = reallocarray(items, jails_count + 1, sizeof(*items));
        if (tmp == NULL) {
            saved_errno = errno;
            goto cleanup;
        }
        items = tmp;

        size_t current = jails_count++;
        items[current] = (struct JailLsInfoT){0};
        items[current].jid = jid;
#ifdef ENABLE_JAILS_DESCRIPTORS
        items[current].desc = fd;
        fd = -1; /* Ownership transferred; ready for the next get. */
#endif
        for (enum LsParams pi = JP_NAME; pi <= JP_ADDR6; pi++) {
            char *exported_param = jailparam_export(&jailparams[pi]);
            if (exported_param == NULL) {
                saved_errno = errno;
                set_status(&jp_statuses[pi], false, JP_EXPORT);
                record_error(&jp_statuses[pi]);
                goto cleanup;
            }
            set_export_status(&jp_statuses[pi], true);
            switch (pi)
            {
            case JP_NAME:
                items[current].name = exported_param;
                break;
            case JP_ADDR4:
                items[current].ip4 = exported_param;
                break;
            case JP_ADDR6:
                items[current].ip6 = exported_param;
                break;
            default:
                break;
            }
        }
        lastjid = jid;
    }

    *jls_ptr = items;
    *jls_len = jails_count;
    items = NULL;
    rc = 0;

cleanup:
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (fd >= 0) {
        close(fd);
    }
#endif
    if (jp_inited > 0) {
        jailparam_free(jailparams, jp_inited);
    }
    jail_ls_free(items, jails_count);
    *jps_ptr = jp_statuses;
    *jps_len = jps_filled;
    if (rc == -1) {
        errno = saved_errno;
    }
    return rc;
}
#ifdef ENABLE_JAILS_DESCRIPTORS
int jail_create(JailParamInputT **input_params, size_t params_count,
                    int *created_jail_id, int *created_jail_fd,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#else
int jail_create(JailParamInputT **input_params, size_t params_count,
                    int *created_jail_id,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#endif
{
    if (created_jail_id == NULL || jps_ptr == NULL || jps_len == NULL) {
        errno = EINVAL;
        return -1;
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (created_jail_fd == NULL) {
        errno = EINVAL;
        return -1;
    }
    *created_jail_fd = -1;
#endif
    *created_jail_id = -1;
    *jps_ptr = NULL;
    *jps_len = 0;

    if (input_params == NULL || params_count == 0) {
        errno = EINVAL;
        return -1;
    }
    /* Leave room for desc and keep the count representable by libjail. */
    if (params_count >= UINT_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    for (size_t pi = 0; pi < params_count; pi++) {
        if (input_params[pi] == NULL || input_params[pi]->key == NULL ||
            input_params[pi]->key[0] == '\0' ||
            strcmp(input_params[pi]->key, "desc") == 0) {
            errno = EINVAL;
            return -1;
        }
    }

    unsigned int jp_inited = 0;
    size_t jps_filled = 0;
    int rc = -1;
    int saved_errno = 0;
#ifdef ENABLE_JAILS_DESCRIPTORS
    const size_t desc_index = params_count;
    int fd = -1;
    int flags = JAIL_CREATE | JAIL_GET_DESC;
    struct jailparam *jparams = calloc(params_count+1, sizeof(struct jailparam));
    if (jparams == NULL) {
        return -1;
    }
    struct JailParamStatusT *jps_items = calloc(params_count+1, sizeof(struct JailParamStatusT));
#else
    int flags = JAIL_CREATE;
    struct jailparam *jparams = calloc(params_count, sizeof(struct jailparam));
    if (jparams == NULL) {
        return -1;
    }
    struct JailParamStatusT *jps_items = calloc(params_count, sizeof(struct JailParamStatusT));
#endif

    if (jps_items == NULL) {
        saved_errno = errno;
        free(jparams);
        errno = saved_errno;
        return -1;
    }

    /* Init jailparams */
    for (size_t pi = 0; pi < params_count; pi++){
        if (jailparam_init(&jparams[pi], input_params[pi]->key) == -1){
            saved_errno = errno;
            write_jp_init_status(&jps_items[pi], input_params[pi]->key, false, true);
            jps_filled = pi + 1;
            rc = -1;
            goto cleanup;
        }
        write_jp_init_status(&jps_items[pi], input_params[pi]->key, true, false);
        jp_inited++;
        jps_filled = jp_inited;
        if (jps_items[pi].name == NULL) {
            saved_errno = ENOMEM;
            goto cleanup;
        }
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_init(&jparams[desc_index], "desc") == -1){
        saved_errno = errno;
        write_jp_init_status(&jps_items[desc_index], "desc", false, true);
        jps_filled++;
        rc = -1;
        goto cleanup;
    }
    write_jp_init_status(&jps_items[desc_index], "desc", true, false);
    jp_inited++;
    jps_filled = jp_inited;
    if (jps_items[desc_index].name == NULL) {
        saved_errno = ENOMEM;
        goto cleanup;
    }
#endif
    /* Import jailparams */
    for (size_t pi = 0; pi < params_count; pi++){
        if(jailparam_import(&jparams[pi], input_params[pi]->value) == -1){
            saved_errno = errno;
            set_status(&jps_items[pi], false, JP_IMPORT);
            record_error(&jps_items[pi]);
            rc = -1;
            goto cleanup;
        }
        set_status(&jps_items[pi], true, JP_IMPORT);
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_import_raw(&jparams[desc_index], &fd, sizeof(fd)) == -1){
        saved_errno = errno;
        set_status(&jps_items[desc_index], false, JP_IMPORT);
        record_error(&jps_items[desc_index]);
        rc = -1;
        goto cleanup;
    }
    set_status(&jps_items[desc_index], true, JP_IMPORT);
    params_count++;
#endif
    /* Set Params */
    int jid = jailparam_set(jparams, (unsigned int)params_count, flags);
    if (jid == -1){
        saved_errno = errno;
        /* The set error describes the entire batch. */
        for (size_t pi = 0; pi < params_count; pi++) {
            set_status(&jps_items[pi], false, JP_SET);
            record_error(&jps_items[pi]);
        }
        goto cleanup;
    }
    for (size_t pi = 0; pi < params_count; pi++) {
        set_status(&jps_items[pi], true, JP_SET);
    }

#ifdef ENABLE_JAILS_DESCRIPTORS
    *created_jail_fd = fd;
    fd = -1;
#endif
    *created_jail_id = jid;
    rc = 0;

cleanup:
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (fd >= 0){
        close(fd);
    }
#endif
    if (jp_inited > 0){
        jailparam_free(jparams, jp_inited);
    }
    free(jparams);
    *jps_ptr = jps_items;
    *jps_len = jps_filled;
    if (rc == -1){
        errno = saved_errno;
    }
    return rc;
}

#ifdef ENABLE_JAILS_DESCRIPTORS
int jail_update(JailParamInputT **input_params, size_t params_count,
                    int *updated_jail_id, int jail_fd,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#else
int jail_update(JailParamInputT **input_params, size_t params_count,
                    int *updated_jail_id,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#endif
{
    if (updated_jail_id == NULL || jps_ptr == NULL || jps_len == NULL) {
        errno = EINVAL;
        return -1;
    }
    *updated_jail_id = -1;
    *jps_ptr = NULL;
    *jps_len = 0;
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jail_fd < 0) {
        errno = EBADF;
        return -1;
    }
#else
    bool has_target = false;
#endif

    if (input_params == NULL || params_count == 0) {
        errno = EINVAL;
        return -1;
    }
    /* Leave room for desc and keep the count representable by libjail. */
    if (params_count >= UINT_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    for (size_t pi = 0; pi < params_count; pi++) {
        if (input_params[pi] == NULL || input_params[pi]->key == NULL ||
            input_params[pi]->key[0] == '\0' ||
            strcmp(input_params[pi]->key, "desc") == 0) {
            errno = EINVAL;
            return -1;
        }
#ifndef ENABLE_JAILS_DESCRIPTORS
        if (strcmp(input_params[pi]->key, "name") == 0 ||
            strcmp(input_params[pi]->key, "jid") == 0) {
            if (input_params[pi]->value == NULL || input_params[pi]->value[0] == '\0') {
                errno = EINVAL;
                return -1;
            }
            has_target = true;
        }
#endif
    }
#ifndef ENABLE_JAILS_DESCRIPTORS
    if (!has_target) {
        errno = EINVAL;
        return -1;
    }
#endif

    unsigned int jp_inited = 0;
    size_t jps_filled = 0;
    int rc = -1;
    int saved_errno = 0;
#ifdef ENABLE_JAILS_DESCRIPTORS
    const size_t desc_index = params_count;
    int flags = JAIL_UPDATE | JAIL_USE_DESC;
    struct jailparam *jparams = calloc(params_count+1, sizeof(struct jailparam));
    if (jparams == NULL) {
        return -1;
    }
    struct JailParamStatusT *jps_items = calloc(params_count+1, sizeof(struct JailParamStatusT));
#else
    int flags = JAIL_UPDATE;
    struct jailparam *jparams = calloc(params_count, sizeof(struct jailparam));
    if (jparams == NULL) {
        return -1;
    }
    struct JailParamStatusT *jps_items = calloc(params_count, sizeof(struct JailParamStatusT));
#endif

    if (jps_items == NULL) {
        saved_errno = errno;
        free(jparams);
        errno = saved_errno;
        return -1;
    }

    /* Init jailparams */
    for (size_t pi = 0; pi < params_count; pi++){
        if (jailparam_init(&jparams[pi], input_params[pi]->key) == -1){
            saved_errno = errno;
            write_jp_init_status(&jps_items[pi], input_params[pi]->key, false, true);
            jps_filled = pi + 1;
            rc = -1;
            goto cleanup;
        }
        write_jp_init_status(&jps_items[pi], input_params[pi]->key, true, false);
        jp_inited++;
        jps_filled = jp_inited;
        if (jps_items[pi].name == NULL) {
            saved_errno = ENOMEM;
            goto cleanup;
        }
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_init(&jparams[desc_index], "desc") == -1){
        saved_errno = errno;
        write_jp_init_status(&jps_items[desc_index], "desc", false, true);
        jps_filled++;
        rc = -1;
        goto cleanup;
    }
    write_jp_init_status(&jps_items[desc_index], "desc", true, false);
    jp_inited++;
    jps_filled = jp_inited;
    if (jps_items[desc_index].name == NULL) {
        saved_errno = ENOMEM;
        goto cleanup;
    }
#endif
    /* Import jailparams */
    for (size_t pi = 0; pi < params_count; pi++){
        if(jailparam_import(&jparams[pi], input_params[pi]->value) == -1){
            saved_errno = errno;
            set_status(&jps_items[pi], false, JP_IMPORT);
            record_error(&jps_items[pi]);
            rc = -1;
            goto cleanup;
        }
        set_status(&jps_items[pi], true, JP_IMPORT);
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_import_raw(&jparams[desc_index], &jail_fd, sizeof(jail_fd)) == -1){
        saved_errno = errno;
        set_status(&jps_items[desc_index], false, JP_IMPORT);
        record_error(&jps_items[desc_index]);
        rc = -1;
        goto cleanup;
    }
    set_status(&jps_items[desc_index], true, JP_IMPORT);
    params_count++;
#endif
    /* Set Params */
    int jid = jailparam_set(jparams, (unsigned int)params_count, flags);
    if (jid == -1){
        saved_errno = errno;
        /* The set error describes the entire batch. */
        for (size_t pi = 0; pi < params_count; pi++) {
            record_error(&jps_items[pi]);
        }
        goto cleanup;
    }
    for (size_t pi = 0; pi < params_count; pi++) {
        set_status(&jps_items[pi], true, JP_SET);
    }

    *updated_jail_id = jid;
    rc = 0;

cleanup:
    if (jp_inited > 0){
        jailparam_free(jparams, jp_inited);
    }
    free(jparams);
    *jps_ptr = jps_items;
    *jps_len = jps_filled;
    if (rc == -1){
        errno = saved_errno;
    }
    return rc;
}

#ifdef ENABLE_JAILS_DESCRIPTORS
int jail_create_or_update(JailParamInputT **input_params, size_t params_count,
                    int *result_jail_id, int *result_jail_fd,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#else
int jail_create_or_update(JailParamInputT **input_params, size_t params_count,
                    int *result_jail_id,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#endif
{
    if (result_jail_id == NULL || jps_ptr == NULL || jps_len == NULL) {
        errno = EINVAL;
        return -1;
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (result_jail_fd == NULL) {
        errno = EINVAL;
        return -1;
    }
    *result_jail_fd = -1;
#endif
    *result_jail_id = -1;
    *jps_ptr = NULL;
    *jps_len = 0;

    if (input_params == NULL || params_count == 0) {
        errno = EINVAL;
        return -1;
    }
    /* Leave room for desc and keep the count representable by libjail. */
    if (params_count >= UINT_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    bool has_target = false;
    for (size_t pi = 0; pi < params_count; pi++) {
        if (input_params[pi] == NULL || input_params[pi]->key == NULL ||
            input_params[pi]->key[0] == '\0' ||
            strcmp(input_params[pi]->key, "desc") == 0) {
            errno = EINVAL;
            return -1;
        }
        if (strcmp(input_params[pi]->key, "name") == 0 ||
            strcmp(input_params[pi]->key, "jid") == 0) {
            if (input_params[pi]->value == NULL || input_params[pi]->value[0] == '\0') {
                errno = EINVAL;
                return -1;
            }
            has_target = true;
        }
    }
    if (!has_target) {
        errno = EINVAL;
        return -1;
    }

    unsigned int jp_inited = 0;
    size_t jps_filled = 0;
    int rc = -1;
    int saved_errno = 0;
#ifdef ENABLE_JAILS_DESCRIPTORS
    const size_t desc_index = params_count;
    int fd = -1;
    int flags = JAIL_CREATE | JAIL_UPDATE | JAIL_GET_DESC;
    struct jailparam *jparams = calloc(params_count+1, sizeof(struct jailparam));
    if (jparams == NULL) {
        return -1;
    }
    struct JailParamStatusT *jps_items = calloc(params_count+1, sizeof(struct JailParamStatusT));
#else
    int flags = JAIL_CREATE | JAIL_UPDATE;
    struct jailparam *jparams = calloc(params_count, sizeof(struct jailparam));
    if (jparams == NULL) {
        return -1;
    }
    struct JailParamStatusT *jps_items = calloc(params_count, sizeof(struct JailParamStatusT));
#endif

    if (jps_items == NULL) {
        saved_errno = errno;
        free(jparams);
        errno = saved_errno;
        return -1;
    }

    /* Init jailparams */
    for (size_t pi = 0; pi < params_count; pi++){
        if (jailparam_init(&jparams[pi], input_params[pi]->key) == -1){
            saved_errno = errno;
            write_jp_init_status(&jps_items[pi], input_params[pi]->key, false, true);
            jps_filled = pi + 1;
            rc = -1;
            goto cleanup;
        }
        write_jp_init_status(&jps_items[pi], input_params[pi]->key, true, false);
        jp_inited++;
        jps_filled = jp_inited;
        if (jps_items[pi].name == NULL) {
            saved_errno = ENOMEM;
            goto cleanup;
        }
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_init(&jparams[desc_index], "desc") == -1){
        saved_errno = errno;
        write_jp_init_status(&jps_items[desc_index], "desc", false, true);
        jps_filled++;
        rc = -1;
        goto cleanup;
    }
    write_jp_init_status(&jps_items[desc_index], "desc", true, false);
    jp_inited++;
    jps_filled = jp_inited;
    if (jps_items[desc_index].name == NULL) {
        saved_errno = ENOMEM;
        goto cleanup;
    }
#endif
    /* Import jailparams */
    for (size_t pi = 0; pi < params_count; pi++){
        if(jailparam_import(&jparams[pi], input_params[pi]->value) == -1){
            saved_errno = errno;
            set_status(&jps_items[pi], false, JP_IMPORT);
            record_error(&jps_items[pi]);
            rc = -1;
            goto cleanup;
        }
        set_status(&jps_items[pi], true, JP_IMPORT);
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_import_raw(&jparams[desc_index], &fd, sizeof(fd)) == -1){
        saved_errno = errno;
        set_status(&jps_items[desc_index], false, JP_IMPORT);
        record_error(&jps_items[desc_index]);
        rc = -1;
        goto cleanup;
    }
    set_status(&jps_items[desc_index], true, JP_IMPORT);
    params_count++;
#endif
    /* Set Params */
    int jid = jailparam_set(jparams, (unsigned int)params_count, flags);
    if (jid == -1){
        saved_errno = errno;
        /* The set error describes the entire batch. */
        for (size_t pi = 0; pi < params_count; pi++) {
            record_error(&jps_items[pi]);
        }
        goto cleanup;
    }
    for (size_t pi = 0; pi < params_count; pi++) {
        set_status(&jps_items[pi], true, JP_SET);
    }

#ifdef ENABLE_JAILS_DESCRIPTORS
    *result_jail_fd = fd;
    fd = -1;
#endif
    *result_jail_id = jid;
    rc = 0;

cleanup:
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (fd >= 0){
        close(fd);
    }
#endif
    if (jp_inited > 0){
        jailparam_free(jparams, jp_inited);
    }
    free(jparams);
    *jps_ptr = jps_items;
    *jps_len = jps_filled;
    if (rc == -1){
        errno = saved_errno;
    }
    return rc;
}


int jail_update_param(int jail_ref, const char *key, const char *value,
                      int *updated_jail_id,
                      struct JailParamStatusT **jps_ptr, size_t *jps_len)
{
    if (updated_jail_id == NULL || jps_ptr == NULL || jps_len == NULL) {
        errno = EINVAL;
        return -1;
    }

    *updated_jail_id = -1;
    *jps_ptr = NULL;
    *jps_len = 0;

    /* Target identifiers cannot be changed through this operation. */
    if (key == NULL || key[0] == '\0' ||
        strcmp(key, "jid") == 0 || strcmp(key, "desc") == 0) {
        errno = EINVAL;
        return -1;
    }

#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jail_ref < 0) {
        errno = EBADF;
        return -1;
    }

    JailParamInputT param = {
        .key = key,
        .value = value,
    };
    JailParamInputT *params[] = { &param };

    return jail_update(params, 1, updated_jail_id, jail_ref,
                       jps_ptr, jps_len);
#else
    if (jail_ref <= 0) {
        errno = EINVAL;
        return -1;
    }

    char jid_text[sizeof(int) * CHAR_BIT + 1];
    snprintf(jid_text, sizeof(jid_text), "%d", jail_ref);

    JailParamInputT target = {
        .key = "jid",
        .value = jid_text,
    };
    JailParamInputT param = {
        .key = key,
        .value = value,
    };
    JailParamInputT *params[] = { &target, &param };

    return jail_update(params, 2, updated_jail_id,
                       jps_ptr, jps_len);
#endif
}

int jail_get_params(int jail_ref, const char **input_params, size_t params_count,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len,
                    JailParamOutT **out_params, size_t *out_count)
{
    int saved_errno = 0;
    int rc = -1;
    size_t jp_filled = 0;
    unsigned int jp_inited = 0;
    size_t ref_index = params_count;
    size_t total_params;
    struct jailparam *jparams = NULL;
    struct JailParamStatusT *jps_items = NULL;
    JailParamOutT *items = NULL;
#ifdef ENABLE_JAILS_DESCRIPTORS
    const char *ref_name = "desc";
#else
    const char *ref_name = "jid";
#endif

    if (jps_ptr == NULL || jps_len == NULL || out_params == NULL || out_count == NULL) {
        errno = EINVAL;
        return -1;
    }
    *jps_ptr = NULL;
    *jps_len = 0;
    *out_params = NULL;
    *out_count = 0;
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jail_ref < 0) {
        errno = EBADF;
        return -1;
    }
#else
    if (jail_ref <= 0) {
        errno = EINVAL;
        return -1;
    }
#endif
    if (input_params == NULL || params_count == 0) {
        errno = EINVAL;
        return -1;
    }
    if (params_count >= UINT_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    for (size_t pi = 0; pi < params_count; pi++) {
        if (input_params[pi] == NULL || input_params[pi][0] == '\0' ||
            strcmp(input_params[pi], "desc") == 0 ||
            strcmp(input_params[pi], "lastjid") == 0) {
            errno = EINVAL;
            return -1;
        }
        for (size_t previous = 0; previous < pi; previous++) {
            if (strcmp(input_params[pi], input_params[previous]) == 0) {
                errno = EINVAL;
                return -1;
            }
        }
        /* Reuse a requested jid as the selector instead of adding it twice. */
        if (strcmp(input_params[pi], ref_name) == 0) {
            ref_index = pi;
        }
    }
    total_params = params_count;
    if (ref_index == params_count) {
        total_params++;
    }

    jparams = calloc(total_params, sizeof(*jparams));
    if (jparams == NULL) {
        return -1;
    }
    jps_items = calloc(total_params, sizeof(*jps_items));
    if (jps_items == NULL) {
        saved_errno = errno;
        goto cleanup;
    }

    /* Init requested parameters and, if necessary, the selector. */
    for (size_t pi = 0; pi < total_params; pi++) {
        const char *name = pi < params_count ? input_params[pi] : ref_name;
        set_name(&jps_items[pi], name);
        jp_filled = pi + 1;
        if (jps_items[pi].name == NULL) {
            saved_errno = errno;
            snprintf(jps_items[pi].error, sizeof(jps_items[pi].error),
                     "Unable to allocate parameter name");
            goto cleanup;
        }
        if (jailparam_init(&jparams[pi], name) == -1) {
            saved_errno = errno;
            set_status(&jps_items[pi], false, JP_INIT);
            record_error(&jps_items[pi]);
            goto cleanup;
        }
        set_status(&jps_items[pi], true, JP_INIT);
        jp_inited++;
    }

    /* Import the borrowed FD or JID. Never close the caller's FD. */
    if (jailparam_import_raw(&jparams[ref_index], &jail_ref, sizeof(jail_ref)) == -1) {
        saved_errno = errno;
        set_status(&jps_items[ref_index], false, JP_IMPORT);
        record_error(&jps_items[ref_index]);
        goto cleanup;
    }
    set_status(&jps_items[ref_index], true, JP_IMPORT);

#ifdef ENABLE_JAILS_DESCRIPTORS
    int jid = jailparam_get(jparams, (unsigned int)total_params, JAIL_USE_DESC);
#else
    int jid = jailparam_get(jparams, (unsigned int)total_params, 0);
#endif
    if (jid == -1) {
        saved_errno = errno;
        for (size_t pi = 0; pi < total_params; pi++) {
            set_status(&jps_items[pi], false, JP_GET);
            record_error(&jps_items[pi]);
        }
        goto cleanup;
    }
    for (size_t pi = 0; pi < total_params; pi++) {
        set_status(&jps_items[pi], true, JP_GET);
    }

    /* The output length is known; zeroed fields make partial cleanup safe. */
    items = calloc(params_count, sizeof(*items));
    if (items == NULL) {
        saved_errno = errno;
        goto cleanup;
    }
    for (size_t pi = 0; pi < params_count; pi++) {
        items[pi].key = strdup(input_params[pi]);
        if (items[pi].key == NULL) {
            saved_errno = errno;
            snprintf(jps_items[pi].error, sizeof(jps_items[pi].error),
                     "Unable to allocate output parameter name");
            goto cleanup;
        }
        items[pi].value = jailparam_export(&jparams[pi]);
        if (items[pi].value == NULL) {
            saved_errno = errno;
            set_status(&jps_items[pi], false, JP_EXPORT);
            record_error(&jps_items[pi]);
            goto cleanup;
        }
        set_status(&jps_items[pi], true, JP_EXPORT);
    }
    *out_params = items;
    *out_count = params_count;
    items = NULL;
    rc = 0;

cleanup:
    if (jp_inited > 0) {
        jailparam_free(jparams, jp_inited);
    }
    free(jparams);
    if (items != NULL) {
        for (size_t pi = 0; pi < params_count; pi++) {
            free((void *)items[pi].key);
            free((void *)items[pi].value);
        }
        free(items);
    }
    *jps_ptr = jps_items;
    *jps_len = jp_filled;
    if (rc == -1) {
        errno = saved_errno;
    }
    return rc;
}

int jail_get_param(int jail_ref, const char *param_name,
                   struct JailParamStatusT **jps_ptr, size_t *jps_len,
                   JailParamOutT **out_param, size_t *out_count)
{
    const char *input_params[] = { param_name };

    return jail_get_params(jail_ref, input_params, 1,
                           jps_ptr, jps_len, out_param, out_count);
}
