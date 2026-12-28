//go:build freebsd && cgo

#include "jail_freebsd.h"
#include <limits.h>

#ifdef ENABLE_JAILS_DESCRIPTORS
#include <unistd.h>
#endif

static void set_status(struct JailParamStatusT *s, bool status, int status_type){
    switch (status_type)
    {
    case INIT:
        s->init_status = status;
        break;
    case IMPORT:
        s->import_status = status;
        break;
    case EXPORT:
        s->export_status = status;
        break;
    case SET:
        s->param_set_status = status;
        break;
    case GET:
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
    set_status(s, init_status, INIT);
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
        LASTJID,
        JID,
        NAME,
        ADDR4,
        ADDR6,
#ifdef ENABLE_JAILS_DESCRIPTORS
        DESC,
#endif
        LS_PARAMS_COUNT
    };
    static const char *const ls_params_names[LS_PARAMS_COUNT] = {
        [LASTJID] = "lastjid",
        [JID]     = "jid",
        [NAME]    = "name",
        [ADDR4]   = "ip4.addr",
        [ADDR6]   = "ip6.addr",
#ifdef ENABLE_JAILS_DESCRIPTORS
        [DESC]    = "desc",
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

    if (jailparam_import_raw(&jailparams[LASTJID], &lastjid, sizeof(lastjid)) == -1) {
        saved_errno = errno;
        set_status(&jp_statuses[LASTJID], false, IMPORT);
        record_error(&jp_statuses[LASTJID]);
        goto cleanup;
    }

    set_import_status(&jp_statuses[LASTJID], true);

#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_import_raw(&jailparams[DESC], &fd, sizeof(fd)) == -1){
        saved_errno = errno;
        set_status(&jp_statuses[DESC], false, IMPORT);
        record_error(&jp_statuses[DESC]);
        goto cleanup;
    }
    set_import_status(&jp_statuses[DESC], true);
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
                set_status(&jp_statuses[pi], false, GET);
                record_error(&jp_statuses[pi]);
            }
            goto cleanup;
        }
        for (size_t pi = 0; pi < LS_PARAMS_COUNT; pi++){
            set_status(&jp_statuses[pi], true, GET);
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
        for (enum LsParams pi = NAME; pi <= ADDR6; pi++) {
            char *exported_param = jailparam_export(&jailparams[pi]);
            if (exported_param == NULL) {
                saved_errno = errno;
                set_status(&jp_statuses[pi], false, EXPORT);
                record_error(&jp_statuses[pi]);
                goto cleanup;
            }
            set_export_status(&jp_statuses[pi], true);
            switch (pi)
            {
            case NAME:
                items[current].name = exported_param;
                break;
            case ADDR4:
                items[current].ip4 = exported_param;
                break;
            case ADDR6:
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
int jail_create(struct JailParamInputT **input_params, size_t params_count,
                    int *created_jail_id, int *created_jail_fd,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#else
int jail_create(struct JailParamInputT **input_params, size_t params_count,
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
            set_status(&jps_items[pi], false, IMPORT);
            record_error(&jps_items[pi]);
            rc = -1;
            goto cleanup;
        }
        set_status(&jps_items[pi], true, IMPORT);
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_import_raw(&jparams[desc_index], &fd, sizeof(fd)) == -1){
        saved_errno = errno;
        set_status(&jps_items[desc_index], false, IMPORT);
        record_error(&jps_items[desc_index]);
        rc = -1;
        goto cleanup;
    }
    set_status(&jps_items[desc_index], true, IMPORT);
    params_count++;
#endif
    /* Set Params */
    int jid = jailparam_set(jparams, (unsigned int)params_count, flags);
    if (jid == -1){
        saved_errno = errno;
        /* The set error describes the entire batch. */
        for (size_t pi = 0; pi < params_count; pi++) {
            set_status(&jps_items[pi], false, SET);
            record_error(&jps_items[pi]);
        }
        goto cleanup;
    }
    for (size_t pi = 0; pi < params_count; pi++) {
        set_status(&jps_items[pi], true, SET);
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
int jail_update(struct JailParamInputT **input_params, size_t params_count,
                    int *updated_jail_id, int jail_fd,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#else
int jail_update(struct JailParamInputT **input_params, size_t params_count,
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
            set_status(&jps_items[pi], false, IMPORT);
            record_error(&jps_items[pi]);
            rc = -1;
            goto cleanup;
        }
        set_status(&jps_items[pi], true, IMPORT);
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_import_raw(&jparams[desc_index], &jail_fd, sizeof(jail_fd)) == -1){
        saved_errno = errno;
        set_status(&jps_items[desc_index], false, IMPORT);
        record_error(&jps_items[desc_index]);
        rc = -1;
        goto cleanup;
    }
    set_status(&jps_items[desc_index], true, IMPORT);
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
        set_status(&jps_items[pi], true, SET);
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
int jail_create_or_update(struct JailParamInputT **input_params, size_t params_count,
                    int *result_jail_id, int *result_jail_fd,
                    struct JailParamStatusT **jps_ptr, size_t *jps_len)
#else
int jail_create_or_update(struct JailParamInputT **input_params, size_t params_count,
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
            set_status(&jps_items[pi], false, IMPORT);
            record_error(&jps_items[pi]);
            rc = -1;
            goto cleanup;
        }
        set_status(&jps_items[pi], true, IMPORT);
    }
#ifdef ENABLE_JAILS_DESCRIPTORS
    if (jailparam_import_raw(&jparams[desc_index], &fd, sizeof(fd)) == -1){
        saved_errno = errno;
        set_status(&jps_items[desc_index], false, IMPORT);
        record_error(&jps_items[desc_index]);
        rc = -1;
        goto cleanup;
    }
    set_status(&jps_items[desc_index], true, IMPORT);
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
        set_status(&jps_items[pi], true, SET);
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

    struct JailParamInputT param = {
        .key = key,
        .value = value,
    };
    struct JailParamInputT *params[] = { &param };

    return jail_update(params, 1, updated_jail_id, jail_ref,
                       jps_ptr, jps_len);
#else
    if (jail_ref <= 0) {
        errno = EINVAL;
        return -1;
    }

    char jid_text[sizeof(int) * CHAR_BIT + 1];
    snprintf(jid_text, sizeof(jid_text), "%d", jail_ref);

    struct JailParamInputT target = {
        .key = "jid",
        .value = jid_text,
    };
    struct JailParamInputT param = {
        .key = key,
        .value = value,
    };
    struct JailParamInputT *params[] = { &target, &param };

    return jail_update(params, 2, updated_jail_id,
                       jps_ptr, jps_len);
#endif
}
