#include "jail_freebsd.h"
enum MockMode { MOCK_OK, MOCK_SET_ERROR, MOCK_GET_ERROR, MOCK_EXPORT_ERROR,
                MOCK_LIST_EMPTY, MOCK_LIST_ERROR, MOCK_ERRNO_ONLY };
enum MockCall { MOCK_NONE, MOCK_CREATE, MOCK_UPDATE, MOCK_UPSERT, MOCK_UPDATE_PARAM,
                MOCK_GET_PARAMS, MOCK_GET_PARAM, MOCK_LIST, MOCK_REMOVE, MOCK_REMOVE_FD,
                MOCK_GET_ID, MOCK_GET_NAME };
struct MockState {
    int calls, call, ref, count, statuses_freed;
    int list_fd[2];
    char keys[8][128], values[8][128];
    int nulls[8];
};
extern struct MockState mock_state;
void mock_reset(int mode);
