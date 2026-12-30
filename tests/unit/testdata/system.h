/* Native declarations replacing only the unavailable FreeBSD system headers. */
#define JAIL_ERRMSGLEN 1024
int jail_remove(int);
int jail_remove_jd(int);
int jail_getid(const char *);
char *jail_getname(int);
