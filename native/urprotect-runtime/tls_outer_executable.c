#include <stdint.h>
#include <stdio.h>

#if defined(TLS_OUTER_LOCAL_EXEC)
__thread volatile int32_t urp_tls_value = 43;
__attribute__((noinline, used, visibility("default")))
int32_t urp_entry(void)
{
    return urp_tls_value;
}
#elif defined(TLS_OUTER_INITIAL_EXEC)
__thread volatile int32_t urp_tls_value __attribute__((visibility("hidden")))
    __attribute__((tls_model("initial-exec"))) = 43;
__attribute__((noinline, used, visibility("default")))
int32_t urp_entry(void)
{
    return urp_tls_value;
}
#elif defined(TLS_OUTER_GENERAL_DYNAMIC)
__thread volatile int32_t urp_tls_value
    __attribute__((tls_model("global-dynamic"))) = 43;
__attribute__((noinline, used, visibility("default")))
int32_t urp_entry(void)
{
    return urp_tls_value;
}
#else
extern int32_t urp_entry(void);
#endif

extern int32_t tls_outer_path_anchor(void);

int main(void)
{
    const int32_t value = urp_entry();
    const int32_t path_anchor = tls_outer_path_anchor();
    if (printf("TLS:%d\n", (int)value) < 0) {
        return 92;
    }
    return value == 43 && value == path_anchor ? 0 : 91;
}
