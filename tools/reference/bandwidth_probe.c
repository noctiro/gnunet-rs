/* Standalone comparison client. Link only to the unmodified official C library. */
#include <gnunet_util_lib.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <arpa/inet.h>

#define LENGTH(a) (sizeof(a) / sizeof((a)[0]))
#define RATE(v) GNUNET_BANDWIDTH_value_init(v)

static void tracker_cases(uint32_t rate, uint32_t carry)
{
    struct GNUNET_BANDWIDTH_Tracker t = {0};
    GNUNET_TIME_set_offset(0);
    GNUNET_BANDWIDTH_tracker_init(&t, NULL, NULL, RATE(rate), carry);
    printf("begin %u %u\n", rate, carry);
    printf("charge %d\n", GNUNET_BANDWIDTH_tracker_consume(&t, 12));
    printf("refund %d\n", GNUNET_BANDWIDTH_tracker_consume(&t, -2));
    printf("charge %d\n", GNUNET_BANDWIDTH_tracker_consume(&t, 0));
    printf("available %" PRId64 "\n", GNUNET_BANDWIDTH_tracker_get_available(&t));
    printf("delay %" PRIu64 "\n", GNUNET_BANDWIDTH_tracker_get_delay(&t, 4).rel_value_us);
    GNUNET_TIME_set_offset(1000000);
    printf("available %" PRId64 "\n", GNUNET_BANDWIDTH_tracker_get_available(&t));
    GNUNET_TIME_set_offset(3000000);
    GNUNET_BANDWIDTH_tracker_update_quota(&t, RATE(10));
    printf("available %" PRId64 "\n", GNUNET_BANDWIDTH_tracker_get_available(&t));
    GNUNET_TIME_set_offset(10003000000LL);
    printf("charge %d\n", GNUNET_BANDWIDTH_tracker_consume(&t, 70000));
    printf("available %" PRId64 "\n", GNUNET_BANDWIDTH_tracker_get_available(&t));
    printf("refund %d\n", GNUNET_BANDWIDTH_tracker_consume(&t, -70000));
    printf("charge %d\n", GNUNET_BANDWIDTH_tracker_consume(&t, 70000));
    printf("available %" PRId64 "\n", GNUNET_BANDWIDTH_tracker_get_available(&t));
    GNUNET_TIME_set_offset(20003000000LL);
    printf("available %" PRId64 "\n", GNUNET_BANDWIDTH_tracker_get_available(&t));
    printf("delay %" PRIu64 "\n", GNUNET_BANDWIDTH_tracker_get_delay(&t, 99999).rel_value_us);
    GNUNET_BANDWIDTH_tracker_update_quota(&t, RATE(0));
    printf("available %" PRId64 "\n", GNUNET_BANDWIDTH_tracker_get_available(&t));
    printf("delay %" PRIu64 "\n", GNUNET_BANDWIDTH_tracker_get_delay(&t, 0).rel_value_us);
    GNUNET_BANDWIDTH_tracker_notification_stop(&t);
    GNUNET_TIME_set_offset(0);
}


static struct GNUNET_BANDWIDTH_Tracker watched;
static unsigned notices;
static unsigned changes;
static unsigned stage;

static void observe(void *cls) {
    unsigned *n=cls;
    ++*n;
}

static void checkpoint(void *cls) {
    (void) cls;
    printf("notices %u %u\n", stage, notices);
    switch (stage++) {
    case 0:
        GNUNET_BANDWIDTH_tracker_init2(&watched, &observe, &changes, RATE(100000), 0, &observe, &notices);
        /* Replace the initial zero delay with one roughly twenty seconds away. */
        GNUNET_BANDWIDTH_tracker_consume(&watched, 2000000);
        break;
    case 1:
        GNUNET_BANDWIDTH_tracker_update_quota(&watched, RATE(20000000));
        if (changes!=1) exit(7);
        break;
    case 2:
        /* Asking for the balance alone does not rearm a notice. */
        (void) GNUNET_BANDWIDTH_tracker_get_available(&watched);
        break;
    case 3:
        GNUNET_BANDWIDTH_tracker_consume(&watched, 0);
        break;
    case 4:
        GNUNET_BANDWIDTH_tracker_consume(&watched, 0);
        GNUNET_BANDWIDTH_tracker_notification_stop(&watched);
        GNUNET_BANDWIDTH_tracker_update_quota(&watched, RATE(100000));
        if (changes!=1) exit(8);
        break;
    default:
        return;
    }
    GNUNET_SCHEDULER_add_delayed((struct GNUNET_TIME_Relative){ .rel_value_us=10000 }, &checkpoint, NULL);
}

int main(void)
{
    const uint32_t rates[] = {0, 1, 3, 10, 255, 65536, 1000000, UINT32_MAX};
    const uint64_t intervals[] = {0, 1, 499999, 500000, 1000000, 1234567, 1000000000};
    const uint64_t sizes[] = {0, 1, 2, 1024, 1000000};
    const uint32_t quotas[] = {0, 1, 3, 10, 20};
    const uint32_t carries[] = {0, 1, 8000, 30000};
    for (size_t i=0; i<LENGTH(rates); i++) {
        struct GNUNET_BANDWIDTH_Value32NBO a=RATE(rates[i]);
        for (size_t j=0; j<LENGTH(rates); j++) {
            struct GNUNET_BANDWIDTH_Value32NBO b=RATE(rates[j]);
            printf("rates %u %u %u %u %u\n", rates[i], rates[j],
                ntohl(GNUNET_BANDWIDTH_value_min(a,b).value__),
                ntohl(GNUNET_BANDWIDTH_value_max(a,b).value__),
                ntohl(GNUNET_BANDWIDTH_value_sum(a,b).value__));
        }
        for (size_t j=0; j<LENGTH(intervals); j++) {
            struct GNUNET_TIME_Relative delta={ .rel_value_us=intervals[j] };
            printf("credit %u %" PRIu64 " %" PRIu64 "\n", rates[i], intervals[j],
                GNUNET_BANDWIDTH_value_get_available_until(a,delta));
        }
        for (size_t j=0; j<LENGTH(sizes); j++) {
            printf("wait %u %" PRIu64 " %" PRIu64 "\n", rates[i], sizes[j],
                GNUNET_BANDWIDTH_value_get_delay_for(a,sizes[j]).rel_value_us);
        }
    }
    for(size_t i=0; i<LENGTH(quotas); i++)
        for(size_t j=0; j<LENGTH(carries); j++)
            tracker_cases(quotas[i], carries[j]);
    GNUNET_SCHEDULER_run(&checkpoint,NULL);
    return 0;
}
