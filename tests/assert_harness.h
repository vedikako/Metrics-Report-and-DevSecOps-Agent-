#ifndef ASSERT_HARNESS_H
#define ASSERT_HARNESS_H

#include <stdio.h>
#include <string.h>

static int g_assert_fails = 0;

#define ASSERT_TRUE(cond)                                                      \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "ASSERT_TRUE failed: %s (%s:%d)\n", #cond,         \
                    __FILE__, __LINE__);                                       \
            g_assert_fails++;                                                  \
        }                                                                      \
    } while (0)

#define ASSERT_EQ_INT(a, b)                                                    \
    do {                                                                       \
        long assert_a_ = (long)(a);                                            \
        long assert_b_ = (long)(b);                                            \
        if (assert_a_ != assert_b_) {                                          \
            fprintf(stderr,                                                    \
                    "ASSERT_EQ_INT failed: %s=%ld %s=%ld (%s:%d)\n",           \
                    #a, assert_a_, #b, assert_b_, __FILE__, __LINE__);         \
            g_assert_fails++;                                                  \
        }                                                                      \
    } while (0)

#define ASSERT_STREQ(a, b)                                                     \
    do {                                                                       \
        const char *assert_sa_ = (a);                                          \
        const char *assert_sb_ = (b);                                          \
        if (assert_sa_ == NULL || assert_sb_ == NULL ||                        \
            strcmp(assert_sa_, assert_sb_) != 0) {                             \
            fprintf(stderr, "ASSERT_STREQ failed: %s:%d\n", __FILE__,          \
                    __LINE__);                                                 \
            g_assert_fails++;                                                  \
        }                                                                      \
    } while (0)

#endif
