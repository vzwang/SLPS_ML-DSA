#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif

/* Use only the SLPS include directory supplied by the build command. */
#include <params.h>
#include <slps.h>
#include <slps_packing.h>
#include <fips202.h>

/* Explicit delegation warrant used by the examples and benchmark inputs. */
static const uint8_t g_warrant[] = "SLPS warrant: delegate signing";

extern unsigned long long slps_rej_user_sign;
extern unsigned long long slps_rej_authorize;
extern unsigned long long slps_rej_agent_sign;

static int64_t now_ns(void)
{
#ifdef _WIN32
    LARGE_INTEGER freq, counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return (int64_t)(counter.QuadPart / freq.QuadPart) * 1000000000LL
         + (int64_t)((counter.QuadPart % freq.QuadPart) * 1000000000LL / freq.QuadPart);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(1);
    }
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
#endif
}

static void derive(uint8_t out[SEEDBYTES], const uint8_t master[SEEDBYTES], const char *tag)
{
    keccak_state st;
    shake256_init(&st);
    shake256_absorb(&st, master, SEEDBYTES);
    shake256_absorb(&st, (const uint8_t *)tag, strlen(tag));
    shake256_finalize(&st);
    shake256_squeeze(out, SEEDBYTES, &st);
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

static int parse_master(char *line, uint8_t master[SEEDBYTES])
{
    char *p = line;
    size_t n;
    unsigned int i;
    while (*p && isspace((unsigned char)*p)) p++;
    if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB &&
        (unsigned char)p[2] == 0xBF)
        p += 3;
    n = strcspn(p, " \t\r\n");
    if (n != 64) return -1;
    for (i = 0; i < SEEDBYTES; ++i) {
        int hi = hex_value(p[2 * i]);
        int lo = hex_value(p[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        master[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

typedef struct {
    int64_t ns[9];
    int64_t total_ns;
    unsigned int rej[3];
    int fail;
} stat_t;

static const uint8_t g_msg[SEEDBYTES] = {
    0xD5, 0xC2, 0x93, 0xCE, 0x6B, 0xDE, 0xD2, 0x1E,
    0x3A, 0xAD, 0x35, 0x61, 0x00, 0xCA, 0x8D, 0x6E,
    0x42, 0xE3, 0x94, 0x50, 0xCB, 0x1C, 0x43, 0x5B,
    0x7D, 0xD8, 0x02, 0xEA, 0x43, 0x74, 0x65, 0x32
};

static void run_once(const uint8_t master[SEEDBYTES], stat_t *st)
{
    uint8_t params[SLPS_PARAMSBYTES];
    uint8_t pkp[SLPS_PKIDBYTES], skp[SLPS_SKIDBYTES];
    uint8_t pka[SLPS_PKIDBYTES], ska[SLPS_SKIDBYTES];
    uint8_t seed_p[SEEDBYTES], seed_a[SEEDBYTES];
    uint8_t rnd[SEEDBYTES], rnd_p[SEEDBYTES], rnd_a[SEEDBYTES];
    uint8_t t_idp[SLPS_TIDPBYTES + sizeof(g_warrant) - 1];
    size_t t_idp_len = 0;
    uint8_t user_sig[SLPS_USERSIGBYTES], agent_sig[SLPS_SIGBYTES];
    uint8_t idp[SEEDBYTES], ida[SEEDBYTES];
    int r;
    int64_t t0, t1, t2;

    memset(st, 0, sizeof(*st));
    memset(idp, 0x01, SEEDBYTES);
    memset(ida, 0x02, SEEDBYTES);
    derive(seed_p, master, "SLPS.seed_P");
    derive(seed_a, master, "SLPS.seed_A");
    derive(rnd, master, "SLPS.rnd");
    derive(rnd_p, master, "SLPS.rnd_P");
    derive(rnd_a, master, "SLPS.rnd_A");

    slps_rej_user_sign = 0;
    slps_rej_authorize = 0;
    slps_rej_agent_sign = 0;
    t0 = now_ns();

    t1 = now_ns();
    r = slps_setup(params, master);
    t2 = now_ns();
    st->ns[0] = t2 - t1;
    if (r != 0) st->fail |= 1;

    t1 = now_ns();
    r = slps_user_key_gen(pkp, skp, params, idp, seed_p);
    t2 = now_ns();
    st->ns[1] = t2 - t1;
    if (r != 0) st->fail |= 2;

    t1 = now_ns();
    r = slps_user_key_gen(pka, ska, params, ida, seed_a);
    t2 = now_ns();
    st->ns[2] = t2 - t1;
    if (r != 0) st->fail |= 4;

    t1 = now_ns();
    r = slps_user_sign(user_sig, g_msg, SEEDBYTES, params, skp, rnd);
    t2 = now_ns();
    st->ns[3] = t2 - t1;
    st->rej[0] = (unsigned int)slps_rej_user_sign;
    if (r != 0) st->fail |= 8;

    t1 = now_ns();
    r = slps_user_verify(g_msg, SEEDBYTES, user_sig, params, pkp);
    t2 = now_ns();
    st->ns[4] = t2 - t1;
    if (r != 0) st->fail |= 16;

    t1 = now_ns();
    r = slps_principal_authorize_agent(t_idp, sizeof(t_idp), &t_idp_len, params, skp, idp, ida, pka,
                                     g_warrant, sizeof(g_warrant) - 1, rnd_p);
    t2 = now_ns();
    st->ns[5] = t2 - t1;
    st->rej[1] = (unsigned int)slps_rej_authorize;
    if (r != 0) st->fail |= 32;

    t1 = now_ns();
    r = slps_credential_verify(t_idp, t_idp_len, params, pkp, pka, idp, ida);
    t2 = now_ns();
    st->ns[6] = t2 - t1;
    if (r != 0) st->fail |= 64;

    t1 = now_ns();
    r = slps_agent_sign(agent_sig, g_msg, SEEDBYTES, params, t_idp, t_idp_len, pkp, ska, rnd_a);
    t2 = now_ns();
    st->ns[7] = t2 - t1;
    st->rej[2] = (unsigned int)slps_rej_agent_sign;
    if (r != 0) st->fail |= 128;

    t1 = now_ns();
    r = slps_agent_verify(g_msg, SEEDBYTES, agent_sig, params, pkp, pka, ida, idp);
    t2 = now_ns();
    st->ns[8] = t2 - t1;
    if (r != 0) st->fail |= 256;
    st->total_ns = now_ns() - t0;
}

typedef struct {
    uint64_t ns[9], total_ns, rej[3];
    unsigned int max_rej[3];
    unsigned long long runs, failed, over_threshold;
} aggregate_t;

static void add_stat(aggregate_t *a, const stat_t *st)
{
    int over = 0;
    a->runs++;
    a->total_ns += st->total_ns;
    for (int j = 0; j < 9; ++j) a->ns[j] += st->ns[j];
    for (int j = 0; j < 3; ++j) {
        a->rej[j] += st->rej[j];
        if (st->rej[j] > a->max_rej[j]) a->max_rej[j] = st->rej[j];
        if (st->rej[j] > 3) over = 1;
    }
    a->failed += st->fail != 0;
    a->over_threshold += over;
}

static void write_header(FILE *fp)
{
    fprintf(fp, "level,seed_count,repetitions_per_seed,runs,total_us,setup_us,"
            "user_keygen_principal_us,user_keygen_agent_us,user_sign_us,"
            "user_verify_us,authorize_us,credential_verify_us,agent_sign_us,"
            "agent_verify_us,avg_iterations_user_sign,avg_iterations_authorize,"
            "avg_iterations_agent_sign,max_iterations_user_sign,"
            "max_iterations_authorize,max_iterations_agent_sign,failed_runs,"
            "runs_over_iteration_threshold\n");
}

static void write_summary(FILE *fp, const aggregate_t *a, int seeds, int reps)
{
    fprintf(fp, "%d,%d,%d,%llu,%.6f", DILITHIUM_MODE, seeds, reps,
            a->runs, (double)a->total_ns / a->runs / 1000.0);
    for (int j = 0; j < 9; ++j)
        fprintf(fp, ",%.6f", (double)a->ns[j] / a->runs / 1000.0);
    for (int j = 0; j < 3; ++j)
        fprintf(fp, ",%.6f", (double)a->rej[j] / a->runs);
    fprintf(fp, ",%u,%u,%u,%llu,%llu\n", a->max_rej[0], a->max_rej[1],
            a->max_rej[2], a->failed, a->over_threshold);
}

static FILE *open_result(const char *prefix, const char *suffix)
{
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s-%s", prefix, suffix);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        fprintf(stderr, "output path too long\n");
        exit(1);
    }
    FILE *fp = fopen(path, "w");
    if (!fp) { perror(path); exit(1); }
    return fp;
}

int main(int argc, char **argv)
{
    FILE *input, *per_seed, *summary, *raw;
    char line[256], *end;
    uint8_t masters[100][SEEDBYTES];
    int seeds = 0, input_line = 0;
    aggregate_t all = {0};
    long parsed_reps;

    if (argc != 4) {
        fprintf(stderr, "usage: slps_bench_hex <rand_hex_file> <reps> <output_prefix>\n");
        return 2;
    }
    errno = 0;
    parsed_reps = strtol(argv[2], &end, 10);
    if (errno || *end || parsed_reps < 1 || parsed_reps > INT_MAX) {
        fprintf(stderr, "reps must be a positive integer\n");
        return 2;
    }
    int reps = (int)parsed_reps;
    input = fopen(argv[1], "r");
    if (!input) { perror(argv[1]); return 1; }
    while (fgets(line, sizeof(line), input)) {
        input_line++;
        if (seeds >= 100 || parse_master(line, masters[seeds]) != 0) {
            fprintf(stderr, "invalid seed on line %d\n", input_line);
            fclose(input);
            return 1;
        }
        for (int i = 0; i < seeds; ++i) {
            if (!memcmp(masters[i], masters[seeds], SEEDBYTES)) {
                fprintf(stderr, "duplicate seed on line %d\n", input_line);
                fclose(input);
                return 1;
            }
        }
        seeds++;
    }
    if (ferror(input)) { perror("read seeds"); fclose(input); return 1; }
    fclose(input);
    if (seeds != 100) {
        fprintf(stderr, "expected 100 seeds, got %d\n", seeds);
        return 1;
    }
    per_seed = open_result(argv[3], "per-seed.csv");
    summary = open_result(argv[3], "summary.csv");
    raw = open_result(argv[3], "runs.csv");
    fprintf(per_seed, "seed_number,seed_hex,");
    write_header(per_seed);
    write_header(summary);
    fprintf(raw, "level,seed_number,repetition,total_ns,setup_ns,"
            "user_keygen_principal_ns,user_keygen_agent_ns,user_sign_ns,"
            "user_verify_ns,authorize_ns,credential_verify_ns,agent_sign_ns,"
            "agent_verify_ns,iterations_user_sign,iterations_authorize,"
            "iterations_agent_sign,failmask\n");

    fprintf(stderr, "level=%d K=%d L=%d seeds=%d reps=%d warmup_per_seed=10\n",
            DILITHIUM_MODE, K, L, seeds, reps);
    for (int i = 0; i < seeds; ++i) {
        aggregate_t a = {0};
        for (int k = 0; k < 10; ++k) {
            stat_t st;
            run_once(masters[i], &st); /* Excluded from all measured totals. */
        }
        for (int k = 0; k < reps; ++k) {
            stat_t st;
            run_once(masters[i], &st);
            add_stat(&a, &st);
            add_stat(&all, &st);
            fprintf(raw, "%d,%d,%d,%lld", DILITHIUM_MODE, i + 1, k + 1,
                    (long long)st.total_ns);
            for (int j = 0; j < 9; ++j) fprintf(raw, ",%lld", (long long)st.ns[j]);
            fprintf(raw, ",%u,%u,%u,%d\n", st.rej[0], st.rej[1], st.rej[2], st.fail);
        }
        fprintf(per_seed, "%d,", i + 1);
        for (int j = 0; j < SEEDBYTES; ++j) fprintf(per_seed, "%02X", masters[i][j]);
        fprintf(per_seed, ",");
        write_summary(per_seed, &a, 1, reps);
        fflush(per_seed);
        if ((i + 1) % 10 == 0) {
            fprintf(stderr, "level=%d seeds=%d/100 runs=%llu failed=%llu\n",
                    DILITHIUM_MODE, i + 1, all.runs, all.failed);
            fflush(stderr);
        }
    }
    write_summary(summary, &all, seeds, reps);
    write_header(stdout);
    write_summary(stdout, &all, seeds, reps);
    int bad_output = ferror(raw) || ferror(summary) || ferror(per_seed);
    if (fclose(raw) != 0) bad_output = 1;
    if (fclose(summary) != 0) bad_output = 1;
    if (fclose(per_seed) != 0) bad_output = 1;
    if (bad_output) { fprintf(stderr, "result write failed\n"); return 1; }
    return all.failed ? 1 : 0;
}
