#define _POSIX_C_SOURCE 200809L
#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SAMPLE_LIMIT (1024 * 1024)
#define CHUNK_SIZE   65536

#define LOW_ENTROPY  5.0
#define TRACK_MAX    1024
#define PATH_BUF     4096

struct track {
    char   path[PATH_BUF];
    int    used;
    int    was_low;
    time_t jump_at;
};

static struct track tracked[TRACK_MAX];

static double entropy_from_counts(const size_t counts[256], size_t total)
{
    if (total == 0)
        return 0.0;

    double h = 0.0;
    for (size_t i = 0; i < 256; i++) {
        if (counts[i] == 0)
            continue;
        double p = (double)counts[i] / (double)total;
        h -= p * log2(p);
    }
    return h;
}

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    return entropy_from_counts(counts, len);
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return -1;

    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        close(fd);
        return -1;
    }

    size_t counts[256] = {0};
    size_t total = 0;
    uint8_t chunk[CHUNK_SIZE];

    while (total < SAMPLE_LIMIT) {
        size_t want = SAMPLE_LIMIT - total;
        if (want > CHUNK_SIZE)
            want = CHUNK_SIZE;

        ssize_t n = read(fd, chunk, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (n == 0)
            break;

        for (size_t i = 0; i < (size_t)n; i++)
            counts[chunk[i]]++;
        total += (size_t)n;
    }

    close(fd);

    double h = entropy_from_counts(counts, total);
    return (h >= threshold) ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t dirlen = strlen(dir);
    int needs_slash = (dirlen > 0 && dir[dirlen - 1] != '/');

    size_t stored = 0;
    struct dirent *ent;

    while (stored < max && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t size = dirlen + (needs_slash ? 1 : 0) + strlen(ent->d_name) + 1;
        char *full = malloc(size);
        if (full == NULL)
            break;

        snprintf(full, size, "%s%s%s", dir, needs_slash ? "/" : "", ent->d_name);

        if (looks_encrypted(full, threshold) == 1) {
            flagged[stored++] = full;
        } else {
            free(full);
        }
    }

    closedir(d);
    return stored;
}

static struct track *find_or_add(const char *path)
{
    if (strlen(path) >= PATH_BUF)
        return NULL;

    for (size_t i = 0; i < TRACK_MAX; i++) {
        if (tracked[i].used && strcmp(tracked[i].path, path) == 0)
            return &tracked[i];
    }

    for (size_t i = 0; i < TRACK_MAX; i++) {
        if (!tracked[i].used) {
            tracked[i].used = 1;
            tracked[i].was_low = 0;
            tracked[i].jump_at = 0;
            strcpy(tracked[i].path, path);
            return &tracked[i];
        }
    }

    return NULL;
}

int detect_burst(const char *dir, double threshold,
                 time_t window_secs, size_t min_files)
{
    if (dir == NULL || min_files == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t dirlen = strlen(dir);
    int needs_slash = (dirlen > 0 && dir[dirlen - 1] != '/');
    time_t now = time(NULL);
    size_t hits = 0;
    struct dirent *ent;

    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;

        size_t size = dirlen + (needs_slash ? 1 : 0) + strlen(ent->d_name) + 1;
        char *full = malloc(size);
        if (full == NULL)
            break;
        snprintf(full, size, "%s%s%s", dir, needs_slash ? "/" : "", ent->d_name);

        struct track *t = find_or_add(full);
        if (t != NULL) {
            int high_now = looks_encrypted(full, threshold);
            int low_now  = looks_encrypted(full, LOW_ENTROPY);

            if (high_now != -1 && low_now != -1) {
                if (t->was_low && high_now == 1)
                    t->jump_at = now;

                t->was_low = (low_now == 0);
            }

            if (t->jump_at != 0 && now - t->jump_at <= window_secs)
                hits++;
        }

        free(full);
    }

    closedir(d);
    return hits >= min_files ? 1 : 0;
}
