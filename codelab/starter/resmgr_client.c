/*
 * Tiny client used only by the live resource-manager codelab image.
 * A successful open proves the allowed attachment is reachable over IPC.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/dev/codelab_allow";
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        int err = errno;
        printf("CLIENT_OPEN=DENIED path=%s pid=%d errno=%d (%s)\n",
               path, (int)getpid(), err, strerror(err));
        return EXIT_FAILURE;
    }
    printf("CLIENT_OPEN=ALLOW path=%s pid=%d\n", path, (int)getpid());
    close(fd);
    return EXIT_SUCCESS;
}
