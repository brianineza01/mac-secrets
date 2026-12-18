//go:build darwin

package audit

/*
#include <fcntl.h>
#include <string.h>
#include <libproc.h>
#include <sys/param.h>
#include <sys/proc_info.h>

// ms_proc_info returns 0 and fills path and ppid, or -1 if the process is gone
// or not ours to inspect.
static int ms_proc_info(int pid, char *path, int size, int *ppid) {
	struct proc_bsdshortinfo info;
	if (proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info)) != (int)sizeof(info)) {
		return -1;
	}
	*ppid = (int)info.pbsi_ppid;
	if (proc_pidpath(pid, path, (uint32_t)size) <= 0) {
		// No executable path (e.g. another user's process): fall back to the
		// short command name.
		strlcpy(path, info.pbsi_comm, (size_t)size);
	}
	return 0;
}

static int ms_fd_path(int fd, char *path) {
	return fcntl(fd, F_GETPATH, path);
}
*/
import "C"

import "unsafe"

func procInfo(pid int) (string, int, bool) {
	buf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	var ppid C.int
	if C.ms_proc_info(C.int(pid), (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)), &ppid) != 0 {
		return "", 0, false
	}
	return C.GoString((*C.char)(unsafe.Pointer(&buf[0]))), int(ppid), true
}

// fdPath is the file an open descriptor refers to (F_GETPATH), or "".
func fdPath(fd int) string {
	buf := make([]byte, C.MAXPATHLEN)
	if C.ms_fd_path(C.int(fd), (*C.char)(unsafe.Pointer(&buf[0]))) != 0 {
		return ""
	}
	return C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
}
