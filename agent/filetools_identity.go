package agent

import "sync/atomic"

// File tool identity. The confined file tools (filetools.go) and the ingest tools
// open the paths the agent names inside the server process, which is root in the
// Docker image. With the executor privilege drop active (server/execpriv.go) the
// server sets the executor identity here, and each of those calls then reaches the
// file system as that uid and gid, with that gid as its only group: the kernel
// checks every open, create and directory read against the executor's rights, the
// rights of the agent's shell, on top of the os.Root confinement. Linux only; see
// filetools_identity_linux.go.

// FileToolIdentity is the uid and gid the file tools access files as.
type FileToolIdentity struct{ UID, GID uint32 }

var fileToolIdentity atomic.Pointer[FileToolIdentity]

// SetFileToolIdentity sets the identity of the file tools; nil restores the
// server's own identity.
func SetFileToolIdentity(id *FileToolIdentity) { fileToolIdentity.Store(id) }

// FileToolIdentitySupported reports whether the file tools can run as another
// identity on this platform.
func FileToolIdentitySupported() bool { return fileIdentitySupported }

// RunAsFileToolIdentity runs fn with the file tool identity, or directly when none
// is set. When it returns an error, fn did not run.
func RunAsFileToolIdentity(fn func()) error {
	id := fileToolIdentity.Load()
	if id == nil {
		fn()
		return nil
	}
	return runWithFileIdentity(*id, fn)
}

var fileToolIdentityFor atomic.Pointer[func(dir string) (*FileToolIdentity, error)]

// SetFileToolIdentityFor sets the function that names the identity the file tools use
// for a run whose working directory is dir: the execution scope of the run
// (server/execscope.go). It returns nil for a directory that has no scope, which keeps
// the identity of SetFileToolIdentity, and an error for one whose scope cannot be
// determined. nil removes the hook.
func SetFileToolIdentityFor(f func(dir string) (*FileToolIdentity, error)) {
	if f == nil {
		fileToolIdentityFor.Store(nil)
		return
	}
	fileToolIdentityFor.Store(&f)
}

// RunAsFileToolIdentityIn is RunAsFileToolIdentity for a run whose working directory
// is dir: the file tools of a session reach the file system as that session's
// scope. When the scope cannot be determined it returns the error and fn does not
// run, so a run never gets the shared identity by mistake.
func RunAsFileToolIdentityIn(dir string, fn func()) error {
	if hook := fileToolIdentityFor.Load(); hook != nil {
		id, err := (*hook)(dir)
		if err != nil {
			return err
		}
		if id != nil {
			return runWithFileIdentity(*id, fn)
		}
	}
	return RunAsFileToolIdentity(fn)
}
