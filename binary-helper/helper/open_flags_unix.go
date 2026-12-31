//go:build !windows

package helper

import "syscall"

const noFollowOpenFlag = syscall.O_NOFOLLOW
