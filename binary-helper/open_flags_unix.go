//go:build !windows

package main

import "syscall"

const noFollowOpenFlag = syscall.O_NOFOLLOW
