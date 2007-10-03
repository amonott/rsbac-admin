#!/bin/sh
if test -z $1
then echo Use: $0 user ; exit 1
fi
acl_grant_fd -mvr USER $1 FD :DEFAULT: /
