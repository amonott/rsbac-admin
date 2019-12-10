/*
 * res_getname.c: Getname functions for the RES module.
 *
 * Author and Copyright (C) 1999-2005 Amon Ott (ao@rsbac.org)
 *
 *      This program is free software; you can redistribute it and/or
 *      modify it under the terms of the GNU General Public License as
 *      published by the Free Software Foundation, version 2.
 *
 * Last modified 22/10/2002.
 */

#ifndef __KERNEL__

#include <rsbac/getname.h>
#include <rsbac/res_getname.h>
#include <rsbac/helpers.h>
#include <rsbac/error.h>

#include <string.h>

static char res_list[RLIM_NLIMITS + 2][11] = {
	"cpu",
	"fsize",
	"data",
	"stack",
	"core",
	"rss",
	"nproc",
	"nofile",
	"memlock",
	"as",
	"locks",
        "sigpending",
        "msgqueue",
        "nice",
        "rtprio",
        "rttime",
        "unknown",
        "unknown"
};

char *get_res_name(char *name, u_int value)
{
	if (!name)
		return (NULL);
	if (value >= RLIM_NLIMITS)
		strcpy(name, "ERROR!");
	else
		strcpy(name, res_list[value]);
	return (name);
};

int get_res_nr(const char *name)
{
	int i;

	if (!name)
		return RSBAC_RES_NONE;
	for (i = 0; i < RLIM_NLIMITS; i++) {
		if (!strcmp(name, res_list[i])) {
			return (i);
		}
	}
	return RSBAC_RES_NONE;
};

#endif
