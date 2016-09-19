/*************************************************** */
/* Rule Set Based Access Control                     */
/*                                                   */
/* Author and (c) 1999-2014: Amon Ott <ao@rsbac.org> */
/*                                                   */
/* Last modified: 16/Oct/2014                        */
/*************************************************** */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <pwd.h>
#include <time.h>
#include <rsbac/types.h>
#include <rsbac/aci_data_structures.h>
#include <rsbac/getname.h>
#include <rsbac/acl_getname.h>
#include <rsbac/syscalls.h>
#include <rsbac/error.h>
#include <rsbac/helpers.h>
#include "nls.h"
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#define NR_ENTRIES 50
#define GRANT_PROG "acl_grant"
#define ROOM 10

int verbose=0;
int recurse=0;
int printall=0;
int backup=0;
int numdev = 0;
int nonumeric = 0;
u_int scripting=0;
rsbac_list_ta_number_t ta_number = 0;
union rsbac_attribute_value_t value;
enum rsbac_target_t target;
char * target_n;
enum rsbac_attribute_t attr;
char * progname;
int alluser = 0;
int alldev = 0;

void use(void)
    {
      printf(gettext("%s (RSBAC %s)\n***\n"), progname, VERSION);
      printf(gettext("Use: %s [switches] target-type file/dir/scdname(s)\n"), progname);  
      printf(gettext(" -h = this help, -- = no more flags,\n"));
      printf(gettext(" -v = verbose, -r = recurse into subdirs,\n"));
      printf(gettext(" -p = print right names, -b = backup mode\n"));
      printf(gettext(" -z = do not also try numeric username as uid\n"));
      printf(gettext(" -d = numeric device specification ({b|c}major[:minor])\n"));
      printf(gettext(" -D = process all existing device acls,\n"));
      printf(gettext(" -a = process all users,\n"));
      printf(gettext(" -n = list valid SCD names,\n"));
      printf(gettext(" -s = scripting mode,\n"));
      printf(gettext(" -N ta = transaction number (default = value of RSBAC_TA, if set, or 0)\n"));
      printf(gettext("  target-type = FILE, DIR, FIFO, SYMLINK, DEV, IPC, SCD, USER, PROCESS, NETDEV,\n"));
      printf(gettext("                NETTEMP_NT, NETTEMP, NETOBJ or FD\n"));
      printf(gettext("  (FD: let %s decide between FILE, DIR, FIFO and SYMLINK, no DEV),\n"), progname);
      printf(gettext("  (IPC, USER, PROCESS: only :DEFAULT:\n"));
      printf(gettext("  (NETTEMP: no :DEFAULT:\n"));
      printf(gettext("- Use name :DEFAULT: for default ACL\n"));
    }

int process(char * name, struct rsbac_dev_desc_t * desc_p, rsbac_uid_t uid)
  {
    int res = 0;
    char tmp1[RSBAC_MAXNAMELEN], tmp2[RSBAC_MAXNAMELEN];
    struct stat buf;
    char * i_name = NULL;
    struct rsbac_acl_entry_t entry_array[NR_ENTRIES];
    rsbac_time_t ttl_array[NR_ENTRIES];
    union rsbac_target_id_t tid;

    if(name && !strcmp(name,":DEFAULT:"))
      {
        switch(target)
          {
            case T_FILE:
            case T_DIR:
            case T_FIFO:
            case T_SYMLINK:
            case T_FD:
              i_name = NULL;
              break;

            case T_DEV:
              if(numdev)
                tid.dev = RSBAC_ZERO_DEV_DESC;
              else
                i_name = NULL;
              break;

            case T_IPC:
              tid.ipc.type = I_none;
              break;
            case T_SCD:
              tid.scd = AST_none;
              break;
            case T_USER:
              tid.user = RSBAC_NO_USER;
              break;
            case T_PROCESS:
              tid.process = 0;
              break;
            case T_GROUP:
              tid.group = RSBAC_NO_GROUP;
              break;
            case T_NETDEV:
              tid.netdev[0] = 0;
              break;
            case T_NETTEMP_NT:
              tid.nettemp = 0;
              break;
            case T_NETOBJ:
              tid.netobj.sock_p = NULL;
              tid.netobj.local_addr = NULL;
              tid.netobj.local_len = 0;
              tid.netobj.remote_addr = NULL;
              tid.netobj.remote_len = 0;
              break;

            default:
              fprintf(stderr, gettext("Invalid target %u for %s, skipped!\n"),
                      target, name);
              return(1);
          }
      }
    else
      {
        switch(target)
          {
            case T_FILE:
            case T_DIR:
            case T_FIFO:
            case T_SYMLINK:
            case T_FD:
              i_name = name;
              break;

            case T_DEV:
              if(numdev)
                {
                  if(desc_p)
                    tid.dev = *desc_p;
                  else
                  if(strtodevdesc(name, &tid.dev))
                    {
                      fprintf(stderr, gettext("%s is no valid device specification, skipped\n"),
                              name);
                      return(1);
                    }
                }
              else
                i_name = name;
              break;

            case T_SCD:
              tid.scd = get_acl_scd_type_nr(name);
              if((tid.scd == ST_none) || (tid.scd == AST_none))
                {
                  fprintf(stderr, gettext("%s is no valid SCD name, skipped\n"),
                           name);
                  return(1);
                }
              break;
            case T_USER:
              if(name) {
                if(rsbac_get_uid(ta_number, &tid.user, name, nonumeric))
                  {
                    fprintf(stderr, gettext("%s: Invalid User %s!\n"),
                            progname, name);
                    exit(1);
                  }
              } else
                tid.user = uid;
              break;
            case T_GROUP:
              if(rsbac_get_gid(ta_number, &tid.group, name))
                {
                  fprintf(stderr, gettext("%s: Invalid Group %s!\n"),
                          progname, name);
                  exit(1);
                }
              break;
            case T_NETDEV:
              strncpy((char *)tid.netdev, name, RSBAC_IFNAMSIZ);
              tid.netdev[RSBAC_IFNAMSIZ] = 0;
              break;
            case T_NETTEMP:
            case T_NETTEMP_NT:
              tid.nettemp = strtoul(name, 0, 10);
              break;
            case T_NETOBJ:
              tid.netobj.sock_p = (void *) strtoul(name, 0, 0);
              tid.netobj.remote_addr = NULL;
              tid.netobj.remote_len = 0;
              break;

            default:
              fprintf(stderr, gettext("Invalid target %u for %s, skipped!\n"),
                      target, name);
              return(1);
          }
      }
    if(verbose)
      {
        if(name)
          printf(gettext("# Processing %s '%s'\n"),
                 target_n,
                 name);
        else
        if(desc_p)
          printf(gettext("# Processing %s '%s'\n"),
                 target_n,
                 devdesctostr(tmp1, *desc_p));
      }

    switch(target)
      {
        case T_FILE:
        case T_DIR:
        case T_FIFO:
        case T_SYMLINK:
        case T_FD:
          res = rsbac_acl_get_tlist_n(ta_number, target, i_name, entry_array, ttl_array, NR_ENTRIES);
          break;
        case T_DEV:
          if(numdev)
            res = rsbac_acl_get_tlist(ta_number, target, &tid, entry_array, ttl_array, NR_ENTRIES);
          else
            res = rsbac_acl_get_tlist_n(ta_number, target, i_name, entry_array, ttl_array, NR_ENTRIES);
          break;
        default:
          res = rsbac_acl_get_tlist(ta_number, target, &tid, entry_array, ttl_array, NR_ENTRIES);
      }
    if(res<0)
      {
        if(   verbose
           || (errno != RSBAC_EINVALIDTARGET)
          )
          {
            get_error_name(tmp1,res);
            fprintf(stderr, gettext("%s: error: %s\n"), name, tmp1);
          }
      }
    else
      {
        rsbac_time_t now = time(NULL);
        int j;

        if(backup)
          {
            if(printall)
              {
                int i;

                for(j=0; j<res; j++)
                  {
                    if(ttl_array[j]) {
                      if (RSBAC_UID_SET(entry_array[j].subj_id))
                        printf("%s -V %u -vs%c -T %u %s %u/%u",
                             GRANT_PROG,
                             RSBAC_API_VERSION_NR,
                             numdev ? 'd' : ' ',
                             ttl_array[j] + now,
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_SET(entry_array[j].subj_id),
                             RSBAC_UID_NUM(entry_array[j].subj_id));
                      else
                        printf("%s -V %u -vs%c -T %u %s %u",
                             GRANT_PROG,
                             RSBAC_API_VERSION_NR,
                             numdev ? 'd' : ' ',
                             ttl_array[j] + now,
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_NUM(entry_array[j].subj_id));
                    } else {
                      if (RSBAC_UID_SET(entry_array[j].subj_id))
                        printf("%s -V %u -vs%c %s %u/%u",
                             GRANT_PROG,
                             RSBAC_API_VERSION_NR,
                             numdev ? 'd' : ' ',
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_SET(entry_array[j].subj_id),
                             RSBAC_UID_NUM(entry_array[j].subj_id));
                      else
                        printf("%s -V %u -vs%c %s %u",
                             GRANT_PROG,
                             RSBAC_API_VERSION_NR,
                             numdev ? 'd' : ' ',
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_NUM(entry_array[j].subj_id));
                    }
                    for (i=0; i<R_NONE; i++)
                      if(entry_array[j].rights & ((rsbac_acl_rights_vector_t) 1 << i))
                        printf(" %s", get_request_name(tmp1,i));
                    for (i=RSBAC_ACL_SPECIAL_RIGHT_BASE; i<ACLR_NONE; i++)
                      if(entry_array[j].rights & ((rsbac_acl_rights_vector_t) 1 << i))
                        printf(" %s", get_acl_special_right_name(tmp1,i));
                    if(name)
                      printf(" %s \"%s\"\n", target_n, name);
                    else
                    if(desc_p)
                      printf(" %s \"%s\"\n", target_n, devdesctostr(tmp1, *desc_p));
                  }
              }
            else
              {
                for(j=0; j<res; j++)
                  {
                    if(ttl_array[j]) {
                      if (RSBAC_UID_SET(entry_array[j].subj_id))
                        printf("%s -V %u -vsb%c -T %u %s %u/%u %s %s ",
                             GRANT_PROG,
                             RSBAC_API_VERSION_NR,
                             numdev ? 'd' : ' ',
                             ttl_array[j] + now,
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_SET(entry_array[j].subj_id),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             u64tostracl(tmp2, entry_array[j].rights),
                             target_n);
                      else
                        printf("%s -V %u -vsb%c -T %u %s %u %s %s ",
                             GRANT_PROG,
                             RSBAC_API_VERSION_NR,
                             numdev ? 'd' : ' ',
                             ttl_array[j] + now,
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             u64tostracl(tmp2, entry_array[j].rights),
                             target_n);
                    } else {
                      if (RSBAC_UID_SET(entry_array[j].subj_id))
                        printf("%s -V %u -vsb%c %s %u/%u %s %s ",
                             GRANT_PROG,
                             RSBAC_API_VERSION_NR,
                             numdev ? 'd' : ' ',
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_SET(entry_array[j].subj_id),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             u64tostracl(tmp2, entry_array[j].rights),
                             target_n);
                      else
                        printf("%s -V %u -vsb%c %s %u %s %s ",
                             GRANT_PROG,
                             RSBAC_API_VERSION_NR,
                             numdev ? 'd' : ' ',
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             u64tostracl(tmp2, entry_array[j].rights),
                             target_n);
                    }
                    if(name)
                      printf("\"%s\"\n", name);
                    else
                    if(desc_p)
                      printf("\"%s\"\n", devdesctostr(tmp1, *desc_p));
                  }
              }
          }
        else /* no backup */
          {
            if(scripting)
              {
                for(j=0; j<res; j++)
                  {
                    if(ttl_array[j]) {
                      if (RSBAC_UID_SET(entry_array[j].subj_id))
                        printf("%s %u/%u(ttl:%us)\n",
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_SET(entry_array[j].subj_id),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             ttl_array[j]);
                      else
                        printf("%s %u(ttl:%us)\n",
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             ttl_array[j]);
                    } else {
                      if (RSBAC_UID_SET(entry_array[j].subj_id))
                        printf("%s %u/%u\n",
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_SET(entry_array[j].subj_id),
                             RSBAC_UID_NUM(entry_array[j].subj_id));
                      else
                        printf("%s %u\n",
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_NUM(entry_array[j].subj_id));
                    }
                    if(printall)
                      {
                        int i;

                        for (i=0; i<R_NONE; i++)
                          if(entry_array[j].rights & ((rsbac_acl_rights_vector_t) 1 << i))
                            printf("%s\n", get_request_name(tmp1,i));
                        for (i=RSBAC_ACL_SPECIAL_RIGHT_BASE; i<ACLR_NONE; i++)
                          if(entry_array[j].rights & ((rsbac_acl_rights_vector_t) 1 << i))
                            printf("%s\n", get_acl_special_right_name(tmp1,i));
                      }
                  }
              }
            else
              {
                if(name)
                  printf(gettext("%s: %i entries\n"),
                         name, res);
                else
                if(desc_p)
                  printf(gettext("%s: %i entries\n"),
                         devdesctostr(tmp1, *desc_p), res);
                for(j=0; j<res; j++)
                  {
                    if(ttl_array[j]) {
                      if (RSBAC_UID_SET(entry_array[j].subj_id))
                        printf("  %s %u/%u:\t%s (ttl: %us)\n",
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_SET(entry_array[j].subj_id),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             u64tostracl(tmp2, entry_array[j].rights),
                             ttl_array[j]);
                      else
                        printf("  %s %u:\t%s (ttl: %us)\n",
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             u64tostracl(tmp2, entry_array[j].rights),
                             ttl_array[j]);
                    } else {
                      if (RSBAC_UID_SET(entry_array[j].subj_id))
                        printf("  %s %u/%u:\t%s\n",
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_SET(entry_array[j].subj_id),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             u64tostracl(tmp2, entry_array[j].rights));
                      else
                        printf("  %s %u:\t%s\n",
                             get_acl_subject_type_name(tmp1, entry_array[j].subj_type),
                             RSBAC_UID_NUM(entry_array[j].subj_id),
                             u64tostracl(tmp2, entry_array[j].rights));
                    }
                    if(printall)
                      {
                        int i;

                        for (i=0; i<R_NONE; i++)
                          if(entry_array[j].rights & ((rsbac_acl_rights_vector_t) 1 << i))
                            printf("    %s\n", get_request_name(tmp1,i));
                        for (i=RSBAC_ACL_SPECIAL_RIGHT_BASE; i<ACLR_NONE; i++)
                          if(entry_array[j].rights & ((rsbac_acl_rights_vector_t) 1 << i))
                            printf("    %s\n", get_acl_special_right_name(tmp1,i));
                      }
                  }
              }
          }
      }

    if(   name
       && !lstat(name,&buf)
       && S_ISDIR(buf.st_mode)
       && recurse)
      {
        DIR * dir_stream_p;
        struct dirent * dirent_p;
        char name2[PATH_MAX];

        if(S_ISLNK(buf.st_mode))
          return(0);
        if(!(dir_stream_p = opendir(name)))
          {
            fprintf(stderr, gettext("opendir for dir %s returned error: %s\n"),
                   name,
                   strerror(errno));
            return(-2);
          }
        while((dirent_p = readdir(dir_stream_p)))
          {
            if(   (strcmp(".",dirent_p->d_name))
               && (strcmp("..",dirent_p->d_name)) )
              {
                strcpy(name2,name);
                strcat(name2,"/");
                strcat(name2,dirent_p->d_name);
                process(name2, NULL, RSBAC_NO_USER);
              }
          }
        closedir(dir_stream_p);
      }
    return(0);
  }

int main(int argc, char ** argv)
{
  int res = 0;
  int i;
  char none_name[] = "FD";
  u_int stopflags = FALSE;

  locale_init();
  
  progname = argv[0];
  {
    char * env = getenv("RSBAC_TA");

    if(env)
      ta_number = strtoul(env,0,0);
  }
  while((argc > 1) && (argv[1][0] == '-') && !stopflags)
    {
      char * pos = argv[1];
      pos++;
      while(*pos)
        {
          switch(*pos)
            {
              case '-':
                stopflags = TRUE;
                break;
              case 'h':
                use();
                return 0;
              case 'v':
                verbose=1;
                break;
              case 'r':
                recurse=1;
                break;
              case 'p':
                printall=1;
                break;
              case 'b':
                backup=1;
                break;
              case 'a':
                alluser=1;
                break;
              case 's':
                scripting=1;
                break;
              case 'z':
                nonumeric=1;
                break;
              case 'd':
                numdev=1;
                break;
              case 'D':
                alldev=1;
                numdev=1;
                break;
              case 'n':
                {
                  char tmp[80];
                  for(i=0; i<ST_none; i++)
                    printf("%s\n", get_scd_type_name(tmp, i));
                  for(i=AST_min; i<AST_none; i++)
                    printf("%s\n", get_acl_scd_type_name(tmp, i));
                  exit(0);
                }
              case 'N':
                if(argc > 2)
                  {
                    ta_number = strtoul(argv[2], 0, 10);
                    argc--;
                    argv++;
                  }
                else
                  {
                    fprintf(stderr, gettext("%s: missing transaction number value for parameter %c\n"), progname, *pos);
                    exit(1);
                  }
                break;
              default:
                fprintf(stderr, gettext("%s: unknown parameter %c\n"), progname, *pos);
                exit(1);
            }
          pos++;
        }
      argv++;
      argc--;
    }
  if (argc > 1 || alluser || alldev)
    {
      target = get_target_nr(argv[1]);
      target_n = argv[1];
      if(alluser)
        {
          int count;
          rsbac_uid_t * id_array;

          if(verbose)
            printf(gettext("# %s: processing all users\n"), progname);
          count = rsbac_acl_list_all_user(ta_number, NULL, 0);
          error_exit(count);
          if(!count)
            exit(0);
          if(verbose)
            printf(gettext("# %s: %i targets\n"), progname, count);
          count += ROOM;
          id_array = malloc(count * sizeof(*id_array));
          if(!id_array)
            error_exit(-ENOMEM);
          count = rsbac_acl_list_all_user(ta_number, id_array, count);
          if(count > 0)
            {
              qsort(id_array, count, sizeof(*id_array), rsbac_user_compare);
              target = T_USER;
              target_n = "USER";
              for(i=0; i < count ; i++)
                process(NULL, NULL, id_array[i]);
            }
          free(id_array);
        }
      else
      if(alldev)
        {
          int count;
          struct rsbac_dev_desc_t * id_array;

          if(verbose)
            printf(gettext("# %s: processing all devices\n"), progname);
          count = rsbac_acl_list_all_dev(ta_number, NULL, 0);
          error_exit(count);
          if(!count)
            exit(0);
          if(verbose)
            printf(gettext("# %s: %i targets\n"), progname, count);
          count += ROOM;
          id_array = malloc(count * sizeof(*id_array));
          if(!id_array)
            error_exit(-ENOMEM);
          count = rsbac_acl_list_all_dev(ta_number, id_array, count);
          if(count > 0)
            {
              qsort(id_array, count, sizeof(*id_array), rsbac_dev_compare);
              target = T_DEV;
              target_n = "DEV";
              for(i=0; i < count ; i++)
                process(NULL, &id_array[i], RSBAC_NO_USER);
            }
          free(id_array);
        }
      else
      if(target == T_NONE)
        {
          if(verbose)
            printf(gettext("# %s: %i targets\n\n"), progname, argc - 1);
          fprintf(stderr, gettext("%s: No target type given, assuming FD\n"), progname);
          target = T_FD;
          target_n = none_name;
          if(argc < 1)
            process(".", NULL, RSBAC_NO_USER);
          else
            for (i=1;i < (argc);i++)
              {
                process(argv[i], NULL, RSBAC_NO_USER);
              }
        }
      else
        {
          if(argc > 2)
            {
              if(verbose)
                printf(gettext("# %s: %i targets\n\n"), progname, argc - 2);
              for (i=1;i < (argc-1);i++)
                {
                  process(argv[i+1], NULL, RSBAC_NO_USER);
                }
            }
          else
            process(".", NULL, RSBAC_NO_USER);
        }
    }
  else
    {
      use();
      return 1;
    }
  return (res);
}

