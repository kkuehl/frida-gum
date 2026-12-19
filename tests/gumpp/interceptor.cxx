/*
 * Copyright (C) 2026 Ole André Vadla Ravnås <oleavr@nowsecure.com>
 *
 * Licence: wxWindows Library Licence, Version 3.1
 */

#include "gumpp.hpp"

#include "testutil.h"

G_BEGIN_DECLS

#define TESTCASE(NAME) \
    void test_gumpp_interceptor_ ## NAME (void)
#define TESTENTRY(NAME) \
    TESTENTRY_SIMPLE ("Gum++/Interceptor", test_gumpp_interceptor, NAME)

TESTLIST_BEGIN (gumpp_interceptor)
  TESTENTRY (probe_listener_is_hit_until_detached)
TESTLIST_END ()

static gpointer gumpp_test_probe_target (GString * str);

class ProbeTestListener : public Gum::ProbeListener
{
public:
  virtual void on_hit (Gum::InvocationContext * context)
  {
    g_string_append_c (static_cast<GString *> (
        context->get_listener_function_data_ptr ()), '>');
  }
};

#if defined (__linux__) && defined (__arm__)
# include <signal.h>
# include <stdio.h>
# include <string.h>
# include <ucontext.h>
# include <unistd.h>

static void
ci_print_maps (const char * label,
               unsigned long address)
{
  FILE * maps = fopen ("/proc/self/maps", "r");
  char line[512];

  if (maps == NULL)
    return;

  while (fgets (line, sizeof (line), maps) != NULL)
  {
    unsigned long start, end;

    if (sscanf (line, "%lx-%lx", &start, &end) == 2 &&
        address >= start && address < end)
    {
      fprintf (stderr, "CISEGV-MAP %s %s", label, line);
    }
  }

  fclose (maps);
}

static void
ci_on_segv (int sig,
            siginfo_t * info,
            void * context)
{
  ucontext_t * uc = static_cast<ucontext_t *> (context);
  mcontext_t * mc = &uc->uc_mcontext;
  unsigned long pc = mc->arm_pc & ~1UL;
  const unsigned char * code = reinterpret_cast<const unsigned char *> (pc);
  int i;

  fprintf (stderr, "\nCISEGV sig=%d addr=%p pc=%08lx lr=%08lx sp=%08lx "
      "cpsr=%08lx\n", sig, info->si_addr, mc->arm_pc, mc->arm_lr, mc->arm_sp,
      mc->arm_cpsr);
  fprintf (stderr, "CISEGV-REGS r0=%08lx r1=%08lx r2=%08lx r3=%08lx r4=%08lx "
      "r5=%08lx r6=%08lx r7=%08lx r8=%08lx r9=%08lx r10=%08lx fp=%08lx "
      "ip=%08lx\n", mc->arm_r0, mc->arm_r1, mc->arm_r2, mc->arm_r3, mc->arm_r4,
      mc->arm_r5, mc->arm_r6, mc->arm_r7, mc->arm_r8, mc->arm_r9, mc->arm_r10,
      mc->arm_fp, mc->arm_ip);
  ci_print_maps ("pc", pc);
  ci_print_maps ("lr", mc->arm_lr);
  ci_print_maps ("addr", reinterpret_cast<unsigned long> (info->si_addr));
  ci_print_maps ("r0", mc->arm_r0);
  ci_print_maps ("r1", mc->arm_r1);

  fprintf (stderr, "CISEGV-BYTES %08lx ", pc - 96);
  for (i = -96; i != 32; i++)
    fprintf (stderr, "%02x", code[i]);
  fprintf (stderr, "\n");
  fflush (stderr);

  _exit (139);
}

static void
ci_install_segv_handler (void)
{
  struct sigaction action;

  memset (&action, 0, sizeof (action));
  action.sa_sigaction = ci_on_segv;
  action.sa_flags = SA_SIGINFO;
  sigemptyset (&action.sa_mask);
  sigaction (SIGSEGV, &action, NULL);
  sigaction (SIGBUS, &action, NULL);
}
#else
static void
ci_install_segv_handler (void)
{
}
#endif

TESTCASE (probe_listener_is_hit_until_detached)
{
  ci_install_segv_handler ();

  Gum::RefPtr<Gum::Interceptor> interceptor (Gum::Interceptor_obtain ());

  ProbeTestListener listener;

  GString * output = g_string_new ("");
  interceptor->attach (reinterpret_cast<void *> (gumpp_test_probe_target),
      &listener, output);

  gumpp_test_probe_target (output);
  g_assert_cmpstr (output->str, ==, ">|");

  interceptor->detach (&listener);

  gumpp_test_probe_target (output);
  g_assert_cmpstr (output->str, ==, ">||");

  g_string_free (output, TRUE);
}

GUM_HOOK_TARGET static gpointer
gumpp_test_probe_target (GString * str)
{
  g_string_append_c (str, '|');

  return NULL;
}

G_END_DECLS
