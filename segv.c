#define _GNU_SOURCE
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <dlfcn.h>
static struct sigaction our;
static void handler(int sig, siginfo_t *si, void *u) {
  ucontext_t *uc = (ucontext_t *)u;
  greg_t *g = uc->uc_mcontext.gregs;
  unsigned long long r8=r8=g[REG_R8], rsp=g[REG_RSP], rip=g[REG_RIP], rdi=g[REG_RDI], rbp=g[REG_RBP], rax=g[REG_RAX];
  char buf[8192]; int n=snprintf(buf,sizeof buf,"===CRASH=== sig=%d addr=%p rip=%#llx r8=%#llx rsp=%#llx rbp=%#llx rdi=%#llx rax=%#llx\n",sig,si->si_addr,rip,r8,rsp,rbp,rdi,rax);
  if(n>0){ssize_t w=write(2,buf,n);(void)w;}
  unsigned long long *b=(unsigned long long*)0x6b74fe0ULL;
  n=snprintf(buf,sizeof buf,"BSS: %#llx %#llx %#llx %#llx %#llx %#llx %#llx %#llx %#llx\n",b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8]);
  if(n>0){ssize_t w=write(2,buf,n);(void)w;}
  if(b[1]>0x100000){ n=snprintf(buf,sizeof buf,"STR1: %s\n",(char*)b[1]); if(n>0){ssize_t w=write(2,buf,n);(void)w;} }
  if(b[4]>0x100000){ n=snprintf(buf,sizeof buf,"STR4: %.60s\n",(char*)b[4]); if(n>0){ssize_t w=write(2,buf,n);(void)w;} }
  if(b[5]>0x100000){ n=snprintf(buf,sizeof buf,"STR5: %.60s\n",(char*)b[5]); if(n>0){ssize_t w=write(2,buf,n);(void)w;} }
  unsigned long long *p=(unsigned long long*)rsp; int printed=0;
  for(int i=0;i<4096 && printed<60;i++){unsigned long long v=p[i]; if((v>=0x400000ULL&&v<0x3400000ULL)||(v>=0x700000000000ULL&&v<0x800000000000ULL)){n=snprintf(buf,sizeof buf,"  slot[%d] addr=%#llx val=%#llx\n",i,rsp+(unsigned long long)i*8,v); if(n>0){ssize_t w=write(2,buf,n);(void)w;} printed++;}}
  _exit(139);
}
int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact){
  static int (*real)(int,const struct sigaction*,struct sigaction*)=0;
  if(!real) real=dlsym(RTLD_NEXT,"sigaction");
  if((signum==SIGSEGV||signum==SIGBUS||signum==SIGILL)&&act&&act->sa_sigaction!=handler) return real(signum,&our,oldact);
  return real(signum,act,oldact);
}
__attribute__((constructor)) static void init(void){
  our.sa_sigaction=handler; sigemptyset(&our.sa_mask); our.sa_flags=SA_SIGINFO|SA_ONSTACK|SA_RESETHAND; our.sa_sigaction=handler;
  sigaction(SIGSEGV,&our,NULL); sigaction(SIGBUS,&our,NULL); sigaction(SIGILL,&our,NULL);
}
