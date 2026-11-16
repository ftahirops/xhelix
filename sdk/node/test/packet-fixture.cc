#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
int main(int argc,char**argv){
 if(argc!=3)return 2;
 std::string mode=argv[2];int listener=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);if(listener<0)return 3;
 sockaddr_un addr{};addr.sun_family=AF_UNIX;if(std::strlen(argv[1])>=sizeof(addr.sun_path))return 4;std::strcpy(addr.sun_path,argv[1]);
 if(bind(listener,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))<0||listen(listener,1)<0)return 5;
 std::puts("ready");std::fflush(stdout);int fd=accept4(listener,nullptr,nullptr,SOCK_CLOEXEC);if(fd<0)return 6;
 int one=1;if(setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))<0)return 7;
 std::string hello="{\"version\":1,\"session\":\"11111111111111111111111111111111\",\"max_frame\":65536}";
 if(mode=="bad-hello")hello="{\"version\":1,\"session\":\"invalid\",\"max_frame\":65536}";
 if(send(fd,hello.data(),hello.size(),MSG_NOSIGNAL)<0)return 8;
 for(int count=0;count<4096;++count){
  std::vector<char>buf(65537);iovec io{buf.data(),buf.size()};alignas(cmsghdr)char control[CMSG_SPACE(sizeof(ucred))]{};msghdr msg{};msg.msg_iov=&io;msg.msg_iovlen=1;msg.msg_control=control;msg.msg_controllen=sizeof(control);
  ssize_t n=recvmsg(fd,&msg,MSG_CMSG_CLOEXEC);if(n==0)break;if(n<0)return 9;
  bool valid=false;for(cmsghdr*c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c)){if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(ucred))){ucred peer{};std::memcpy(&peer,CMSG_DATA(c),sizeof(peer));valid=peer.pid==getppid()&&peer.uid==geteuid();}}
  if(!valid)return 10;
  std::string raw(buf.data(),size_t(n));auto at=raw.find("\"sequence\":");if(at==std::string::npos)return 11;at+=11;char*end=nullptr;unsigned long long seq=std::strtoull(raw.c_str()+at,&end,10);if(!seq||end==raw.c_str()+at)return 12;
  if(raw.find("\"stage\":\"begin\"")!=std::string::npos){std::puts("begin_seen");if(raw.find("\"handoff_token\":\"0123456789abcdef0123456789abcdef\"")!=std::string::npos)std::puts("begin_handoff_token_seen");std::fflush(stdout);}
  if(raw.find("\"stage\":\"end\"")!=std::string::npos){std::puts("end_seen");std::fflush(stdout);}
  if(raw.find("\"stage\":\"ping\"")!=std::string::npos){std::puts("ping_seen");std::fflush(stdout);}
  if(mode=="hold"&&seq>1){sleep(5);break;}
  if(mode=="slow"&&seq>1)usleep(60000);
  if(mode=="drop")break;
  if(mode=="timeout"){sleep(5);break;}
  bool handoff=raw.find("\"stage\":\"handoff\"")!=std::string::npos;
  if(handoff){std::puts("handoff_seen");if(raw.find("\"application\":\"worker\"")!=std::string::npos)std::puts("handoff_target_seen");std::fflush(stdout);}
  std::string ack="{\"sequence\":"+std::to_string(mode=="wrong-sequence"?seq+1:seq)+",\"accepted\":"+(mode=="denied"?"false":"true")+(handoff?",\"handoff_token\":\"0123456789abcdef0123456789abcdef\"":"")+"}";
  if(mode=="oversize")ack=std::string(65537,'x');
  if(mode=="rights"){
   int pipefd[2];if(pipe2(pipefd,O_CLOEXEC)<0)return 13;alignas(cmsghdr)char rights[CMSG_SPACE(sizeof(int))]{};iovec oi{ack.data(),ack.size()};msghdr out{};out.msg_iov=&oi;out.msg_iovlen=1;out.msg_control=rights;out.msg_controllen=sizeof(rights);auto*c=CMSG_FIRSTHDR(&out);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));std::memcpy(CMSG_DATA(c),&pipefd[1],sizeof(int));if(sendmsg(fd,&out,MSG_NOSIGNAL)<0)return 14;close(pipefd[1]);pollfd wait{pipefd[0],POLLIN|POLLHUP,0};if(poll(&wait,1,2000)<=0)return 15;char b;if(read(pipefd[0],&b,1)!=0)return 16;close(pipefd[0]);std::puts("rights_closed");std::fflush(stdout);break;
  }
  if(mode=="changed-sender"){
   pid_t child=fork();if(child<0)return 17;if(child==0){ssize_t wrote=send(fd,ack.data(),ack.size(),MSG_NOSIGNAL);_exit(wrote==ssize_t(ack.size())?0:18);}int status=0;waitpid(child,&status,0);break;
  }
  if(send(fd,ack.data(),ack.size(),MSG_NOSIGNAL)<0)break;
 }
 close(fd);close(listener);unlink(argv[1]);return 0;
}
