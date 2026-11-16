#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <node_api.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <poll.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>

namespace {
constexpr size_t MaxFrame=65536;
struct Packet {
 int fd=-1; uint32_t uid=0; pid_t pid=0;
 void close(){ if(fd>=0){::close(fd);fd=-1;} }
 ~Packet(){close();}
};
void check(napi_env env,napi_status status){if(status!=napi_ok){napi_throw_error(env,nullptr,"native argument failure");throw std::runtime_error("native argument failure");}}
void fail(const char* message){throw std::runtime_error(message);}
uint64_t clockns(clockid_t id){timespec t{};if(clock_gettime(id,&t)<0||t.tv_sec<0)fail("native clock unavailable");return uint64_t(t.tv_sec)*1000000000ULL+uint64_t(t.tv_nsec);}
uint32_t integer(napi_env env,napi_value v,uint32_t min,uint32_t max){double n;check(env,napi_get_value_double(env,v,&n));if(!std::isfinite(n)||n<std::max<double>(0,min)||n>max||std::floor(n)!=n)fail("invalid native integer");return uint32_t(n);}
std::string string(napi_env env,napi_value v,size_t max){size_t n=0;check(env,napi_get_value_string_utf8(env,v,nullptr,0,&n));if(n==0||n>max)fail("invalid native string size");std::vector<char>b(n+1);check(env,napi_get_value_string_utf8(env,v,b.data(),b.size(),&n));std::string out(b.data(),n);if(out.find('\0')!=std::string::npos)fail("invalid native string");return out;}
Packet* handle(napi_env env,napi_value v){void*p=nullptr;check(env,napi_get_value_external(env,v,&p));if(!p)fail("invalid native handle");return static_cast<Packet*>(p);}
void waitfd(Packet*p,short events,uint64_t deadline){
 for(;;){uint64_t now=clockns(CLOCK_MONOTONIC);if(now>=deadline)fail("native packet deadline exceeded");uint64_t remain=(deadline-now+999999)/1000000;
  pollfd item{p->fd,events,0};int n=poll(&item,1,int(std::min<uint64_t>(remain,10000)));
  if(n<0&&errno==EINTR)continue;
  if(n<0){fail("native packet poll failed");}
  if(n==0){continue;}
  if(item.revents&events)return;
  if(item.revents&(POLLERR|POLLHUP|POLLNVAL))fail("native packet peer unavailable");
 }
}
std::vector<uint8_t> receive(Packet*p,uint64_t deadline){
 std::vector<uint8_t>buf(MaxFrame+1);
 for(;;){waitfd(p,POLLIN,deadline);
  iovec io{buf.data(),buf.size()};alignas(cmsghdr) char control[CMSG_SPACE(sizeof(ucred))+CMSG_SPACE(16*sizeof(int))]{};
  msghdr msg{};msg.msg_iov=&io;msg.msg_iovlen=1;msg.msg_control=control;msg.msg_controllen=sizeof(control);
  ssize_t n=recvmsg(p->fd,&msg,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
  if(n<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
  if(n<=0)fail("native packet receive failed");
  bool forbidden=false,have=false,bad=false;ucred cred{};
  for(cmsghdr*c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c)){
   if(c->cmsg_len<CMSG_LEN(0)){bad=true;break;}
   size_t size=c->cmsg_len-CMSG_LEN(0);
   if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_RIGHTS){
    auto*fds=reinterpret_cast<int*>(CMSG_DATA(c));for(size_t i=0;i<size/sizeof(int);++i)::close(fds[i]);forbidden=true;
   }else if(c->cmsg_level==SOL_SOCKET&&c->cmsg_type==SCM_CREDENTIALS){
    if(have||size!=sizeof(ucred)){bad=true;continue;}std::memcpy(&cred,CMSG_DATA(c),sizeof(cred));have=true;
   }else bad=true;
  }
  if((msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||size_t(n)>MaxFrame||forbidden||bad||!have||cred.pid<=0||cred.uid!=p->uid||cred.pid!=p->pid)fail("invalid native packet or peer credentials");
  buf.resize(size_t(n));return buf;
 }
}
void send(Packet*p,const uint8_t*bytes,size_t size,uint64_t deadline){
 if(size==0||size>MaxFrame)fail("invalid native frame size");
 for(;;){waitfd(p,POLLOUT,deadline);ssize_t n=::send(p->fd,bytes,size,MSG_DONTWAIT|MSG_NOSIGNAL);
  if(n<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
  if(n<0||size_t(n)!=size){fail("native packet send failed");}
  return;
 }
}
napi_value buffer(napi_env env,const std::vector<uint8_t>&bytes){napi_value v;check(env,napi_create_buffer_copy(env,bytes.size(),bytes.data(),nullptr,&v));return v;}
void finalize(napi_env,void*data,void*){delete static_cast<Packet*>(data);}

napi_value open(napi_env env,napi_callback_info info){Packet*p=nullptr;
 try{size_t argc=3;napi_value argv[3];check(env,napi_get_cb_info(env,info,&argc,argv,nullptr,nullptr));if(argc!=3)fail("native open arguments required");
  auto path=string(env,argv[0],sizeof(sockaddr_un::sun_path)-1);if(path[0]!='/')fail("native socket path must be absolute");
  uint32_t uid=integer(env,argv[1],0,UINT32_MAX),ms=integer(env,argv[2],1,10000);uint64_t deadline=clockns(CLOCK_MONOTONIC)+uint64_t(ms)*1000000;
  p=new Packet();p->uid=uid;p->fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);if(p->fd<0)fail("native packet socket unavailable");
  int one=1;if(setsockopt(p->fd,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one))<0)fail("native credential setup failed");
  sockaddr_un addr{};addr.sun_family=AF_UNIX;std::memcpy(addr.sun_path,path.data(),path.size());
  if(connect(p->fd,reinterpret_cast<sockaddr*>(&addr),socklen_t(offsetof(sockaddr_un,sun_path)+path.size()+1))<0){
   if(errno!=EINPROGRESS&&errno!=EAGAIN&&errno!=EINTR){fail("native packet connect failed");}
   waitfd(p,POLLOUT,deadline);
   int error=0;socklen_t len=sizeof(error);if(getsockopt(p->fd,SOL_SOCKET,SO_ERROR,&error,&len)<0||error!=0)fail("native packet connect failed");
  }
  ucred peer{};socklen_t len=sizeof(peer);if(getsockopt(p->fd,SOL_SOCKET,SO_PEERCRED,&peer,&len)<0||len!=sizeof(peer)||peer.pid<=0||peer.uid!=uid)fail("native daemon credentials mismatch");p->pid=peer.pid;
  auto hello=receive(p,deadline);napi_value result,external,raw;check(env,napi_create_object(env,&result));check(env,napi_create_external(env,p,finalize,nullptr,&external));p=nullptr;
  raw=buffer(env,hello);check(env,napi_set_named_property(env,result,"handle",external));check(env,napi_set_named_property(env,result,"hello",raw));return result;
 }catch(const std::exception&e){delete p;napi_throw_error(env,nullptr,e.what());return nullptr;}
}
napi_value exchange(napi_env env,napi_callback_info info){Packet*p=nullptr;
 try{size_t argc=3;napi_value argv[3];check(env,napi_get_cb_info(env,info,&argc,argv,nullptr,nullptr));if(argc!=3)fail("native exchange arguments required");p=handle(env,argv[0]);if(p->fd<0)fail("native packet handle closed");
  void*bytes=nullptr;size_t size=0;check(env,napi_get_buffer_info(env,argv[1],&bytes,&size));uint32_t ms=integer(env,argv[2],1,10000);uint64_t deadline=clockns(CLOCK_MONOTONIC)+uint64_t(ms)*1000000;
  send(p,static_cast<uint8_t*>(bytes),size,deadline);return buffer(env,receive(p,deadline));
 }catch(const std::exception&e){if(p)p->close();napi_throw_error(env,nullptr,e.what());return nullptr;}
}
napi_value close(napi_env env,napi_callback_info info){try{size_t argc=1;napi_value argv[1];check(env,napi_get_cb_info(env,info,&argc,argv,nullptr,nullptr));if(argc!=1)fail("native close handle required");handle(env,argv[0])->close();napi_value v;check(env,napi_get_undefined(env,&v));return v;}catch(const std::exception&e){napi_throw_error(env,nullptr,e.what());return nullptr;}}
napi_value boot(napi_env env,napi_callback_info){try{napi_value v;check(env,napi_create_bigint_uint64(env,clockns(CLOCK_BOOTTIME),&v));return v;}catch(const std::exception&e){napi_throw_error(env,nullptr,e.what());return nullptr;}}
napi_value init(napi_env env,napi_value exports){napi_property_descriptor props[]={{"open",nullptr,open,nullptr,nullptr,nullptr,napi_default,nullptr},{"exchange",nullptr,exchange,nullptr,nullptr,nullptr,napi_default,nullptr},{"close",nullptr,close,nullptr,nullptr,nullptr,napi_default,nullptr},{"bootNS",nullptr,boot,nullptr,nullptr,nullptr,napi_default,nullptr}};check(env,napi_define_properties(env,exports,4,props));return exports;}
}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)
