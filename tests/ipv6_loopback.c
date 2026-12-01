/* 双栈回环、地址复制、消息收发及错误语义。 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/epoll.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr,"line %d: %s (errno=%d)\n",__LINE__,#expr,errno); return 1; } } while (0)

static struct sockaddr_in6 addr6(const char *text, unsigned short port)
{
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = port };
    inet_pton(AF_INET6, text, &a.sin6_addr);
    return a;
}
static int stream(const char *host, int family)
{
    int srv = socket(AF_INET6, SOCK_STREAM, 0), cli = socket(family, SOCK_STREAM, 0);
    struct sockaddr_in6 a = addr6(host,0), peer = {0};
    socklen_t size = sizeof(a);
    CHECK(srv >= 0 && cli >= 0 && !bind(srv,(void *)&a,sizeof(a)));
    CHECK(!getsockname(srv,(void *)&a,&size) && size == 28 && a.sin6_port && !listen(srv,2));
    if (family == AF_INET) {
        struct sockaddr_in v4 = { .sin_family=AF_INET, .sin_port=a.sin6_port,
                                  .sin_addr.s_addr=htonl(INADDR_LOOPBACK) };
        CHECK(!connect(cli,(void *)&v4,sizeof(v4)));
    } else {
        a.sin6_addr = in6addr_loopback;
        CHECK(!connect(cli,(void *)&a,sizeof(a)));
    }
    int accepted=accept4(srv,(void *)&peer,&size,SOCK_CLOEXEC);
    CHECK(accepted >= 0 && size == sizeof(peer) && peer.sin6_family == AF_INET6);
    struct sockaddr_in6 want=addr6(family == AF_INET ? "::ffff:127.0.0.1" : "::1",0);
    CHECK(!memcmp(&peer.sin6_addr,&want.sin6_addr,16) && peer.sin6_port);
    struct sockaddr_in6 actual={0}; size=sizeof(actual);
    CHECK(!getpeername(accepted,(void *)&actual,&size) && !memcmp(&actual,&peer,size));
    int ep=epoll_create1(0); struct epoll_event ev={.events=EPOLLIN,.data.fd=accepted}, got;
    CHECK(ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,accepted,&ev));
    CHECK(send(cli,"hello",5,0)==5);
    CHECK(epoll_wait(ep,&got,1,500)==1 && got.data.fd==accepted);
    close(ep);
    struct pollfd pfd={.fd=accepted,.events=POLLIN}; char buf[5];
    CHECK(poll(&pfd,1,500)==1 && recv(accepted,buf,5,0)==5 && !memcmp(buf,"hello",5));
    CHECK(!shutdown(cli,SHUT_WR) && recv(accepted,buf,1,0)==0);
    CHECK(send(accepted,"r",1,0)==1 && recv(cli,buf,1,0)==1 && buf[0]=='r');
    close(accepted);close(cli);close(srv);
    return 0;
}

static int datagrams(void)
{
    int srv=socket(AF_INET6,SOCK_DGRAM,0),cli=socket(AF_INET6,SOCK_DGRAM,0);
    struct sockaddr_in6 a=addr6("::1",0),peer={0};
    socklen_t size=sizeof(a); char byte=0;
    CHECK(srv>=0 && cli>=0 && !bind(srv,(void *)&a,size) && !getsockname(srv,(void *)&a,&size));
    CHECK(sendto(cli,"A",1,0,(void *)&a,size)==1 && recvfrom(srv,&byte,1,0,(void *)&peer,&size)==1 && byte=='A');
    CHECK(IN6_IS_ADDR_LOOPBACK(&peer.sin6_addr) && peer.sin6_port && size==28);
    CHECK(!connect(cli,(void *)&a,sizeof(a)));
    struct iovec iov={.iov_base=&byte,.iov_len=1};
    struct mmsghdr msg={.msg_hdr={.msg_iov=&iov,.msg_iovlen=1}};
    CHECK(sendmmsg(cli,&msg,1,0)==1 && msg.msg_len==1);
    byte=0; msg.msg_hdr.msg_name=&peer; msg.msg_hdr.msg_namelen=sizeof(peer);
    CHECK(recvmmsg(srv,&msg,1,0,NULL)==1 && byte=='A' && msg.msg_hdr.msg_namelen==28);
    struct sockaddr none={.sa_family=AF_UNSPEC};
    CHECK(!connect(cli,&none,sizeof(none)));
    CHECK(getpeername(cli,(void *)&peer,&size)<0 && errno==ENOTCONN);
    close(srv); close(cli);return 0;
}

static int isolation(void)
{
    int s6=socket(AF_INET6,SOCK_DGRAM,0),s4=socket(AF_INET,SOCK_DGRAM,0);
    struct sockaddr_in6 a=addr6("::",0); socklen_t size=sizeof(a); int one=1,v=0;
    CHECK(s6>=0 && s4>=0);
    CHECK(bind(s6,(void *)&a,27)<0 && errno==EINVAL);
    CHECK(bind(s4,(void *)&a,size)<0 && errno==EAFNOSUPPORT);
    struct sockaddr_in6 foreign=addr6("2001:db8::1",htons(12345));
    CHECK(bind(s6,(void *)&foreign,size)<0 && errno==EADDRNOTAVAIL);
    CHECK(connect(s6,(void *)&foreign,size)<0 && errno==ENETUNREACH);
    CHECK(!setsockopt(s6,IPPROTO_IPV6,IPV6_V6ONLY,&one,sizeof(one)));
    socklen_t optlen=sizeof(v);
    CHECK(!getsockopt(s6,IPPROTO_IPV6,IPV6_V6ONLY,&v,&optlen) && v==1);
    CHECK(!bind(s6,(void *)&a,size) && !getsockname(s6,(void *)&a,&size));
    CHECK(setsockopt(s6,IPPROTO_IPV6,IPV6_V6ONLY,&v,sizeof(v))<0 && errno==EINVAL);
    struct sockaddr_in v4={.sin_family=AF_INET,.sin_port=a.sin6_port,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    CHECK(!bind(s4,(void *)&v4,sizeof(v4)));
    struct sockaddr_in6 mapped=addr6("::ffff:127.0.0.1",a.sin6_port);
    CHECK(connect(s6,(void *)&mapped,size)<0 && errno==ENETUNREACH);
    close(s6);s6=socket(AF_INET6,SOCK_DGRAM,0);
    CHECK(bind(s6,(void *)&a,size)<0 && errno==EADDRINUSE);
    CHECK(!connect(s6,(void *)&mapped,size) && send(s6,"x",1,0)==1);
    char c=0; CHECK(recv(s4,&c,1,0)==1 && c=='x');
    close(s6);close(s4);return 0;
}
int main(void)
{
    return stream("::1",AF_INET6) || stream("::",AF_INET) || datagrams() || isolation();
}
