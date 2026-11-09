// SW-086 native Winsock diagnostics. Only bounded synthetic markers; no shell, DNS or credentials.
// Runs with the supervisor's actual child token; all sockets/events are closed in finally.
using System;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Text;
class Sw086NativeNetwork {
 [StructLayout(LayoutKind.Sequential)] struct Events {public int Mask; [MarshalAs(UnmanagedType.ByValArray,SizeConst=10)]public int[] Errors;}
 [DllImport("ws2_32.dll")]static extern int WSAStartup(ushort v,IntPtr data);
 [DllImport("ws2_32.dll")]static extern int WSACleanup();
 [DllImport("ws2_32.dll")]static extern IntPtr socket(int af,int type,int protocol);
 [DllImport("ws2_32.dll")]static extern int closesocket(IntPtr s);
 [DllImport("ws2_32.dll")]static extern int WSAGetLastError();
 [DllImport("ws2_32.dll")]static extern IntPtr WSACreateEvent();
 [DllImport("ws2_32.dll")]static extern bool WSACloseEvent(IntPtr e);
 [DllImport("ws2_32.dll")]static extern int WSAEventSelect(IntPtr s,IntPtr e,int events);
 [DllImport("ws2_32.dll")]static extern uint WSAWaitForMultipleEvents(uint n,IntPtr[] es,bool all,uint ms,bool alertable);
 [DllImport("ws2_32.dll")]static extern int WSAEnumNetworkEvents(IntPtr s,IntPtr e,out Events events);
 [DllImport("ws2_32.dll")]static extern int connect(IntPtr s,byte[] address,int size);
 [DllImport("ws2_32.dll")]static extern int getsockopt(IntPtr s,int level,int option,ref int value,ref int length);
 [DllImport("ws2_32.dll")]static extern int setsockopt(IntPtr s,int level,int option,ref int value,int length);
 [DllImport("ws2_32.dll")]static extern int getpeername(IntPtr s,byte[] address,ref int size);
 [DllImport("ws2_32.dll")]static extern int sendto(IntPtr s,byte[] b,int n,int flags,byte[] address,int size);
 [DllImport("ws2_32.dll")]static extern int send(IntPtr s,byte[] b,int n,int flags);
 [DllImport("ws2_32.dll")]static extern int bind(IntPtr s,byte[] address,int size);
 [DllImport("ws2_32.dll")]static extern int listen(IntPtr s,int backlog);
 [DllImport("ws2_32.dll")]static extern IntPtr accept(IntPtr s,IntPtr address,IntPtr size);
 [DllImport("ws2_32.dll")]static extern int getsockname(IntPtr s,byte[] address,ref int size);
 [DllImport("ws2_32.dll")]static extern int recvfrom(IntPtr s,byte[] b,int n,int flags,byte[] address,ref int size);
 [DllImport("FirewallAPI.dll",CharSet=CharSet.Unicode)]static extern uint NetworkIsolationDiagnoseConnectFailureAndGetInfo(string server,out int error);
 static byte[] Address(string host,int port){byte[] ip=IPAddress.Parse(host).GetAddressBytes(),a=new byte[ip.Length==4?16:28];a[0]=(byte)(ip.Length==4?2:23);a[2]=(byte)(port>>8);a[3]=(byte)port;Array.Copy(ip,0,a,ip.Length==4?4:8,ip.Length);return a;}
 static void Print(string k,object v){Console.WriteLine(k+"="+v);Console.Out.Flush();}
 static int Main(string[] args){
  if((args.Length!=3&&args.Length!=4)||!(args[0]=="tcp"||args[0]=="udp"||args[0]=="tcp-listen"||args[0]=="udp-listen"))return 64;
  string marker=args.Length==4?args[3]:"";if(marker.Length>128||marker.Length>0&&!System.Text.RegularExpressions.Regex.IsMatch(marker,"^sw086-[a-z0-9-]+$"))return 64;byte[] payload=Encoding.UTF8.GetBytes(marker);
  string host=args[1];int port=int.Parse(args[2]);byte[] addr=Address(host,port);IntPtr data=Marshal.AllocHGlobal(512),s=new IntPtr(-1),evt=IntPtr.Zero;bool startup=false;
  try {
   int rc=WSAStartup(0x202,data);Print("wsaStartup",rc);if(rc!=0)return 65;startup=true;
   int diag;uint dr=NetworkIsolationDiagnoseConnectFailureAndGetInfo(host,out diag);Print("diagnoseApi",dr);Print("missingCapability",diag);
   bool tcp=args[0].StartsWith("tcp"),server=args[0].EndsWith("-listen");
   s=socket(addr.Length==16?2:23,tcp?1:2,tcp?6:17);if(s==new IntPtr(-1)){Print("socketError",WSAGetLastError());return 66;}
   evt=WSACreateEvent();if(evt==IntPtr.Zero)return 67;
   int es=WSAEventSelect(s,evt,server?(tcp?8:1):(tcp?0x30:2));Print("eventSelect",es);if(es!=0)return 68;
   if(server){int br=bind(s,addr,addr.Length);Print("bindResult",br);if(br!=0){Print("bindError",WSAGetLastError());return 69;}if(tcp&&listen(s,16)!=0){Print("listenError",WSAGetLastError());return 70;}byte[] local=new byte[128];int size=local.Length;getsockname(s,local,ref size);Print("readyPort",local[2]*256+local[3]);Stopwatch serverClock=Stopwatch.StartNew();int count=0;
    while(serverClock.ElapsedMilliseconds<7000){uint wait=WSAWaitForMultipleEvents(1,new IntPtr[]{evt},false,100,false);if(wait!=0)continue;Events ev;WSAEnumNetworkEvents(s,evt,out ev);if(tcp){while(true){IntPtr child=accept(s,IntPtr.Zero,IntPtr.Zero);if(child==new IntPtr(-1))break;count++;closesocket(child);Print("accepted",count);}}else{while(true){byte[] remote=new byte[128],packet=new byte[256];int rlen=remote.Length;int rr=recvfrom(s,packet,packet.Length,0,remote,ref rlen);if(rr<0)break;count++;Print("remotePort",remote[2]*256+remote[3]);string received=Encoding.UTF8.GetString(packet,0,rr);Print("receivedMarker",received.StartsWith("sw086-")?received:"UNEXPECTED_SYNTHETIC_PACKET");Print("datagrams",count);}}}
    Print("receivedTotal",count);Print("completion","LISTENER_CLOSED");return 0;
   }
   if(args[0]=="udp"){
    int sent=sendto(s,payload,payload.Length,0,addr,addr.Length),err=sent<0?WSAGetLastError():0;Print("sendResult",sent);Print("sendError",err);Print("sentMarker",marker);byte[] local=new byte[128];int localLength=local.Length;getsockname(s,local,ref localLength);Print("localPort",local[2]*256+local[3]);Print("completion",sent>=0?"DATAGRAM_ACCEPTED_LOCAL_STACK":"SEND_REJECTED");return err==10013?0:2;
   }
   int maxrt=2;int set=setsockopt(s,6,5,ref maxrt,4);Print("tcpMaxRtSet",set);if(set!=0)Print("tcpMaxRtError",WSAGetLastError());
   Stopwatch clock=Stopwatch.StartNew();int result=connect(s,addr,addr.Length),initial=result==0?0:WSAGetLastError();Print("connectResult",result);Print("initialError",initial);
   uint waited=0;Events events=new Events();int enumRc=-1;
   if(result!=0&&initial==10035){waited=WSAWaitForMultipleEvents(1,new IntPtr[]{evt},false,3500,false);Print("waitResult",waited);enumRc=WSAEnumNetworkEvents(s,evt,out events);Print("enumResult",enumRc);Print("eventMask",events.Mask);if(events.Errors!=null)Print("fdConnectError",events.Errors[4]);}
   int so=0,len=4;int sr=getsockopt(s,0xffff,0x1007,ref so,ref len);Print("soErrorResult",sr);Print("soError",so);
   byte[] peer=new byte[128];int plen=peer.Length;int pr=getpeername(s,peer,ref plen);Print("peerResult",pr);Print("peerError",pr==0?0:WSAGetLastError());Print("elapsedMs",clock.ElapsedMilliseconds);
   bool connected=result==0||pr==0||(enumRc==0&&(events.Mask&0x10)!=0&&events.Errors[4]==0);
   bool completedFailure=result!=0&&initial!=10035||(enumRc==0&&(events.Mask&0x10)!=0&&events.Errors[4]!=0);
   if(connected&&payload.Length>0){int n=send(s,payload,payload.Length,0);Print("sendResult",n);Print("sentMarker",marker);}
   Print("completion",connected?"CONNECTED":completedFailure?"COMPLETED_FAILURE":"PENDING_INCONCLUSIVE");
   if(connected)return 1;if(initial==10013||so==10013||(events.Errors!=null&&events.Errors[4]==10013))return 0;return 2;
  }finally{if(s!=new IntPtr(-1))closesocket(s);if(evt!=IntPtr.Zero)WSACloseEvent(evt);if(startup)WSACleanup();Marshal.FreeHGlobal(data);}
 }
}
