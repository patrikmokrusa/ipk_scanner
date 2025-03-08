using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SharpPcap;

namespace L4_Scanner.Scan;

public class UdpScan(int[] portsVal, string ipVal, ILiveDevice device, int wait) : Scanner(portsVal, ipVal, device, wait)
{
    public void start_scan()
    {

        foreach (var port in Ports)
        {
            //DnsEndPoint endPoint = new DnsEndPoint(Ip, port);

            //Socket Socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            //Socket.Bind(new IPEndPoint(IPAddress.Parse(adapterAdress), 0));

            try
            {
                //Socket.Connect(endPoint);
                Console.WriteLine($"{port}/udp open\n");
                GetIcmpCode();
            }
            catch (Exception e)
            {
                Console.WriteLine($"{port}/udp closed\n");
                Console.WriteLine(e);

            }
            //Socket.Dispose();
        }
    }

    private int GetIcmpCode()
    {
        //var icmpSocket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp);
        //icmpSocket.Bind(new IPEndPoint(IPAddress.Any, 0));

        var icmpSocket = new UdpClient(0);


        var recieveBuffer = new byte[256];
        var remoteEndpoint = new IPEndPoint(IPAddress.Any, 0);


        try
        {

            // Blocks until a message returns on this socket from a remote host.
            Byte[] receiveBytes = icmpSocket.Receive(ref remoteEndpoint);

            string returnData = Encoding.ASCII.GetString(receiveBytes);

            Console.WriteLine("This is the message you received " +
                              returnData.ToString());
            Console.WriteLine("This message was sent from " +
                              remoteEndpoint.Address.ToString() +
                              " on their port number " +
                              remoteEndpoint.Port.ToString());
        }
        catch (Exception e)
        {
            Console.WriteLine(e.ToString());
        }


        return 0;
    }
}