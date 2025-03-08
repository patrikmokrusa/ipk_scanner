using System.Net;
using System.Net.Sockets;
using System.Threading;
using SharpPcap;

namespace L4_Scanner.Scan;

public class Scanner(int[] portsVal, string ipVal, ILiveDevice device, int wait)
{
    public string Ip = DnsCheck(ipVal);
    public int[] Ports = portsVal;
    public int TimeoutVal = wait;
    public ILiveDevice Device = device;

    private static string DnsCheck(string adress)
    {
        var dns_ip = Dns.GetHostEntry(adress).AddressList[0];
        Console.WriteLine("connecting to: " + dns_ip.ToString());
        return dns_ip.ToString();
    }

    private protected int GetAvailablePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }
}