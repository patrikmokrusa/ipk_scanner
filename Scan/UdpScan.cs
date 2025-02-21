using System.Net.Sockets;

namespace L4_Scanner.Scan;

public class UdpScan(int[] portsVal, string ipVal) : Scanner(portsVal, ipVal)
{
    public void start_scan()
    {

        foreach (var port in Ports)
        {
            UdpClient client = new UdpClient();
            try
            {
                client.Connect(Ip, port);
                Console.WriteLine($"{port}/udp open\n");
            }
            catch (Exception e)
            {
                Console.WriteLine($"{port}/udp closed\n");
                Console.WriteLine(e);
            }
            client.Dispose();
        }
    }
}