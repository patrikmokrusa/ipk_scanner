using System.Net.Sockets;

namespace L4_Scanner.Scan;

public class TcpScan(int[] portsVal, string ipVal) : Scanner(portsVal, ipVal)
{
    public void start_scan()
    {
        
        foreach (var port in Ports)
        {
            TcpClient client = new TcpClient();
            try
            {
                client.Connect(Ip, port);
                Console.WriteLine($"{port}/tcp open\n");
            }
            catch (Exception e)
            {
                Console.WriteLine($"{port}/tcp closed\n");
                Console.WriteLine(e);
            }
            client.Dispose();
        }
    
    }

}